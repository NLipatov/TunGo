//go:build darwin || (linux && !android)

package localapi

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"net"
	"sync"
	"testing"
	"time"

	"tungo/internal/app"
	config "tungo/internal/config/client"
)

type fixtureSession struct {
	cleanup chan struct{}
	once    sync.Once
	routing bool
}

func (f *fixtureSession) SupportsAppRouting() bool { return f.routing }

func (f *fixtureSession) Run(ctx context.Context, _ config.Configuration, update func(app.Snapshot)) error {
	update(app.Snapshot{State: "connected", Addresses: []string{"10.42.0.2"}, Stats: app.Stats{RXBytes: 42}})
	<-ctx.Done()
	<-f.cleanup
	return nil
}
func (f *fixtureSession) finish() { f.once.Do(func() { close(f.cleanup) }) }

func fixture(t *testing.T) (*Server, string, string, *fixtureSession) {
	return fixtureWithRouting(t, false)
}

func fixtureWithRouting(t *testing.T, routing bool) (*Server, string, string, *fixtureSession) {
	t.Helper()
	root := t.TempDir()
	store, err := app.OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	private := make([]byte, 32)
	private[0] = 7
	key, _ := ecdh.X25519().NewPrivateKey(private)
	public := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	raw := `{"ClientID":1,"Protocol":"wss","ClientPrivateKey":"` + base64.StdEncoding.EncodeToString(private) + `","ClientPublicKey":"` + public + `","X25519PublicKey":"` + public + `","WSSettings":{"TunName":"tun0","Server":{"Domain":"example.invalid"},"Port":443,"IPv4Subnet":"10.42.0.0/24","DialTimeout":"5s"}}`
	profile, err := store.Import("Fixture", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixtureSession{cleanup: make(chan struct{}), routing: routing}
	s := New(store, f, false)
	endpoint := Endpoint(t.TempDir())
	listener, err := Listen(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background(), listener) }()
	t.Cleanup(func() {
		f.finish()
		s.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("server did not stop")
		}
	})
	return s, endpoint, profile.ID, f
}
func dial(t *testing.T, endpoint string) net.Conn {
	t.Helper()
	c, e := net.Dial("unix", endpoint)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func request(t *testing.T, c net.Conn, id uint64, op uint8, args any) Frame {
	t.Helper()
	b, e := Encode(args)
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if e = WriteFrame(c, Frame{Kind: Request, Opcode: op, ID: id, Body: b}); e != nil {
		t.Fatal(e)
	}
	for {
		f, e := ReadFrame(c)
		if e != nil {
			t.Fatal(e)
		}
		if f.Kind == Response && f.ID == id {
			return f
		}
	}
}
func hello(t *testing.T, c net.Conn) View {
	t.Helper()
	f := request(t, c, 1, Hello, map[string]any{"api_version": 1})
	var v View
	if f.Status != OK || Decode(f.Body, &v) != nil {
		t.Fatal("Hello failed")
	}
	return v
}
func get(t *testing.T, c net.Conn, id uint64) View {
	t.Helper()
	f := request(t, c, id, GetView, map[string]any{})
	var v View
	if Decode(f.Body, &v) != nil {
		t.Fatal("invalid view")
	}
	return v
}

func TestReconnectKeepsActiveSessionAndShutdownWaitsForCleanup(t *testing.T) {
	_, endpoint, id, fake := fixture(t)
	c := dial(t, endpoint)
	initial := hello(t, c)
	if response := request(t, c, 2, Connect, map[string]any{"profile_id": id}); response.Status != Accepted {
		t.Fatal("Connect not accepted")
	}
	var connected View
	for n := uint64(3); n < 100; n++ {
		connected = get(t, c, n)
		if connected.View.Snapshot.State == "connected" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if connected.View.Snapshot.State != "connected" {
		t.Fatal("fake session did not connect")
	}
	c.Close()
	c = dial(t, endpoint)
	restored := hello(t, c)
	if restored.InstanceID != initial.InstanceID || restored.View.Snapshot.SessionID != connected.View.Snapshot.SessionID || restored.View.Snapshot.Stats.RXBytes != 42 {
		t.Fatal("UI reconnect lost session")
	}
	if request(t, c, 2, Connect, map[string]any{"profile_id": id}).Status != Failed {
		t.Fatal("duplicate connect accepted")
	}
	if request(t, c, 3, DeleteProfile, map[string]any{"profile_id": id}).Status != Failed {
		t.Fatal("active profile deleted")
	}
	b, _ := Encode(map[string]any{})
	if err := WriteFrame(c, Frame{Kind: Request, Opcode: Shutdown, ID: 4, Body: b}); err != nil {
		t.Fatal(err)
	}
	responses := make(chan Frame, 1)
	go func() {
		for {
			frame, err := ReadFrame(c)
			if err != nil {
				return
			}
			if frame.Kind == Response && frame.ID == 4 {
				responses <- frame
				return
			}
		}
	}()
	select {
	case <-responses:
		t.Fatal("shutdown acknowledged before cleanup")
	case <-time.After(20 * time.Millisecond):
	}
	fake.finish()
	select {
	case response := <-responses:
		if response.Status != OK {
			t.Fatal("shutdown failed")
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown did not acknowledge cleanup")
	}
}

func TestHandshakeUnknownCommandsAndClearLogs(t *testing.T) {
	_, endpoint, _, _ := fixture(t)
	c := dial(t, endpoint)
	if request(t, c, 1, Hello, map[string]any{"api_version": 999}).Status != Failed {
		t.Fatal("incompatible version accepted")
	}
	c.Close()
	c = dial(t, endpoint)
	hello(t, c)
	if request(t, c, 2, 127, map[string]any{}).Status != Failed {
		t.Fatal("unknown command accepted")
	}
	if request(t, c, 3, ClearLogs, map[string]any{}).Status != OK {
		t.Fatal("clear failed")
	}
	if len(get(t, c, 4).View.Logs) != 0 {
		t.Fatal("logs not cleared")
	}
}

func TestRoutingIPCPersistsArraysAndReturnsConfirmedView(t *testing.T) {
	_, endpoint, _, _ := fixtureWithRouting(t, true)
	c := dial(t, endpoint)
	initial := hello(t, c)
	settings := initial.View.Routing.Settings
	settings.RUPreset = true
	settings.BypassPackages = []string{"com.example.player"}
	settings.VPNPackages = []string{"ru.sberbankmobile"}
	response := request(t, c, 2, SetRouting, map[string]any{"routing": settings})
	var confirmed View
	if response.Status != OK || Decode(response.Body, &confirmed) != nil {
		t.Fatal("routing save did not return a confirmed view")
	}
	if confirmed.View.Routing.Settings.Revision != settings.Revision+1 || !confirmed.View.Routing.Settings.RUPreset || len(confirmed.View.Routing.Settings.BypassPackages) != 1 || len(confirmed.View.Routing.Settings.VPNPackages) != 1 {
		t.Fatal("routing arrays did not cross the IPC boundary")
	}
	c.Close()
	c = dial(t, endpoint)
	restored := hello(t, c)
	if restored.View.Routing.Settings.Revision != confirmed.View.Routing.Settings.Revision || restored.View.Routing.Pending {
		t.Fatal("reattach lost routing or invented a running tunnel")
	}
	if request(t, c, 2, SetRouting, map[string]any{"routing": settings}).Status != Failed {
		t.Fatal("IPC accepted an obsolete settings revision")
	}
	if request(t, c, 3, SetRouting, map[string]any{}).Status != Failed {
		t.Fatal("IPC accepted a missing settings payload")
	}
}

func TestRoutingIPCStartsAutomaticApplyWithoutBlockingCommandsDuringCleanup(t *testing.T) {
	_, endpoint, profileID, fake := fixtureWithRouting(t, true)
	c := dial(t, endpoint)
	hello(t, c)
	if request(t, c, 2, Connect, map[string]any{"profile_id": profileID}).Status != Accepted {
		t.Fatal("Connect not accepted")
	}
	nextID := uint64(3)
	var connected View
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		connected = get(t, c, nextID)
		nextID++
		if connected.View.Snapshot.State == "connected" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if connected.View.Snapshot.State != "connected" {
		t.Fatal("fixture did not connect")
	}
	settings := connected.View.Routing.Settings
	settings.RUPreset = false
	response := request(t, c, nextID, SetRouting, map[string]any{"routing": settings})
	nextID++
	var saving View
	if response.Status != OK || Decode(response.Body, &saving) != nil || !saving.View.Routing.Pending || saving.View.Snapshot.State != "disconnecting" {
		t.Fatal("routing save did not automatically start cleanup and return its confirmed pending view")
	}
	// This command must remain responsive although the old TUN has not finished.
	if view := get(t, c, nextID); view.View.Snapshot.State != "disconnecting" {
		t.Fatal("cleanup was not still pending")
	}
	nextID++
	fake.finish()
	deadline = time.Now().Add(time.Second)
	var applied View
	for time.Now().Before(deadline) {
		applied = get(t, c, nextID)
		nextID++
		if applied.View.Snapshot.State == "connected" && applied.View.Snapshot.SessionID != connected.View.Snapshot.SessionID {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if applied.View.Snapshot.State != "connected" || applied.View.Snapshot.SessionID == connected.View.Snapshot.SessionID || applied.View.Snapshot.ProfileID != profileID || applied.View.Routing.Pending || applied.View.Routing.AppliedRevision != settings.Revision+1 {
		t.Fatal("IPC did not confirm the same profile with the new routes after cleanup")
	}
}

func TestMalformedClientCannotStopBackend(t *testing.T) {
	_, endpoint, _, _ := fixture(t)
	c := dial(t, endpoint)
	c.Write([]byte{0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	c.Close()
	c = dial(t, endpoint)
	if hello(t, c).APIVersion != 1 {
		t.Fatal("backend lost after malformed client")
	}
}
