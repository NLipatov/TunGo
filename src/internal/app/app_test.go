package app

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientconfig "tungo/internal/config/client"
)

func fixtureJSON(t *testing.T) []byte {
	t.Helper()
	private := make([]byte, 32)
	private[0] = 7
	key, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	public := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	data := `{"ClientID":1,"Protocol":"wss","ClientPrivateKey":"` + base64.StdEncoding.EncodeToString(private) + `","ClientPublicKey":"` + public + `","X25519PublicKey":"` + public + `","WSSettings":{"TunName":"tun0","Server":{"Domain":"example.invalid"},"Port":443,"IPv4Subnet":"10.42.0.0/24","DialTimeout":"5s"}}`
	return []byte(data)
}

func TestProfilesPersistWithoutExposingSecrets(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw := fixtureJSON(t)
	info, err := store.Import("Example", raw)
	if err != nil {
		t.Fatal(err)
	}
	if info.ID == "" || info.Name != "Example" || info.Endpoint != "wss://example.invalid:443/ws" {
		t.Fatalf("unexpected metadata: %+v", info)
	}
	encoded, _ := json.Marshal(store.List())
	if strings.Contains(string(encoded), "Key") || strings.Contains(string(encoded), "ClientID") {
		t.Fatal("metadata exposes configuration")
	}
	fileInfo, err := os.Stat(filepath.Join(dir, "profiles.json"))
	if err != nil || fileInfo.Mode().Perm() != 0600 {
		t.Fatal("profiles must be private")
	}
	loaded, err := OpenStore(dir)
	if err != nil || len(loaded.List()) != 1 || loaded.List()[0].ID != info.ID {
		t.Fatal("profile did not survive restart", err)
	}
	if _, err := loaded.Import("Duplicate", raw); err == nil {
		t.Fatal("duplicate identity accepted")
	}
	if err := loaded.Delete(info.ID); err != nil {
		t.Fatal(err)
	}
	loaded, err = OpenStore(dir)
	if err != nil || len(loaded.List()) != 0 {
		t.Fatal("deletion did not persist", err)
	}
}

func TestRejectedImportsDoNotMutateStoreOrEchoInput(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{[]byte(`{"private":"do-not-echo-this"`), []byte(`null`), []byte(strings.Repeat("x", MaxImportBytes+1)), []byte(strings.ReplaceAll(string(fixtureJSON(t)), `"wss"`, `"udp"`))} {
		_, err := store.Import("test", raw)
		if err == nil || strings.Contains(err.Error(), "do-not-echo") {
			t.Fatal("unsafe rejection", err)
		}
		if len(store.List()) != 0 {
			t.Fatal("rejection created a profile")
		}
	}
}

func TestCorruptAndInsecureStorageAreNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profiles.json")
	data := []byte("broken fixture")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(dir); err == nil {
		t.Fatal("corrupt store accepted")
	}
	actual, _ := os.ReadFile(path)
	if string(actual) != string(data) {
		t.Fatal("corrupt file overwritten")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(dir); err == nil {
		t.Fatal("world-readable secret store accepted")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStore(link); err == nil {
		t.Fatal("symlink storage accepted")
	}
}

func TestDNSCannotInjectScutilCommands(t *testing.T) {
	var config map[string]any
	if err := json.Unmarshal(fixtureJSON(t), &config); err != nil {
		t.Fatal(err)
	}
	settings := config["WSSettings"].(map[string]any)
	settings["IPv6Subnet"] = "fd42::/64"
	settings["DNSv6"] = []string{"fe80::1%zone\nremove Setup:/Network"}
	raw, _ := json.Marshal(config)
	if _, err := parseProfile(raw); err == nil {
		t.Fatal("DNS command injection accepted")
	}
}

type fixtureSession struct {
	started chan struct{}
	cleanup chan struct{}
	failure error
}

type sessionFunc func(context.Context, clientconfig.Configuration, func(Snapshot)) error

func (f sessionFunc) Run(ctx context.Context, configuration clientconfig.Configuration, update func(Snapshot)) error {
	return f(ctx, configuration, update)
}

func TestJournalIdentifiesSessionAndSeparatesRequestsFromConfirmedResults(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	profile, err := store.Import("Journal fixture", fixtureJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	started, cleanup := make(chan struct{}), make(chan struct{})
	session := sessionFunc(func(ctx context.Context, _ clientconfig.Configuration, update func(Snapshot)) error {
		update(Snapshot{State: "connected"})
		update(Snapshot{State: "connected", Stats: Stats{RXBytes: 42}})
		close(started)
		<-ctx.Done()
		<-cleanup
		return nil
	})
	service := NewService(store, session, func() {})
	defer service.Close()
	if err := service.Connect(profile.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		close(cleanup)
		t.Fatal("session did not start")
	}
	view := service.View()
	if len(view.Logs) != 3 || len(service.View().Logs) != 3 {
		close(cleanup)
		t.Fatal("statistics or reading the view duplicated connection logs")
	}
	for _, entry := range view.Logs[1:] {
		if entry.ProfileName != profile.Name || entry.SessionID != view.Snapshot.SessionID || entry.SessionID == "" {
			close(cleanup)
			t.Fatal("journal entry is not associated with its profile and session")
		}
		if _, err := time.Parse(time.RFC3339Nano, entry.Time); err != nil {
			close(cleanup)
			t.Fatal("journal timestamps must include the date")
		}
	}
	service.Disconnect()
	service.Disconnect()
	view = service.View()
	if len(view.Logs) != 4 || view.Snapshot.State != "disconnecting" {
		close(cleanup)
		t.Fatal("a repeated stop should not duplicate the pending-cleanup entry")
	}
	close(cleanup)
	service.Close()
	view = service.View()
	if len(view.Logs) != 5 || view.Snapshot.State != "disconnected" || view.Logs[4].SessionID != view.Logs[1].SessionID {
		t.Fatal("confirmed cleanup must finish the same session's journal")
	}
}

func (f fixtureSession) Run(ctx context.Context, _ clientconfig.Configuration, update func(Snapshot)) error {
	close(f.started)
	update(Snapshot{State: "connected", Addresses: []string{"10.42.0.2"}, Stats: Stats{RXBytes: 42}})
	<-ctx.Done()
	<-f.cleanup
	return f.failure
}

func TestSessionCancellationWaitsForCleanup(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	info, err := store.Import("Fixture", fixtureJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	fake := fixtureSession{make(chan struct{}), make(chan struct{}), nil}
	s := NewService(store, fake, func() {})
	if err := s.Connect(info.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case <-fake.started:
	case <-time.After(time.Second):
		t.Fatal("session did not start")
	}
	if err := s.Connect(info.ID); err == nil {
		t.Fatal("duplicate session accepted")
	}
	if err := s.Delete(info.ID); err == nil {
		t.Fatal("active profile deleted")
	}
	s.Disconnect()
	if s.View().Snapshot.State != "disconnecting" {
		t.Fatal("disconnect did not enter pending state")
	}
	closed := make(chan struct{})
	go func() { s.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("shutdown skipped cleanup")
	case <-time.After(10 * time.Millisecond):
	}
	close(fake.cleanup)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("cleanup did not complete")
	}
	if snapshot := s.View().Snapshot; snapshot.State != "disconnected" || snapshot.Error != nil {
		t.Fatalf("wrong final snapshot: %+v", snapshot)
	}
}

func TestCleanupFailureIsNotReportedAsSuccessfulDisconnect(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	info, err := store.Import("Fixture", fixtureJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	fake := fixtureSession{make(chan struct{}), make(chan struct{}), operationError("cleanup", "Не удалось восстановить DNS")}
	s := NewService(store, fake, func() {})
	if err := s.Connect(info.ID); err != nil {
		t.Fatal(err)
	}
	<-fake.started
	close(fake.cleanup)
	s.Close()
	if snapshot := s.View().Snapshot; snapshot.State != "error" || snapshot.Error == nil || snapshot.Error.Code != "cleanup" {
		t.Fatal("cleanup error hidden")
	}
	if err := s.Connect(info.ID); err == nil {
		t.Fatal("a new session must not start after unconfirmed cleanup")
	}
}

func TestStaticConfigurationsNeverUseFilesystem(t *testing.T) {
	config, err := clientconfig.Decode(fixtureJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	static := clientconfig.NewStaticConfigurations(config)
	active, err := static.Active()
	if err != nil || active.ClientID != 1 {
		t.Fatal("static config unavailable", err)
	}
	if entries, err := static.List(); err != nil || len(entries) != 0 {
		t.Fatal("GUI session considered CLI failover")
	}
	if err := static.Activate("test"); err == nil {
		t.Fatal("static activation accessed disk")
	}
	if err := static.Delete("test"); err == nil {
		t.Fatal("static deletion accessed disk")
	}
	if _, err := static.Read("test"); err == nil {
		t.Fatal("static read accessed disk")
	}
	if err := static.Import("test", string(fixtureJSON(t))); err == nil {
		t.Fatal("static import accessed disk")
	}
	if _, err := static.Read("../test"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected path access")
	}
}
