package udp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"tungo/internal/client/keepalive"
	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	"tungo/internal/protocol/servicepacket"
)

func TestNew_SendsTunPacketsOverUDPConn(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP() error = %v", err)
	}
	defer func() { _ = server.Close() }()
	conn, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP() error = %v", err)
	}
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	vpnAddr := netip.MustParseAddr("10.0.0.2")
	packet := testIPv4Pkt(vpnAddr)
	sent := false
	tun := testTun{
		fakeReader: &fakeReader{readFunc: func(p []byte) (int, error) {
			if !sent {
				sent = true
				return copy(p, packet), nil
			}
			<-ctx.Done()
			return 0, ctx.Err()
		}},
		fakeWriter: &fakeWriter{},
	}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	client := New(
		ctx,
		conn,
		tun,
		&tunhandlerTestRakeCrypto{prefix: []byte("e:")},
		newTestRekeyCoordinator(ctrl),
		map[netip.Addr]struct{}{vpnAddr: {}},
		settings.DefaultMTU,
		nil,
	)

	done := make(chan error, 1)
	go func() { done <- client.Run() }()

	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline() error = %v", err)
	}
	buf := make([]byte, 1500)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatalf("server Read() error = %v", err)
	}
	got := buf[:n]
	if wantLen := len("e:") + chacha20.UDPPayloadOffset + len(packet); len(got) != wantLen ||
		!bytes.HasPrefix(got, []byte("e:")) || !bytes.HasSuffix(got, packet) {
		t.Fatalf("server received %x, want encrypted header and payload %x", got, packet)
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
}

func newBlockingTestClient() (*Client, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	blockedRead := func([]byte) (int, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	}

	tun := newTunHandler(
		ctx,
		newTestTun(blockedRead),
		nil,
		nil,
		nil,
		settings.DefaultMTU,
	)
	ka := keepalive.New(
		ctx,
		discardPings{},
		make([]byte, chacha20.UDPPayloadOffset+servicepacket.HeaderLen),
		chacha20.UDPPayloadOffset,
		nil,
	)
	transport := newActivityTestTransportHandler(
		ctx,
		&fakeReader{readFunc: blockedRead},
		&fakeWriter{},
		&thTestCrypto{},
		testTransportRekey{},
		settings.DefaultMTU,
		ka,
	)
	return &Client{ctx: ctx, tun: tun, transport: transport, keepalive: ka}, cancel
}

// livenessTick is how often keepalive checks the session.
const livenessTick = time.Second

func TestClientRun_ChecksLivenessWhileReadsAreBlocked(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		client, cancel := newBlockingTestClient()
		defer cancel()

		done := make(chan error, 1)
		go func() { done <- client.Run() }()

		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "server unreachable") {
				t.Fatalf("Run() error = %v, want server unreachable", err)
			}
		case <-time.After(settings.PingRestartTimeout + 2*livenessTick):
			t.Fatal("Run did not check liveness while reads were blocked")
		}
	})
}

func TestClientRun_ContinuesAfterHealthyLivenessTick(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		client, cancel := newBlockingTestClient()
		done := make(chan error, 1)
		go func() { done <- client.Run() }()

		time.Sleep(livenessTick + 100*time.Millisecond)
		select {
		case err := <-done:
			cancel()
			t.Fatalf("Run returned after a healthy liveness tick: %v", err)
		default:
		}

		cancel()
		synctest.Wait()
		select {
		case <-done: //nolint: errcheck
		default:
			t.Fatal("Run did not stop after context cancellation")
		}
	})
}

// New must wire the resume probes into keepalive: an unanswered probe ends
// the session within the probe window instead of after PingRestartTimeout.
func TestNew_UnansweredProbeEndsSession(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP() error = %v", err)
	}
	defer func() { _ = server.Close() }()
	conn, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP() error = %v", err)
	}
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	blockedRead := func([]byte) (int, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	tun := newTestTun(blockedRead)
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	probes := make(chan struct{}, 1)
	client := New(
		ctx,
		conn,
		tun,
		&tunhandlerTestRakeCrypto{prefix: []byte("e:")},
		newTestRekeyCoordinator(ctrl),
		nil,
		settings.DefaultMTU,
		probes,
	)
	done := make(chan error, 1)
	go func() { done <- client.Run() }()
	// The resume happens some time after the session started: a probe in the
	// same millisecond as the session start would count the start as activity.
	time.Sleep(100 * time.Millisecond)

	probes <- struct{}{}
	select {
	case err := <-done:
		if !errors.Is(err, keepalive.ErrProbeTimeout) {
			t.Fatalf("Run() error = %v, want keepalive.ErrProbeTimeout", err)
		}
	case <-time.After(settings.PingRestartTimeout):
		t.Fatal("unanswered probe did not end the session before PingRestartTimeout")
	}
}

// A ping must reach the server as a plain service packet, or it is never
// answered and an idle session is restarted.
func TestNew_SendsPing(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	conn, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	probes := make(chan struct{}, 1)
	client := New(
		ctx,
		conn,
		newTestTun(func([]byte) (int, error) { <-ctx.Done(); return 0, ctx.Err() }),
		&tunhandlerTestRakeCrypto{},
		newTestRekeyCoordinator(ctrl),
		nil,
		settings.DefaultMTU,
		probes,
	)
	go func() { _ = client.Run() }()

	probes <- struct{}{}
	if err := server.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	frame := buf[chacha20.UDPPayloadOffset:n]
	if kind, _, ok := servicepacket.Parse(frame); !ok || kind != servicepacket.Ping {
		t.Fatalf("server received %x, want a ping", frame)
	}
}

// Run may return on cancellation before any worker reports; every worker
// must still be able to report and exit.
func TestClientRun_CancellationLeavesNoBlockedWorkers(t *testing.T) {
	for range 50 {
		synctest.Test(t, func(t *testing.T) {
			client, cancel := newBlockingTestClient()
			done := make(chan error, 1)
			go func() { done <- client.Run() }()
			synctest.Wait()

			cancel()
			<-done //nolint:errcheck
			// synctest.Test fails if a worker stays blocked on reporting.
		})
	}
}

// discardPings stands in for the keepalive sender in tests that do not inspect pings.
type discardPings struct{}

func (discardPings) Send([]byte) error { return nil }
