package tcp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tungo/internal/client/keepalive"
	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
	tcptransport "tungo/internal/transport/tcp"
)

// testConn is a client connection whose peer never answers. Reads block
// until ctx ends or the conn closes. Writes are recorded on writes, or, with
// stall set, block until Close, like a socket whose peer stopped reading.
type testConn struct {
	net.Conn
	ctx       context.Context
	stall     bool
	writes    chan []byte
	closed    chan struct{}
	closeOnce sync.Once
}

func newTestConn(ctx context.Context, stall bool) *testConn {
	return &testConn{ctx: ctx, stall: stall, writes: make(chan []byte, 64), closed: make(chan struct{})}
}

func (c *testConn) Read([]byte) (int, error) {
	select {
	case <-c.ctx.Done():
		return 0, c.ctx.Err()
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *testConn) Write(p []byte) (int, error) {
	if c.stall {
		<-c.closed
		return 0, net.ErrClosed
	}
	select {
	case c.writes <- bytes.Clone(p):
	default:
	}
	return len(p), nil
}

func (c *testConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

// oneThenBlockReader returns packet once, then blocks until ctx ends.
type oneThenBlockReader struct {
	ctx    context.Context
	packet []byte
	read   bool
}

func (r *oneThenBlockReader) Read(p []byte) (int, error) {
	if !r.read && r.packet != nil {
		r.read = true
		return copy(p, r.packet), nil
	}
	<-r.ctx.Done()
	return 0, r.ctx.Err()
}

// newTestClient runs over conn; the TUN yields tunPacket once, if set, and
// then stays silent.
func newTestClient(t *testing.T, ctx context.Context, conn net.Conn, tunPacket []byte, probes <-chan struct{}) *Client {
	t.Helper()
	framed, err := tcptransport.NewFramedConn(conn, tcptransport.FrameBudget(settings.DefaultEthernetMTU))
	if err != nil {
		t.Fatal(err)
	}
	tun := struct {
		io.Reader
		io.Writer
	}{&oneThenBlockReader{ctx: ctx, packet: tunPacket}, io.Discard}
	return New(
		ctx,
		framed,
		tun,
		&TransportHandlerMockCrypto{},
		testTransportRekey{},
		nil,
		settings.DefaultEthernetMTU,
		probes,
	)
}

// wireFrame is what the client writes for plaintext: one LP frame holding the
// epoch prefix and plaintext, which the test crypto passes through unchanged.
func wireFrame(plaintext []byte) []byte {
	frame := append(make([]byte, chacha20.TCPEpochPrefixSize), plaintext...)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(frame))), frame...)
}

// New must wire the resume probes into keepalive: an unanswered probe ends
// the session within the probe window instead of after PingRestartTimeout.
func TestClientRun_UnansweredProbeEndsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probes := make(chan struct{}, 1)
		client := newTestClient(t, t.Context(), newTestConn(t.Context(), false), nil, probes)
		done := make(chan error, 1)
		go func() { done <- client.Run() }()
		time.Sleep(100 * time.Millisecond)

		probedAt := time.Now()
		probes <- struct{}{}
		if err := <-done; !errors.Is(err, keepalive.ErrProbeTimeout) {
			t.Fatalf("Run() error = %v, want keepalive.ErrProbeTimeout", err)
		}
		if elapsed := time.Since(probedAt); elapsed >= settings.PingRestartTimeout {
			t.Fatalf("unanswered probe ended the session after %s, want before PingRestartTimeout", elapsed)
		}
	})
}

// Run may return on cancellation before any worker reports; every worker
// must still be able to report and exit.
func TestClientRun_CancellationLeavesNoBlockedWorkers(t *testing.T) {
	for range 50 {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			client := newTestClient(t, ctx, newTestConn(ctx, false), nil, nil)
			done := make(chan error, 1)
			go func() { done <- client.Run() }()
			synctest.Wait()

			cancel()
			<-done //nolint:errcheck
			// synctest.Test fails if a worker stays blocked on reporting.
		})
	}
}

// The sender reserves the epoch prefix itself: keepalive must hand it a bare
// ping, or the server reads two prefixes and drops the ping.
func TestClientRun_IdlePingIsBarePingPacket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := newTestConn(t.Context(), false)
		client := newTestClient(t, t.Context(), conn, nil, nil)
		go func() { _ = client.Run() }()

		time.Sleep(settings.PingInterval + 2*time.Second)
		synctest.Wait()

		ping := make([]byte, servicepacket.HeaderLen)
		if _, err := servicepacket.Put(ping, servicepacket.Ping, nil); err != nil {
			t.Fatal(err)
		}
		select {
		case written := <-conn.writes:
			if want := wireFrame(ping); !bytes.Equal(written, want) {
				t.Fatalf("idle ping on the wire = %x, want %x", written, want)
			}
		default:
			t.Fatal("no ping written after PingInterval of silence")
		}
	})
}

// A TUN packet reaches the wire as exactly one LP frame: the connection's
// framing adapter is the only layer that adds a length prefix.
func TestClientRun_PacketReachesWireAsOneFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		packet := []byte{0x45, 0x01, 0x02, 0x03}
		conn := newTestConn(t.Context(), false)
		client := newTestClient(t, t.Context(), conn, packet, nil)
		go func() { _ = client.Run() }()
		synctest.Wait()

		select {
		case written := <-conn.writes:
			if want := wireFrame(packet); !bytes.Equal(written, want) {
				t.Fatalf("packet on the wire = %x, want one frame %x", written, want)
			}
		default:
			t.Fatal("TUN packet was not written")
		}
	})
}

// A write that never completes, as when the server stops reading, must not
// stall keepalive: the client still gives up on a silent server after
// PingRestartTimeout instead of hanging on the blocked write.
func TestClientRun_StalledWriteDoesNotBlockKeepalive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := newTestConn(t.Context(), true)
		client := newTestClient(t, t.Context(), conn, []byte{0x45, 0x01}, nil)
		start := time.Now()

		err := client.Run()

		if err == nil || errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want the keepalive giving up on a silent server", err)
		}
		if elapsed := time.Since(start); elapsed > settings.PingRestartTimeout+2*time.Second {
			t.Fatalf("Run returned after %s, want within PingRestartTimeout", elapsed)
		}
	})
}
