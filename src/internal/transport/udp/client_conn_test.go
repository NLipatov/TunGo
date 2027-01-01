package udp

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"tungo/internal/config/settings"
)

// helper: returns client-side adapter and matching UDP server socket
func newPair(tb testing.TB) (*clientConn, *net.UDPConn) {
	tb.Helper()

	server, err := net.ListenUDP("udp", nil)
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}

	client, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		tb.Fatalf("dial: %v", err)
	}

	// Keep writes bounded; reads are interrupted by closing the connection.
	ad := NewClientConn(client, time.Second, settings.MaximumMTU)
	return ad, server
}

func TestWriteReadHappy(t *testing.T) {
	ad, srv := newPair(t)
	defer func(ad *clientConn) {
		_ = ad.Close()
	}(ad)
	defer func(srv *net.UDPConn) {
		_ = srv.Close()
	}(srv)

	msg := []byte("hello")

	// write to server
	if n, err := ad.Write(msg); err != nil || n != len(msg) {
		t.Fatalf("Write = (%d,%v), want (%d,nil)", n, err, len(msg))
	}

	// server receives the packet
	buf := make([]byte, 10)
	_ = srv.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := srv.ReadFromUDP(buf); err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("server got (%q,%v)", buf[:n], err)
	}

	// echo back to client
	go func() {
		_, _ = srv.WriteToUDP(msg, ad.conn.LocalAddr().(*net.UDPAddr))
	}()

	readBuf := make([]byte, 10)
	if n, err := ad.Read(readBuf); err != nil || string(readBuf[:n]) != "hello" {
		t.Fatalf("Read = (%q,%v)", readBuf[:n], err)
	}
}

func TestReadShortBuffer(t *testing.T) {
	ad, srv := newPair(t)
	defer func(ad *clientConn) {
		_ = ad.Close()
	}(ad)
	defer func(srv *net.UDPConn) {
		_ = srv.Close()
	}(srv)

	_, _ = srv.WriteToUDP([]byte("oversize"), ad.conn.LocalAddr().(*net.UDPAddr))

	tiny := make([]byte, 1)
	if n, err := ad.Read(tiny); !errors.Is(err, io.ErrShortBuffer) || n != 0 {
		t.Fatalf("want io.ErrShortBuffer, got (%d,%v)", n, err)
	}
}

func TestWriteAfterClose(t *testing.T) {
	ad, _ := newPair(t)
	_ = ad.Close()

	if _, err := ad.Write([]byte("x")); err == nil {
		t.Fatalf("expected error after Close")
	}
	if err := ad.WriteBatch([]byte("xy"), 1); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteBatch after Close = %v, want net.ErrClosed", err)
	}
}

func TestReadFastPath(t *testing.T) {
	ad, srv := newPair(t)
	defer func() { _ = ad.Close() }()
	defer func() { _ = srv.Close() }()

	msg := bytes.Repeat([]byte{0xa5}, DatagramBudget(settings.MaximumMTU))
	if _, err := srv.WriteToUDP(msg, ad.conn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("server write: %v", err)
	}

	buffer := make([]byte, len(msg))
	if n, err := ad.Read(buffer); err != nil || !bytes.Equal(buffer[:n], msg) {
		t.Fatalf("Read = (%d bytes, %v), want full %d-byte datagram", n, err, len(msg))
	}
}

func TestClientConn_WriteBatch(t *testing.T) {
	for _, gso := range []bool{true, false} {
		name := "default"
		if !gso {
			name = "without GSO"
		}
		t.Run(name, func(t *testing.T) {
			ad, server := newLoopbackPair(t, time.Second)
			if !gso {
				ad.gsoOOB = nil
			}
			enabled := ad.gsoOOB != nil
			source := ad.conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
			for _, total := range []int{300, 1400, 1400*9 + 1} {
				batch := newTestBatch(1400, total)
				if err := ad.WriteBatch(batch, 1400); err != nil {
					t.Fatal(err)
				}
				requireDatagrams(t, server, batch, 1400, source)
			}
			if enabled && ad.gsoOOB == nil {
				t.Fatal("kernel rejected the GSO batch")
			}
		})
	}
}

// Every write must get its own deadline: an old one must not fail it.
func TestClientConn_WritesExtendDeadline(t *testing.T) {
	batch := newTestBatch(100, 300)
	for _, tt := range []struct {
		name  string
		write func(*clientConn) error
	}{
		{"Write", func(c *clientConn) error { _, err := c.Write(batch[:100]); return err }},
		{"WriteBatch", func(c *clientConn) error { return c.WriteBatch(batch, 100) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ad, _ := newLoopbackPair(t, time.Minute)
			if err := ad.conn.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := tt.write(ad); err != nil {
				t.Fatalf("the previous deadline was not extended: %v", err)
			}
		})
	}
}

// newLoopbackPair returns a client connected to a loopback server socket.
func newLoopbackPair(t *testing.T, writeDeadline time.Duration) (*clientConn, *net.UDPConn) {
	t.Helper()
	server := listenRegistrationUDP(t)
	conn, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return NewClientConn(conn, writeDeadline, testMTU), server
}

func TestReadAfterClose(t *testing.T) {
	ad, srv := newPair(t)
	defer func() { _ = srv.Close() }()
	if err := ad.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	if _, err := ad.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected read error after close")
	}
}

func TestMain(m *testing.M) {
	// small pause to avoid flakiness on slow CI runners
	time.Sleep(10 * time.Millisecond)
	os.Exit(m.Run())
}
