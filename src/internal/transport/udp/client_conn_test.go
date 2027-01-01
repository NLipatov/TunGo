package udp

import (
	"bytes"
	"errors"
	"net"
	"os"
	"slices"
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

	requireRead(t, ad, msg)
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

// requireRead checks that the next read of c returns exactly the want datagrams.
func requireRead(t *testing.T, c *clientConn, want ...[]byte) {
	t.Helper()
	if err := c.conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got, err := c.Datagrams()
	if err != nil {
		t.Fatalf("Datagrams() error = %v", err)
	}
	if !slices.EqualFunc(got, want, bytes.Equal) {
		t.Fatalf("Datagrams() returned %d datagrams, want %d or content differs", len(got), len(want))
	}
}

func TestClientConn_Datagrams(t *testing.T) {
	largest := bytes.Repeat([]byte{0xa5}, DatagramBudget(testMTU))
	short := []byte("short")
	for _, tt := range []struct {
		name string
		sent []byte
		want [][]byte
	}{
		{"largest valid", largest, [][]byte{largest}},
		{"empty", nil, nil},
		{"larger than valid", append(slices.Clone(largest), 1), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, server := newLoopbackPair(t, time.Second)
			// With GRO the buffer is larger than a valid datagram; do the same everywhere.
			client.buffer = make([]byte, maxReadSize)
			for _, datagram := range [][]byte{tt.sent, short} {
				if _, err := server.WriteToUDP(datagram, client.conn.LocalAddr().(*net.UDPAddr)); err != nil {
					t.Fatal(err)
				}
			}
			requireRead(t, client, tt.want...)
			// The next read works and returns nothing left from the previous one.
			requireRead(t, client, short)
		})
	}
}

// Datagrams runs for every packet of a session, so it must not allocate.
func TestClientConn_DatagramsDoesNotAllocate(t *testing.T) {
	client, server := newLoopbackPair(t, time.Second)
	address := client.conn.LocalAddr().(*net.UDPAddr).AddrPort()
	datagram := make([]byte, testMTU)
	requireNoReadAllocs(t, client, func() error {
		_, err := server.WriteToUDPAddrPort(datagram, address)
		return err
	})
}

// requireNoReadAllocs checks that send and the read of what it sent do not allocate.
func requireNoReadAllocs(t *testing.T, c *clientConn, send func() error) {
	t.Helper()
	if err := c.conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var err error
	allocs := testing.AllocsPerRun(100, func() {
		if err == nil {
			err = send()
		}
		if err == nil {
			_, err = c.Datagrams()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if allocs != 0 {
		t.Fatalf("a read allocates %v times, want 0", allocs)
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

	if _, err := ad.Datagrams(); !errors.Is(err, ErrReadFailed) || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Datagrams() after Close = %v, want ErrReadFailed and net.ErrClosed", err)
	}
}

func TestMain(m *testing.M) {
	// small pause to avoid flakiness on slow CI runners
	time.Sleep(10 * time.Millisecond)
	os.Exit(m.Run())
}
