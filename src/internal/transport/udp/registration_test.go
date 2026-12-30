package udp

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// ---------------------------
// Mocks
// ---------------------------

type mockQueue struct {
	messages [][]byte // returned in order, then io.EOF
	readErr  error    // returned instead of a message when set
	closed   bool
}

func (m *mockQueue) ReadMessage() ([]byte, error) {
	if m.readErr != nil {
		return nil, m.readErr
	}
	if len(m.messages) == 0 {
		return nil, io.EOF
	}
	msg := m.messages[0]
	m.messages = m.messages[1:]
	return msg, nil
}

func (m *mockQueue) Close() {
	m.closed = true
}

func listenRegistrationUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

// ---------------------------
// Tests
// ---------------------------

// Write should forward data to listener.WriteMsgUDPAddrPort.
func TestRegistrationConn_Write_OK(t *testing.T) {
	q := &mockQueue{}
	listener := listenRegistrationUDP(t)
	client := listenRegistrationUDP(t)
	addr := client.LocalAddr().(*net.UDPAddr).AddrPort()
	server := listener.LocalAddr().(*net.UDPAddr).AddrPort()

	adapter := NewRegistrationConn(listener, addr, server.Addr(), q)

	data := []byte{1, 2, 3, 4}

	n, err := adapter.Write(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != len(data) {
		t.Fatalf("expected %d bytes written, got %d", len(data), n)
	}

	buf := make([]byte, 16)
	n, from, err := client.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], data) || from != server {
		t.Fatalf("received %x from %s; want %x from %s", buf[:n], from, data, server)
	}
}

// Write should forward listener errors.
func TestRegistrationConn_Write_Error(t *testing.T) {
	q := &mockQueue{}
	listener := listenRegistrationUDP(t)
	addr := listener.LocalAddr().(*net.UDPAddr).AddrPort()

	adapter := NewRegistrationConn(listener, addr, addr.Addr(), q)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	n, err := adapter.Write([]byte{9, 9})
	if n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write() = %d, %v; want 0, net.ErrClosed", n, err)
	}
}

// ReadMessage returns the queue's message as it is.
func TestRegistrationConn_ReadMessage_OK(t *testing.T) {
	q := &mockQueue{messages: [][]byte{{0xaa, 0xbb, 0xcc}}}
	adapter := NewRegistrationConn(listenRegistrationUDP(t), netip.MustParseAddrPort("10.0.0.1:8888"), netip.MustParseAddr("192.0.2.1"), q)

	msg, err := adapter.ReadMessage()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(msg, []byte{0xaa, 0xbb, 0xcc}) {
		t.Fatalf("data mismatch: %x", msg)
	}
}

// ReadMessage forwards errors from the queue.
func TestRegistrationConn_ReadMessage_Error(t *testing.T) {
	q := &mockQueue{readErr: io.EOF}
	adapter := NewRegistrationConn(listenRegistrationUDP(t), netip.MustParseAddrPort("10.0.0.1:7777"), netip.MustParseAddr("192.0.2.1"), q)

	if _, err := adapter.ReadMessage(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

// Close closes the registration's queue but not the shared UDP socket.
func TestRegistrationConn_Close_ClosesQueueOnly(t *testing.T) {
	q := &mockQueue{}
	listener := listenRegistrationUDP(t)
	addr := netip.MustParseAddrPort("10.0.0.1:6666")

	adapter := NewRegistrationConn(listener, addr, netip.MustParseAddr("192.0.2.1"), q)

	err := adapter.Close()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !q.closed {
		t.Fatal("Close must close the registration queue")
	}

	if err := listener.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("shared UDP socket was closed by adapter: %v", err)
	}
}

func TestRegistrationConn_SetAddrPort(t *testing.T) {
	q := &mockQueue{}
	original := netip.MustParseAddrPort("10.0.0.1:9999")
	updated := netip.MustParseAddrPort("10.0.0.2:8888")
	adapter := NewRegistrationConn(listenRegistrationUDP(t), original, netip.MustParseAddr("192.0.2.1"), q)

	adapter.SetAddrPort(updated)

	if got := adapter.RemoteAddr().(*net.UDPAddr).AddrPort(); got != updated {
		t.Fatalf("RemoteAddr() = %v, want %v", got, updated)
	}
}

func newTestBatch(segmentSize, total int) []byte {
	batch := make([]byte, total)
	for i := range batch {
		batch[i] = byte(i/segmentSize + 1)
	}
	return batch
}

// requireDatagrams checks that conn receives batch split into segmentSize datagrams.
func requireDatagrams(t *testing.T, conn *net.UDPConn, batch []byte, segmentSize int, source netip.Addr) {
	t.Helper()
	buf := make([]byte, 65535)
	for i := 0; len(batch) > 0; i++ {
		want := batch[:min(segmentSize, len(batch))]
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("datagram %d: got %d bytes, want %d or content differs", i, n, len(want))
		}
		if from.Addr().Unmap() != source {
			t.Fatalf("datagram %d: source %s, want %s", i, from.Addr(), source)
		}
		batch = batch[len(want):]
	}
}

func TestRegistrationConn_WriteBatch(t *testing.T) {
	batches := []struct {
		name               string
		segmentSize, total int
	}{
		{"single datagram", 1400, 1400},
		{"single short datagram", 1400, 300},
		{"equal datagrams", 1400, 1400 * 10},
		{"short last datagram", 1400, 1400*9 + 1},
		{"smaller segment size", 88, 88 * 64},
	}
	for _, gso := range []bool{true, false} {
		name := "default"
		if !gso {
			name = "without GSO"
		}
		t.Run(name, func(t *testing.T) {
			listener := listenRegistrationUDP(t)
			client := listenRegistrationUDP(t)
			server := listener.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
			// One connection sends all batches, so the segment size must be updated between them.
			adapter := NewRegistrationConn(listener, client.LocalAddr().(*net.UDPAddr).AddrPort(), server, &mockQueue{})
			if !gso {
				adapter.gsoOOB = nil
			}
			for _, tt := range batches {
				t.Run(tt.name, func(t *testing.T) {
					batch := newTestBatch(tt.segmentSize, tt.total)
					if err := adapter.WriteBatch(batch, tt.segmentSize); err != nil {
						t.Fatal(err)
					}
					requireDatagrams(t, client, batch, tt.segmentSize, server)
				})
			}
		})
	}
}

func TestRegistrationConn_WriteBatch_UsesUpdatedAddr(t *testing.T) {
	listener := listenRegistrationUDP(t)
	original := listenRegistrationUDP(t)
	updated := listenRegistrationUDP(t)
	server := listener.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	adapter := NewRegistrationConn(listener, original.LocalAddr().(*net.UDPAddr).AddrPort(), server, &mockQueue{})
	adapter.SetAddrPort(updated.LocalAddr().(*net.UDPAddr).AddrPort())

	batch := newTestBatch(100, 300)
	if err := adapter.WriteBatch(batch, 100); err != nil {
		t.Fatal(err)
	}
	requireDatagrams(t, updated, batch, 100, server)
}

// A failed datagram must neither stop the rest nor be hidden by a later success.
func TestRegistrationConn_WriteBatch_PartialFailure(t *testing.T) {
	const tooLarge = 65508 // one byte over the largest IPv4 UDP payload
	listener := listenRegistrationUDP(t)
	client := listenRegistrationUDP(t)
	server := listener.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	adapter := NewRegistrationConn(listener, client.LocalAddr().(*net.UDPAddr).AddrPort(), server, &mockQueue{})

	batch := newTestBatch(tooLarge, tooLarge+10)
	if err := adapter.WriteBatch(batch, tooLarge); err == nil {
		t.Fatal("WriteBatch() must report the failed datagram")
	}
	requireDatagrams(t, client, batch[tooLarge:], tooLarge, server)
}

func TestRegistrationConn_WriteBatch_ClosedSocket(t *testing.T) {
	listener := listenRegistrationUDP(t)
	addr := listener.LocalAddr().(*net.UDPAddr).AddrPort()
	adapter := NewRegistrationConn(listener, addr, addr.Addr(), &mockQueue{})
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	if err := adapter.WriteBatch(newTestBatch(100, 300), 100); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteBatch() = %v, want net.ErrClosed", err)
	}
}
