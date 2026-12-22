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
	adapter := NewRegistrationConn(nil, netip.MustParseAddrPort("10.0.0.1:8888"), netip.MustParseAddr("192.0.2.1"), q)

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
	adapter := NewRegistrationConn(nil, netip.MustParseAddrPort("10.0.0.1:7777"), netip.MustParseAddr("192.0.2.1"), q)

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
	adapter := NewRegistrationConn(nil, original, netip.MustParseAddr("192.0.2.1"), q)

	adapter.SetAddrPort(updated)

	if got := adapter.RemoteAddr().(*net.UDPAddr).AddrPort(); got != updated {
		t.Fatalf("RemoteAddr() = %v, want %v", got, updated)
	}
}
