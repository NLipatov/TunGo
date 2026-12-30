package udp

import (
	"net"
	"net/netip"
	"sync/atomic"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type registrationQueue interface {
	ReadMessage() ([]byte, error)
	Close()
}

// registrationConn adapts registrationQueue to the handshake's Read/Write interface.
//
// The destination address is stored atomically so that it can be updated
// after NAT roaming without replacing the writer in the egress pipeline.
// The source IP is fixed for the lifetime of the connection, including handshake
// replies and encrypted peer traffic.
type registrationConn struct {
	conn   *net.UDPConn
	addr   atomic.Pointer[netip.AddrPort]
	oob    []byte
	gsoOOB []byte
	queue  registrationQueue
}

func NewRegistrationConn(
	conn *net.UDPConn,
	clientAddrPort netip.AddrPort,
	serverAddr netip.Addr,
	queue registrationQueue,
) *registrationConn {
	a := &registrationConn{
		conn:  conn,
		queue: queue,
	}
	if serverAddr.Unmap().Is4() {
		a.oob = (&ipv4.ControlMessage{Src: serverAddr.Unmap().AsSlice()}).Marshal()
	} else {
		a.oob = (&ipv6.ControlMessage{Src: serverAddr.AsSlice()}).Marshal()
	}
	a.addr.Store(&clientAddrPort)
	if supportsGSO(conn) {
		a.gsoOOB = newSegmentOOB(a.oob)
	}
	return a
}

func (t *registrationConn) ReadMessage() ([]byte, error) {
	return t.queue.ReadMessage()
}

// WriteBatch sends batch as datagrams of segmentSize bytes; only the last may
// be shorter. segmentSize must be positive. It is not safe for concurrent use.
func (t *registrationConn) WriteBatch(batch []byte, segmentSize int) error {
	// single datagram
	if len(batch) <= segmentSize {
		_, err := t.Write(batch)
		return err
	}
	// GSO not supported
	if t.gsoOOB == nil {
		return t.writeEach(batch, segmentSize)
	}
	putSegmentSize(t.gsoOOB, segmentSize)
	_, _, err := t.conn.WriteMsgUDPAddrPort(batch, t.gsoOOB, *t.addr.Load())
	if isGSORejected(err) {
		t.gsoOOB = nil // disables GSO for peer
		return t.writeEach(batch, segmentSize)
	}
	return err
}

// writeEach sends every datagram even if some fail, and returns the first error.
func (t *registrationConn) writeEach(batch []byte, size int) error {
	// err is most likely to be the same.
	var firstErr error
	remaining := batch
	for len(remaining) > 0 {
		n := min(len(remaining), size)
		packet := remaining[:n]
		if _, err := t.Write(packet); err != nil && firstErr == nil {
			firstErr = err
		}
		remaining = remaining[n:]
	}
	return firstErr
}

func (t *registrationConn) Write(p []byte) (int, error) {
	n, _, err := t.conn.WriteMsgUDPAddrPort(p, t.oob, *t.addr.Load())
	return n, err
}

func (t *registrationConn) Close() error {
	// The server owns the shared socket; the registrar owns the queue.
	t.queue.Close()
	return nil
}

// SetAddrPort atomically updates the destination address after NAT roaming.
func (t *registrationConn) SetAddrPort(addr netip.AddrPort) {
	t.addr.Store(&addr)
}

func (t *registrationConn) RemoteAddr() net.Addr {
	return net.UDPAddrFromAddrPort(*t.addr.Load())
}
