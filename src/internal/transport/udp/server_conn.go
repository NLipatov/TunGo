package udp

import (
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type registrationQueue interface {
	ReadMessage() ([]byte, error)
	Close()
}

// serverConn is the server side of a connection with one client.
// All clients share the same server UDP socket.
type serverConn struct {
	queue registrationQueue
	*gsoWriter
}

func NewServerConn(
	conn *net.UDPConn,
	peerAddrPort netip.AddrPort,
	serverAddr netip.Addr,
	queue registrationQueue,
) *serverConn {
	var oob []byte
	if serverAddr.Unmap().Is4() {
		oob = (&ipv4.ControlMessage{Src: serverAddr.Unmap().AsSlice()}).Marshal()
	} else {
		oob = (&ipv6.ControlMessage{Src: serverAddr.AsSlice()}).Marshal()
	}
	a := &serverConn{
		queue:     queue,
		gsoWriter: newGSOWriter(conn, oob, peerAddrPort),
	}
	return a
}

func (s *serverConn) ReadMessage() ([]byte, error) {
	return s.queue.ReadMessage()
}

func (s *serverConn) Close() error {
	// The server owns the shared socket; the registrar owns the queue.
	s.queue.Close()
	return nil
}

func (s *serverConn) RemoteAddr() net.Addr {
	return net.UDPAddrFromAddrPort(*s.peerAddrPort.Load())
}
