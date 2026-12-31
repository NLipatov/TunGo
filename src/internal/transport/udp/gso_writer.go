package udp

import (
	"net"
	"net/netip"
	"sync/atomic"
)

type GSOWriter struct {
	conn         *net.UDPConn
	oob          []byte
	gsoOOB       []byte                         // gsoOOB is nil when GSO is not supported
	peerAddrPort atomic.Pointer[netip.AddrPort] // zero AddrPort if conn is connected
}

func NewGSOWriter(
	conn *net.UDPConn,
	oob []byte,
	peerAddrPort netip.AddrPort,
) *GSOWriter {
	g := GSOWriter{
		conn: conn,
	}
	g.oob = oob
	g.peerAddrPort.Store(&peerAddrPort)
	if supportsGSO(conn) {
		g.gsoOOB = newSegmentOOB(g.oob)
	}
	return &g
}

func (g *GSOWriter) Write(p []byte) (int, error) {
	n, _, err := g.conn.WriteMsgUDPAddrPort(p, g.oob, *g.peerAddrPort.Load())
	return n, err
}

// WriteBatch sends batch as datagrams of segmentSize bytes; only the last may
// be shorter. segmentSize must be positive. It is not safe for concurrent use.
func (g *GSOWriter) WriteBatch(batch []byte, segmentSize int) error {
	// single datagram
	if len(batch) <= segmentSize {
		_, err := g.Write(batch)
		return err
	}
	// GSO not supported
	if g.gsoOOB == nil {
		return g.writeEach(batch, segmentSize)
	}
	putSegmentSize(g.gsoOOB, segmentSize)
	_, _, err := g.conn.WriteMsgUDPAddrPort(batch, g.gsoOOB, *g.peerAddrPort.Load())
	if isGSORejected(err) {
		g.gsoOOB = nil // disables GSO for peer
		return g.writeEach(batch, segmentSize)
	}
	return err
}

// writeEach sends every datagram even if some fail, and returns the first error.
func (g *GSOWriter) writeEach(batch []byte, size int) error {
	// err is most likely to be the same.
	var firstErr error
	remaining := batch
	for len(remaining) > 0 {
		n := min(len(remaining), size)
		packet := remaining[:n]
		if _, err := g.Write(packet); err != nil && firstErr == nil {
			firstErr = err
		}
		remaining = remaining[n:]
	}
	return firstErr
}

// SetAddrPort atomically updates the destination address after NAT roaming.
func (g *GSOWriter) SetAddrPort(addr netip.AddrPort) {
	g.peerAddrPort.Store(&addr)
}
