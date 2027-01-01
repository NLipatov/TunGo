package udp

import (
	"net"
	"net/netip"
	"sync/atomic"
)

type gsoWriter struct {
	// oob and gsoOOB tell the kernel how to send; they are never sent over the network.
	//
	//      oob:    [source IP]
	//      gsoOOB: [source IP][segment size]
	//
	// oob is used for a single UDP datagram. It is empty on the client:
	// the kernel chose the source IP when DialUDP connected the socket.
	//
	// gsoOOB is used for a batch of UDP datagrams. It is nil when GSO is not supported.
	oob, gsoOOB  []byte
	conn         *net.UDPConn
	peerAddrPort atomic.Pointer[netip.AddrPort] // zero AddrPort if conn is connected
}

func newGSOWriter(
	conn *net.UDPConn,
	oob []byte,
	peerAddrPort netip.AddrPort,
) *gsoWriter {
	g := gsoWriter{
		conn: conn,
		oob:  oob,
	}
	g.peerAddrPort.Store(&peerAddrPort)
	if supportsGSO(conn) {
		g.gsoOOB = newSegmentOOB(g.oob)
	}
	return &g
}

func (g *gsoWriter) Write(p []byte) (int, error) {
	n, _, err := g.conn.WriteMsgUDPAddrPort(p, g.oob, *g.peerAddrPort.Load())
	return n, err
}

// WriteBatch sends batch as datagrams of segmentSize bytes; only the last may
// be shorter. segmentSize must be positive. It is not safe for concurrent use.
func (g *gsoWriter) WriteBatch(batch []byte, segmentSize int) error {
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
func (g *gsoWriter) writeEach(batch []byte, size int) error {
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
// It must not be used on a connected socket: writes would fail.
func (g *gsoWriter) SetAddrPort(addr netip.AddrPort) {
	g.peerAddrPort.Store(&addr)
}
