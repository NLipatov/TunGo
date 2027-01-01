package udp

import (
	"io"
	"net"
	"net/netip"
	"time"
)

// clientConn is the client side of a connection with the server.
type clientConn struct {
	*gsoWriter
	conn          *net.UDPConn
	buffer        []byte
	writeDeadline time.Duration
}

func NewClientConn(
	conn *net.UDPConn,
	writeDeadline time.Duration,
	mtu int,
) *clientConn {
	return &clientConn{
		gsoWriter:     newGSOWriter(conn, nil, netip.AddrPort{}),
		conn:          conn,
		writeDeadline: writeDeadline,
		buffer:        make([]byte, DatagramBudget(mtu)),
	}
}

func (c *clientConn) Write(buffer []byte) (int, error) {
	if err := c.extendWriteDeadline(); err != nil {
		return 0, err
	}
	return c.gsoWriter.Write(buffer)
}

func (c *clientConn) WriteBatch(batch []byte, segmentSize int) error {
	if err := c.extendWriteDeadline(); err != nil {
		return err
	}
	return c.gsoWriter.WriteBatch(batch, segmentSize)
}

func (c *clientConn) extendWriteDeadline() error {
	deadline := time.Time{}
	if c.writeDeadline > 0 {
		deadline = time.Now().Add(c.writeDeadline)
	}
	return c.conn.SetWriteDeadline(deadline)
}

func (c *clientConn) Read(buffer []byte) (int, error) {
	// Fast path: packet-loop buffers are already max-sized, so read directly
	// into caller memory and avoid an extra copy.
	if len(buffer) >= len(c.buffer) {
		n, _, _, _, err := c.conn.ReadMsgUDPAddrPort(buffer[:len(c.buffer)], nil)
		if err != nil {
			return 0, err
		}
		return n, nil
	}

	n, _, _, _, err := c.conn.ReadMsgUDPAddrPort(c.buffer[:], nil)
	if err != nil {
		return 0, err
	}

	if len(buffer) < n {
		return 0, io.ErrShortBuffer
	}

	copy(buffer, c.buffer[:n])
	return n, nil
}

func (c *clientConn) Close() error {
	return c.conn.Close()
}
