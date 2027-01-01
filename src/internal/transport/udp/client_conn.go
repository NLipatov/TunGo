package udp

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"
)

const (
	socketBufferSize = 4 * 1024 * 1024 // 4 MiB
	// maxReadSize fits any read: GRO joins datagrams up to the 16-bit UDP length limit.
	maxReadSize = 65535
)

// clientConn is the client side of a connection with the server.
type clientConn struct {
	*gsoWriter
	conn            *net.UDPConn
	oob             [1024]byte
	buffer          []byte
	writeDeadline   time.Duration
	maxDatagramSize int
	datagrams       [][]byte
}

func NewClientConn(
	conn *net.UDPConn,
	writeDeadline time.Duration,
	mtu int,
) *clientConn {
	cc := &clientConn{
		gsoWriter:       newGSOWriter(conn, nil, netip.AddrPort{}),
		conn:            conn,
		writeDeadline:   writeDeadline,
		maxDatagramSize: DatagramBudget(mtu),
		datagrams:       make([][]byte, maxSegments),
	}
	// The default buffer overflows when packets arrive in bursts.
	// A failure only costs speed: the system may limit the size.
	if err := conn.SetReadBuffer(socketBufferSize); err != nil {
		slog.Debug("failed to set the UDP read buffer", "err", err)
	}
	if EnableGRO(conn) {
		cc.buffer = make([]byte, maxReadSize)
	} else {
		cc.buffer = make([]byte, DatagramBudget(mtu))
	}
	return cc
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

func (c *clientConn) Datagrams() ([][]byte, error) {
	c.datagrams = c.datagrams[:0]
	n, oobn, _, _, err := c.conn.ReadMsgUDPAddrPort(c.buffer[:], c.oob[:])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReadFailed, err)
	}
	if n == 0 {
		return nil, nil
	}
	size := SegmentSize(c.oob[:oobn])
	if size == 0 {
		size = n // single datagram
	}
	if size > c.maxDatagramSize {
		return nil, nil // larger than any valid datagram.
	}
	remaining := c.buffer[:n]
	for len(remaining) > 0 {
		e := min(size, len(remaining))
		c.datagrams = append(c.datagrams, remaining[:e])
		remaining = remaining[e:]
	}
	return c.datagrams, nil
}

func (c *clientConn) Close() error {
	return c.conn.Close()
}
