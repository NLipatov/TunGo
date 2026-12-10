package udp

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

// recordingConn records every datagram written and fails the write with
// index failAt (-1 never fails).
type recordingConn struct {
	net.Conn
	datagrams [][]byte
	failAt    int
	readData  []byte
	remote    net.Addr
}

var errTestWrite = errors.New("test write failure")

func (c *recordingConn) Write(b []byte) (int, error) {
	if len(c.datagrams) == c.failAt {
		return 0, errTestWrite
	}
	c.datagrams = append(c.datagrams, bytes.Clone(b))
	return len(b), nil
}

func (c *recordingConn) Read(b []byte) (int, error) { return copy(b, c.readData), nil }
func (c *recordingConn) RemoteAddr() net.Addr       { return c.remote }

func newRecordingConn() *recordingConn {
	return &recordingConn{
		failAt: -1,
		remote: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:9090")),
	}
}

// assembleDatagrams strips the tag from every datagram and feeds the
// fragments to a fresh assembler, as the server's registration queue does.
func assembleDatagrams(t *testing.T, datagrams [][]byte) []byte {
	t.Helper()
	var a Assembler
	for i, d := range datagrams {
		if len(d) == 0 || d[0] != DatagramKindFragment {
			t.Fatalf("datagram %d is not tagged with DatagramKindFragment: %x", i, d[:min(len(d), 4)])
		}
		msg, done, err := a.Assemble(d[1:])
		if err != nil {
			t.Fatalf("Assemble(datagram %d) error = %v", i, err)
		}
		if done != (i == len(datagrams)-1) {
			t.Fatalf("Assemble(datagram %d) done = %v", i, done)
		}
		if done {
			return msg
		}
	}
	t.Fatal("no datagrams written")
	return nil
}

func TestMaxHandshakeDatagramSize_IsIPv6MinimumUDPPayload(t *testing.T) {
	if MaxHandshakeDatagramSize != 1232 {
		t.Fatalf("MaxHandshakeDatagramSize = %d, want 1232 (1280 - 40 - 8)", MaxHandshakeDatagramSize)
	}
}

func TestFragmentedConn_WriteSendsTaggedFragmentsWithinBudget(t *testing.T) {
	for _, size := range []int{1, 100, MaxHandshakeDatagramSize, 1337, MaxFragmentedMessageSize} {
		conn := newRecordingConn()
		msg := testData(size)

		n, err := NewFragmentedConn(conn).Write(msg)
		if err != nil {
			t.Fatalf("size %d: Write() error = %v", size, err)
		}
		if n != len(msg) {
			t.Fatalf("size %d: Write() = %d, want len(msg) %d", size, n, len(msg))
		}
		for i, d := range conn.datagrams {
			if len(d) > MaxHandshakeDatagramSize {
				t.Fatalf("size %d: datagram %d is %d bytes, exceeds %d", size, i, len(d), MaxHandshakeDatagramSize)
			}
		}
		if got := assembleDatagrams(t, conn.datagrams); !bytes.Equal(got, msg) {
			t.Fatalf("size %d: assembled message differs from the written one", size)
		}
	}
}

// IKhfs msg1 (1337 bytes) takes exactly two datagrams: one full, one tail.
func TestFragmentedConn_Msg1TakesTwoDatagrams(t *testing.T) {
	conn := newRecordingConn()
	if _, err := NewFragmentedConn(conn).Write(testData(1337)); err != nil {
		t.Fatal(err)
	}
	if len(conn.datagrams) != 2 {
		t.Fatalf("got %d datagrams, want 2", len(conn.datagrams))
	}
	if got := len(conn.datagrams[0]); got != MaxHandshakeDatagramSize {
		t.Fatalf("first datagram is %d bytes, want the full budget %d", got, MaxHandshakeDatagramSize)
	}
}

// Every Write is a new send with a fresh id, so a retried msg1 (after a
// cookie reply) never mixes with the leftovers of the previous one.
func TestFragmentedConn_EachWriteUsesFreshID(t *testing.T) {
	conn := newRecordingConn()
	fc := NewFragmentedConn(conn)
	msg := testData(1337)
	first := byte(0)
	for i := range 65 {
		conn.datagrams = nil
		if _, err := fc.Write(msg); err != nil {
			t.Fatal(err)
		}
		id := conn.datagrams[0][1] // [tag][id]...
		if i == 0 {
			first = id
			continue
		}
		if id != first {
			return
		}
	}
	t.Fatal("65 writes used the same id")
}

func TestFragmentedConn_WriteFailureIsReported(t *testing.T) {
	for _, failAt := range []int{0, 1} {
		conn := newRecordingConn()
		conn.failAt = failAt

		n, err := NewFragmentedConn(conn).Write(testData(1337))
		if !errors.Is(err, errTestWrite) {
			t.Fatalf("failAt %d: err = %v, want errTestWrite", failAt, err)
		}
		if n >= 1337 {
			t.Fatalf("failAt %d: Write() = %d with an error, want less than len(msg)", failAt, n)
		}
	}
}

func TestFragmentedConn_WriteRejectsOversizedMessage(t *testing.T) {
	conn := newRecordingConn()
	_, err := NewFragmentedConn(conn).Write(testData(MaxFragmentedMessageSize + 1))
	if !errors.Is(err, ErrFragmentedMessageTooLarge) {
		t.Fatalf("err = %v, want ErrFragmentedMessageTooLarge", err)
	}
	if len(conn.datagrams) != 0 {
		t.Fatalf("sent %d datagrams for a rejected message", len(conn.datagrams))
	}
}

// Server replies (msg2, cookie reply) fit one datagram and pass through as is.
func TestFragmentedConn_ReadAndRemoteAddrPassThrough(t *testing.T) {
	conn := newRecordingConn()
	conn.readData = []byte("msg2")
	fc := NewFragmentedConn(conn)

	buf := make([]byte, 16)
	n, err := fc.Read(buf)
	if err != nil || string(buf[:n]) != "msg2" {
		t.Fatalf("Read() = %q, %v; want %q", buf[:n], err, "msg2")
	}
	if fc.RemoteAddr() != conn.remote {
		t.Fatalf("RemoteAddr() = %v, want %v", fc.RemoteAddr(), conn.remote)
	}
}

// Over a real UDP socket every fragment arrives as its own datagram and the
// receiver reassembles the message.
func TestFragmentedConn_RealUDPDatagrams(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP() error = %v", err)
	}
	defer func() { _ = server.Close() }()
	client, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP() error = %v", err)
	}
	defer func() { _ = client.Close() }()

	msg := testData(1337)
	if _, err := NewFragmentedConn(client).Write(msg); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var datagrams [][]byte
	buf := make([]byte, 2048)
	for range 2 {
		n, err := server.Read(buf)
		if err != nil {
			t.Fatalf("server Read() error = %v", err)
		}
		datagrams = append(datagrams, bytes.Clone(buf[:n]))
	}
	if got := assembleDatagrams(t, datagrams); !bytes.Equal(got, msg) {
		t.Fatal("assembled message differs from the written one")
	}
}
