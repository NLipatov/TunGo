package fragment

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

// messageConn keeps message boundaries like a UDP socket or a framed TCP
// conn: every Write is one message and every Read returns one message.
type messageConn struct {
	messages [][]byte
	failAt   int // index of the Write that fails, -1 never fails
}

var errTestWrite = errors.New("test write failure")

func newMessageConn() *messageConn { return &messageConn{failAt: -1} }

func (c *messageConn) Write(b []byte) (int, error) {
	if len(c.messages) == c.failAt {
		return 0, errTestWrite
	}
	c.messages = append(c.messages, bytes.Clone(b))
	return len(b), nil
}

func (c *messageConn) Read(b []byte) (int, error) {
	if len(c.messages) == 0 {
		return 0, io.EOF
	}
	msg := c.messages[0]
	c.messages = c.messages[1:]
	return copy(b, msg), nil
}

func TestWriter_SplitsIntoMarkedFragmentsWithinBudget(t *testing.T) {
	const budget = 1232
	for _, size := range []int{1, 100, budget, 4769, MaxFragmentedMessageSize} {
		conn := newMessageConn()
		msg := testData(size)

		n, err := NewWriter(conn, budget).Write(msg)
		if err != nil {
			t.Fatalf("size %d: Write() error = %v", size, err)
		}
		if n != len(msg) {
			t.Fatalf("size %d: Write() = %d, want %d", size, n, len(msg))
		}
		for i, m := range conn.messages {
			if len(m) > budget {
				t.Fatalf("size %d: message %d is %d bytes, exceeds budget %d", size, i, len(m), budget)
			}
			if m[0] != Marker {
				t.Fatalf("size %d: message %d does not start with Marker", size, i)
			}
		}
		got := make([]byte, MaxFragmentedMessageSize)
		rn, err := NewReader(conn).Read(got)
		if err != nil {
			t.Fatalf("size %d: Read() error = %v", size, err)
		}
		if !bytes.Equal(got[:rn], msg) {
			t.Fatalf("size %d: reassembled message differs from the written one", size)
		}
	}
}

// A small message is still marked, even as a single fragment, so the reader
// never mistakes a whole message for a fragment.
func TestWriter_MarksSingleFragment(t *testing.T) {
	conn := newMessageConn()
	if _, err := NewWriter(conn, 1232).Write([]byte{Marker, 1, 2}); err != nil {
		t.Fatal(err)
	}
	if len(conn.messages) != 1 || conn.messages[0][0] != Marker {
		t.Fatalf("messages = %x, want one marked fragment", conn.messages)
	}
}

func TestWriter_ReturnsUnderlyingWriteError(t *testing.T) {
	conn := newMessageConn()
	conn.failAt = 1
	if _, err := NewWriter(conn, 600).Write(testData(4000)); !errors.Is(err, errTestWrite) {
		t.Fatalf("Write() error = %v, want %v", err, errTestWrite)
	}
}

func TestWriter_RejectsOversizedMessage(t *testing.T) {
	conn := newMessageConn()
	if _, err := NewWriter(conn, 1232).Write(testData(MaxFragmentedMessageSize + 1)); !errors.Is(err, ErrFragmentedMessageTooLarge) {
		t.Fatalf("Write() error = %v, want %v", err, ErrFragmentedMessageTooLarge)
	}
	if len(conn.messages) != 0 {
		t.Fatal("a rejected message must not send any fragment")
	}
}

// A message that does not start with Marker passes through as it is: legacy
// IK messages start with their pattern byte.
func TestReader_PassesWholeMessagesThrough(t *testing.T) {
	conn := newMessageConn()
	conn.messages = [][]byte{{1, 2, 3}}
	got := make([]byte, 16)
	n, err := NewReader(conn).Read(got)
	if err != nil || !bytes.Equal(got[:n], []byte{1, 2, 3}) {
		t.Fatalf("Read() = %x, %v, want 010203", got[:n], err)
	}
}

// Junk marked datagrams are skipped without breaking the assembly in progress.
func TestReader_SkipsJunkFragments(t *testing.T) {
	src := newMessageConn()
	msg := testData(3000)
	if _, err := NewWriter(src, 1232).Write(msg); err != nil {
		t.Fatal(err)
	}
	conn := newMessageConn()
	conn.messages = append(conn.messages, src.messages[0], []byte{Marker}, []byte{Marker, 9, 5, 2, 'x'})
	conn.messages = append(conn.messages, src.messages[1:]...)

	got := make([]byte, MaxFragmentedMessageSize)
	n, err := NewReader(conn).Read(got)
	if err != nil || !bytes.Equal(got[:n], msg) {
		t.Fatalf("Read() = %d bytes, %v; want the original message", n, err)
	}
}

func TestReader_ShortBuffer(t *testing.T) {
	conn := newMessageConn()
	if _, err := NewWriter(conn, 1232).Write(testData(3000)); err != nil {
		t.Fatal(err)
	}
	// Large enough for one fragment, too small for the whole message.
	if _, err := NewReader(conn).Read(make([]byte, 1232)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("Read() error = %v, want %v", err, io.ErrShortBuffer)
	}
}

func TestReader_ReturnsUnderlyingReadError(t *testing.T) {
	if _, err := NewReader(newMessageConn()).Read(make([]byte, 16)); !errors.Is(err, io.EOF) {
		t.Fatalf("Read() error = %v, want %v", err, io.EOF)
	}
}

// The client handshake reads and writes through one ReadWriter.
func TestReaderWriter_RoundTrip(t *testing.T) {
	conn := newMessageConn()
	rw := NewReaderWriter(conn, conn, 600)
	msg := testData(4769)
	if _, err := rw.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, MaxFragmentedMessageSize)
	n, err := rw.Read(got)
	if err != nil || !bytes.Equal(got[:n], msg) {
		t.Fatalf("Read() = %d bytes, %v; want the written message", n, err)
	}
}
