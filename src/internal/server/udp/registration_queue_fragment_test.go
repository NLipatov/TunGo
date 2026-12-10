package udp

import (
	"bytes"
	"testing"

	transport "tungo/internal/transport/udp"
)

// testHandshakeMessage returns n bytes that do not start with the fragment tag.
func testHandshakeMessage(n int) []byte {
	msg := make([]byte, n)
	for i := range msg {
		msg[i] = byte(0x10 + i%200)
	}
	return msg
}

// taggedFragments splits msg the way a client sends it: every fragment in its
// own datagram, prefixed with DatagramKindFragment.
func taggedFragments(t *testing.T, msg []byte, maxDatagramSize int) [][]byte {
	t.Helper()
	fragments, err := transport.Split(msg, maxDatagramSize-1)
	if err != nil {
		t.Fatalf("Split() error = %v", err)
	}
	datagrams := make([][]byte, len(fragments))
	for i, f := range fragments {
		datagrams[i] = append([]byte{transport.DatagramKindFragment}, f...)
	}
	return datagrams
}

// readQueued reads one queued message; the queue must not be empty, so the
// read never blocks.
func readQueued(t *testing.T, q *registrationQueue) []byte {
	t.Helper()
	if q.count == 0 {
		t.Fatal("queue is empty, want a message")
	}
	dst := make([]byte, transport.MaxFragmentedMessageSize)
	n, err := q.ReadInto(dst)
	if err != nil {
		t.Fatalf("ReadInto() error = %v", err)
	}
	return dst[:n]
}

func TestRegistrationQueue_AssemblesFragmentsIntoOneMessage(t *testing.T) {
	msg := testHandshakeMessage(1337) // IKhfs msg1 envelope size
	datagrams := taggedFragments(t, msg, 400)

	for _, tc := range []struct {
		name  string
		order []int
	}{
		{"in order", []int{0, 1, 2, 3}},
		{"reversed", []int{3, 2, 1, 0}},
		{"shuffled", []int{2, 0, 3, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := newRegistrationQueue(registrationQueueCapacity)
			for _, i := range tc.order {
				q.enqueue(datagrams[i])
			}
			if q.count != 1 {
				t.Fatalf("queued %d messages, want 1", q.count)
			}
			if got := readQueued(t, q); !bytes.Equal(got, msg) {
				t.Fatal("queued message differs from the sent one")
			}
		})
	}
}

// The real path: a 1337-byte msg1 within the IPv6 minimum-MTU budget.
func TestRegistrationQueue_AssemblesMsg1WithinIPv6Budget(t *testing.T) {
	const ipv6MinUDPPayload = 1280 - 40 - 8
	msg := testHandshakeMessage(1337)
	datagrams := taggedFragments(t, msg, ipv6MinUDPPayload)
	for i, d := range datagrams {
		if len(d) > ipv6MinUDPPayload {
			t.Fatalf("datagram %d is %d bytes, exceeds %d", i, len(d), ipv6MinUDPPayload)
		}
	}

	q := newRegistrationQueue(registrationQueueCapacity)
	for _, d := range datagrams {
		q.enqueue(d)
	}
	if got := readQueued(t, q); !bytes.Equal(got, msg) {
		t.Fatal("queued message differs from the sent one")
	}
}

// A retried handshake (e.g. after a cookie reply) sends a new message through
// the same queue; both arrive whole.
func TestRegistrationQueue_AssemblesConsecutiveMessages(t *testing.T) {
	q := newRegistrationQueue(registrationQueueCapacity)
	first := testHandshakeMessage(1337)
	second := testHandshakeMessage(1300)
	for _, d := range taggedFragments(t, first, 1232) {
		q.enqueue(d)
	}
	for _, d := range taggedFragments(t, second, 1232) {
		q.enqueue(d)
	}
	if got := readQueued(t, q); !bytes.Equal(got, first) {
		t.Fatal("first message differs")
	}
	if got := readQueued(t, q); !bytes.Equal(got, second) {
		t.Fatal("second message differs")
	}
}

func TestRegistrationQueue_UnfinishedAssemblyQueuesNothing(t *testing.T) {
	q := newRegistrationQueue(registrationQueueCapacity)
	datagrams := taggedFragments(t, testHandshakeMessage(1337), 1232)
	q.enqueue(datagrams[0]) // the second fragment is lost

	if q.count != 0 {
		t.Fatalf("queued %d messages for an unfinished assembly, want 0", q.count)
	}
}

// Malformed fragments and empty datagrams are dropped without taking a slot,
// and do not break the assembly in progress.
func TestRegistrationQueue_JunkTakesNoSlot(t *testing.T) {
	q := newRegistrationQueue(1)
	msg := testHandshakeMessage(1337)
	datagrams := taggedFragments(t, msg, 1232)

	q.enqueue(datagrams[0])
	for _, junk := range [][]byte{
		nil,
		{},
		{transport.DatagramKindFragment},
		{transport.DatagramKindFragment, 9, 0, 0, 'x'}, // total = 0
		{transport.DatagramKindFragment, 9, 5, 2, 'x'}, // cur >= total
	} {
		q.enqueue(junk)
		if q.count != 0 {
			t.Fatalf("junk %x took a slot", junk)
		}
	}
	q.enqueue(datagrams[1])

	if got := readQueued(t, q); !bytes.Equal(got, msg) {
		t.Fatal("queued message differs from the sent one")
	}
}

// Legacy IK clients send msg1 in one datagram starting with its pattern byte
// (1); it is queued byte for byte.
func TestRegistrationQueue_UntaggedDatagramQueuedAsIs(t *testing.T) {
	q := newRegistrationQueue(registrationQueueCapacity)
	msg1 := append([]byte{1}, testHandshakeMessage(129)...)
	q.enqueue(msg1)

	if got := readQueued(t, q); !bytes.Equal(got, msg1) {
		t.Fatalf("got %x, want the datagram unchanged", got)
	}
}

// The slot must hold the largest message the assembler can produce.
func TestRegistrationQueue_MaxSizeMessageFitsSlot(t *testing.T) {
	q := newRegistrationQueue(registrationQueueCapacity)
	msg := testHandshakeMessage(transport.MaxFragmentedMessageSize)
	for _, d := range taggedFragments(t, msg, 1232) {
		q.enqueue(d)
	}
	if got := readQueued(t, q); !bytes.Equal(got, msg) {
		t.Fatal("max-size message was not queued whole")
	}
}
