package udp

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"tungo/internal/protocol/noise"
	"tungo/internal/transport/fragment"
)

// acceptingResponder accepts every message as a msg1; queue tests check
// queueing, not the handshake.
type acceptingResponder struct{}

func (acceptingResponder) Respond(context.Context, time.Duration, noise.ServerTransportCloser) (int, *noise.Handshake, error) {
	return 0, nil, errors.New("queue tests run no handshake")
}

func (acceptingResponder) Accepts([]byte) bool { return true }

// testHandshakeMessage returns n bytes that do not start with the fragment tag.
func testHandshakeMessage(n int) []byte {
	msg := make([]byte, n)
	for i := range msg {
		msg[i] = byte(0x10 + i%200)
	}
	return msg
}

// taggedFragments splits msg the way a client sends it: every fragment in its
// own datagram, prefixed with fragment.Marker.
func taggedFragments(t *testing.T, msg []byte, maxDatagramSize int) [][]byte {
	t.Helper()
	fragments, err := fragment.Split(msg, maxDatagramSize-1)
	if err != nil {
		t.Fatalf("Split() error = %v", err)
	}
	datagrams := make([][]byte, len(fragments))
	for i, f := range fragments {
		datagrams[i] = append([]byte{fragment.Marker}, f...)
	}
	return datagrams
}

// hasMessage reports whether a message waits in q.
func hasMessage(q *registrationQueue) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.data) > 0
}

// readQueued reads the waiting message; a message must wait, so the read
// never blocks.
func readQueued(t *testing.T, q *registrationQueue) []byte {
	t.Helper()
	if !hasMessage(q) {
		t.Fatal("queue is empty, want a message")
	}
	msg, err := q.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage() error = %v", err)
	}
	return msg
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
			q := newRegistrationQueue(acceptingResponder{})
			for _, i := range tc.order {
				q.enqueue(datagrams[i])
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

	q := newRegistrationQueue(acceptingResponder{})
	for _, d := range datagrams {
		q.enqueue(d)
	}
	if got := readQueued(t, q); !bytes.Equal(got, msg) {
		t.Fatal("queued message differs from the sent one")
	}
}

// A retried handshake (after a cookie reply) sends a new message through the
// same queue once the first one was read; both arrive whole.
func TestRegistrationQueue_AssemblesConsecutiveMessages(t *testing.T) {
	q := newRegistrationQueue(acceptingResponder{})
	first := testHandshakeMessage(1337)
	second := testHandshakeMessage(1300)
	for _, d := range taggedFragments(t, first, 1232) {
		q.enqueue(d)
	}
	if got := readQueued(t, q); !bytes.Equal(got, first) {
		t.Fatal("first message differs")
	}
	for _, d := range taggedFragments(t, second, 1232) {
		q.enqueue(d)
	}
	if got := readQueued(t, q); !bytes.Equal(got, second) {
		t.Fatal("second message differs")
	}
}

func TestRegistrationQueue_UnfinishedAssemblyQueuesNothing(t *testing.T) {
	q := newRegistrationQueue(acceptingResponder{})
	datagrams := taggedFragments(t, testHandshakeMessage(1337), 1232)
	q.enqueue(datagrams[0]) // the second fragment is lost

	if hasMessage(q) {
		t.Fatal("an unfinished assembly must queue nothing")
	}
}

// A closed queue stays in the eviction ring until its slot is reused, so Close
// must release the fragments of an unfinished message.
func TestRegistrationQueue_CloseReleasesUnfinishedFragments(t *testing.T) {
	q := newRegistrationQueue(acceptingResponder{})
	datagrams := taggedFragments(t, testHandshakeMessage(1337), 400)
	for _, d := range datagrams[:len(datagrams)-1] { // the last fragment never arrives
		q.enqueue(d)
	}
	if reflect.ValueOf(q.assembler).IsZero() {
		t.Fatal("the assembler must hold the fragments that arrived")
	}

	q.Close()

	if !reflect.ValueOf(q.assembler).IsZero() {
		t.Fatal("Close must release the fragments of an unfinished message")
	}
}

// Malformed fragments and empty datagrams are dropped without taking the
// message's place, and do not break the assembly in progress.
func TestRegistrationQueue_JunkTakesNoSlot(t *testing.T) {
	q := newRegistrationQueue(acceptingResponder{})
	msg := testHandshakeMessage(1337)
	datagrams := taggedFragments(t, msg, 1232)

	q.enqueue(datagrams[0])
	for _, junk := range [][]byte{
		nil,
		{},
		{fragment.Marker},
		{fragment.Marker, 9, 0, 0, 'x'}, // total = 0
		{fragment.Marker, 9, 5, 2, 'x'}, // cur >= total
	} {
		q.enqueue(junk)
		if hasMessage(q) {
			t.Fatalf("junk %x was queued", junk)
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
	q := newRegistrationQueue(acceptingResponder{})
	msg1 := append([]byte{1}, testHandshakeMessage(129)...)
	q.enqueue(msg1)

	if got := readQueued(t, q); !bytes.Equal(got, msg1) {
		t.Fatalf("got %x, want the datagram unchanged", got)
	}
}

// The queue must hold the largest message the assembler can produce.
func TestRegistrationQueue_MaxSizeMessageFits(t *testing.T) {
	q := newRegistrationQueue(acceptingResponder{})
	msg := testHandshakeMessage(fragment.MaxFragmentedMessageSize)
	for _, d := range taggedFragments(t, msg, 1232) {
		q.enqueue(d)
	}
	if got := readQueued(t, q); !bytes.Equal(got, msg) {
		t.Fatal("max-size message was not queued whole")
	}
}
