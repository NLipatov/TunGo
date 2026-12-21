package udp

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"tungo/internal/transport/fragment"
)

// readAsync reads from q on its own goroutine.
func readAsync(q *registrationQueue) <-chan readResult {
	result := make(chan readResult, 1)
	go func() {
		msg, err := q.ReadMessage()
		result <- readResult{data: msg, err: err}
	}()
	return result
}

// messageBufferCap returns the capacity of q's message buffer.
func messageBufferCap(q *registrationQueue) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return cap(q.data)
}

type readResult struct {
	data []byte
	err  error
}

func awaitRead(t *testing.T, result <-chan readResult) readResult {
	t.Helper()
	select {
	case r := <-result:
		return r
	case <-time.After(time.Second):
		t.Fatal("ReadMessage did not return")
		return readResult{}
	}
}

func TestRegistrationQueue_Table(t *testing.T) {
	tests := []struct {
		name string
		fn   func(t *testing.T)
	}{
		{
			// The first message usually arrives before registration starts
			// reading: the read must return it without waiting for a signal.
			name: "message_before_read_is_read_at_once",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				q.enqueue([]byte("hello"))

				r := awaitRead(t, readAsync(q))
				if r.err != nil || string(r.data) != "hello" {
					t.Fatalf("ReadMessage = (%q, %v), want hello", r.data, r.err)
				}
			},
		},
		{
			name: "read_blocks_until_enqueue",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				result := readAsync(q)

				select {
				case r := <-result:
					t.Fatalf("ReadMessage returned (%q, %v) before a message arrived", r.data, r.err)
				case <-time.After(20 * time.Millisecond):
				}
				q.enqueue([]byte("one"))

				r := awaitRead(t, result)
				if r.err != nil || string(r.data) != "one" {
					t.Fatalf("ReadMessage = (%q, %v), want one", r.data, r.err)
				}
			},
		},
		{
			name: "close_unblocks_reader_with_eof",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				result := readAsync(q)
				time.Sleep(20 * time.Millisecond)
				q.Close()

				if r := awaitRead(t, result); !errors.Is(r.err, io.EOF) {
					t.Fatalf("ReadMessage error = %v, want EOF", r.err)
				}
			},
		},
		{
			name: "message_arriving_while_one_waits_is_dropped",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				q.enqueue([]byte("first"))
				q.enqueue([]byte("second")) // dropped

				r := awaitRead(t, readAsync(q))
				if r.err != nil || string(r.data) != "first" {
					t.Fatalf("ReadMessage = (%q, %v), want first", r.data, r.err)
				}
				if hasMessage(q) {
					t.Fatal("the dropped message must not wait after the first is read")
				}
			},
		},
		{
			// A cookie retry arrives after the first message was read.
			name: "read_frees_place_for_next_message",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				q.enqueue([]byte("first"))
				awaitRead(t, readAsync(q))
				q.enqueue([]byte("retry"))

				r := awaitRead(t, readAsync(q))
				if r.err != nil || string(r.data) != "retry" {
					t.Fatalf("ReadMessage = (%q, %v), want retry", r.data, r.err)
				}
			},
		},
		{
			// A registration that got no whole message, such as one held by
			// unfinished fragments, holds no message buffer.
			name: "registration_without_message_holds_no_buffer",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				datagrams := taggedFragments(t, testHandshakeMessage(1337), 1232)
				q.enqueue(datagrams[0]) // the second fragment never arrives

				if got := messageBufferCap(q); got != 0 {
					t.Fatalf("buffer capacity = %d, want 0", got)
				}
			},
		},
		{
			name: "message_too_large_is_dropped_without_allocation",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				q.enqueue(testHandshakeMessage(fragment.MaxFragmentedMessageSize + 1))

				if hasMessage(q) {
					t.Fatal("a message above MaxFragmentedMessageSize must be dropped")
				}
				if got := messageBufferCap(q); got != 0 {
					t.Fatalf("buffer capacity = %d, want 0: a dropped message must not allocate", got)
				}
			},
		},
		{
			// The buffer is sized by the message, not by the maximum.
			name: "buffer_fits_the_message",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				msg := testHandshakeMessage(1337)
				q.enqueue(msg)

				if got := messageBufferCap(q); got < len(msg) || got >= fragment.MaxFragmentedMessageSize {
					t.Fatalf("buffer capacity = %d, want the message size %d up to its size class", got, len(msg))
				}
			},
		},
		{
			// The queue hands its message over: a message that arrives
			// later, such as a cookie retry, must not overwrite one the
			// handshake still holds.
			name: "next_message_does_not_overwrite_a_returned_one",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				first := testHandshakeMessage(1337)
				q.enqueue(first)
				r := awaitRead(t, readAsync(q))
				if r.err != nil {
					t.Fatalf("ReadMessage error = %v", r.err)
				}
				retry := testHandshakeMessage(1337)
				retry[0], retry[1] = 0xEE, 0xEE
				q.enqueue(retry)

				if !bytes.Equal(r.data, first) {
					t.Fatal("a message enqueued later changed the message already returned")
				}
				if !hasMessage(q) {
					t.Fatal("the retry must be queued after the first message was read")
				}
			},
		},
		{
			// enqueue reports only the first whole message: the registrar
			// starts one registration per queue.
			name: "enqueue_reports_only_the_first_whole_message",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				datagrams := taggedFragments(t, testHandshakeMessage(1337), 400)
				for i, d := range datagrams[:len(datagrams)-1] {
					if q.enqueue(d) {
						t.Fatalf("fragment %d reported a whole message", i)
					}
				}
				if !q.enqueue(datagrams[len(datagrams)-1]) {
					t.Fatal("the last fragment must report the first whole message")
				}
				awaitRead(t, readAsync(q))
				if q.enqueue([]byte("retry")) {
					t.Fatal("a later message must not report a first message")
				}
				if !hasMessage(q) {
					t.Fatal("a later message must still be queued for the running registration")
				}
			},
		},
		{
			name: "close_drops_waiting_message",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				q.enqueue([]byte("x"))
				q.Close()

				if _, err := q.ReadMessage(); !errors.Is(err, io.EOF) {
					t.Fatalf("ReadMessage error = %v, want EOF", err)
				}
			},
		},
		{
			name: "close_multiple_times_is_safe",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				q.Close()
				q.Close()
				q.Close()
			},
		},
		{
			name: "enqueue_after_close_is_ignored",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				q.Close()
				q.enqueue([]byte("x"))

				if _, err := q.ReadMessage(); !errors.Is(err, io.EOF) {
					t.Fatalf("ReadMessage error = %v, want EOF", err)
				}
			},
		},
		{
			// Concurrent writers, readers and Close for the race detector:
			// every reader returns, with a message or EOF.
			name: "concurrent_readers_writers_and_close",
			fn: func(t *testing.T) {
				q := newRegistrationQueue(acceptingResponder{})
				var readers, writers sync.WaitGroup
				for range 5 {
					readers.Go(func() { _, _ = q.ReadMessage() })
				}
				for i := range 5 {
					// 0x10+i: whole packets, never the fragment tag.
					writers.Go(func() { q.enqueue([]byte{byte(0x10 + i)}) })
				}
				writers.Wait()
				q.Close()

				done := make(chan struct{})
				go func() { readers.Wait(); close(done) }()
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("a reader did not return after Close")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, tt.fn)
	}
}
