package udp

import (
	"errors"
	"io"
	"sync"
	"testing"
	"time"
	"unsafe"

	"tungo/internal/transport/fragment"
)

// readAsync reads from q on its own goroutine.
func readAsync(q *registrationQueue, dst []byte) <-chan readResult {
	result := make(chan readResult, 1)
	go func() {
		n, err := q.ReadInto(dst)
		result <- readResult{data: dst[:n], err: err}
	}()
	return result
}

// messageBufferCap returns the capacity of q's message buffer.
func messageBufferCap(q *registrationQueue) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return cap(q.data)
}

// messageBuffer returns the array behind q's message buffer.
func messageBuffer(q *registrationQueue) *byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	return unsafe.SliceData(q.data)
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
		t.Fatal("ReadInto did not return")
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
				q := newRegistrationQueue()
				q.enqueue([]byte("hello"))

				r := awaitRead(t, readAsync(q, make([]byte, 16)))
				if r.err != nil || string(r.data) != "hello" {
					t.Fatalf("ReadInto = (%q, %v), want hello", r.data, r.err)
				}
			},
		},
		{
			name: "read_blocks_until_enqueue",
			fn: func(t *testing.T) {
				q := newRegistrationQueue()
				result := readAsync(q, make([]byte, 8))

				select {
				case r := <-result:
					t.Fatalf("ReadInto returned (%q, %v) before a message arrived", r.data, r.err)
				case <-time.After(20 * time.Millisecond):
				}
				q.enqueue([]byte("one"))

				r := awaitRead(t, result)
				if r.err != nil || string(r.data) != "one" {
					t.Fatalf("ReadInto = (%q, %v), want one", r.data, r.err)
				}
			},
		},
		{
			name: "close_unblocks_reader_with_eof",
			fn: func(t *testing.T) {
				q := newRegistrationQueue()
				result := readAsync(q, make([]byte, 4))
				time.Sleep(20 * time.Millisecond)
				q.Close()

				if r := awaitRead(t, result); !errors.Is(r.err, io.EOF) {
					t.Fatalf("ReadInto error = %v, want EOF", r.err)
				}
			},
		},
		{
			name: "message_arriving_while_one_waits_is_dropped",
			fn: func(t *testing.T) {
				q := newRegistrationQueue()
				q.enqueue([]byte("first"))
				q.enqueue([]byte("second")) // dropped

				r := awaitRead(t, readAsync(q, make([]byte, 16)))
				if r.err != nil || string(r.data) != "first" {
					t.Fatalf("ReadInto = (%q, %v), want first", r.data, r.err)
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
				q := newRegistrationQueue()
				q.enqueue([]byte("first"))
				awaitRead(t, readAsync(q, make([]byte, 16)))
				q.enqueue([]byte("retry"))

				r := awaitRead(t, readAsync(q, make([]byte, 16)))
				if r.err != nil || string(r.data) != "retry" {
					t.Fatalf("ReadInto = (%q, %v), want retry", r.data, r.err)
				}
			},
		},
		{
			// A registration that got no whole message, such as one held by
			// unfinished fragments, holds no message buffer.
			name: "registration_without_message_holds_no_buffer",
			fn: func(t *testing.T) {
				q := newRegistrationQueue()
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
				q := newRegistrationQueue()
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
				q := newRegistrationQueue()
				msg := testHandshakeMessage(1337)
				q.enqueue(msg)

				if got := messageBufferCap(q); got < len(msg) || got >= fragment.MaxFragmentedMessageSize {
					t.Fatalf("buffer capacity = %d, want the message size %d up to its size class", got, len(msg))
				}
			},
		},
		{
			// A cookie retry has the size of the first message and reuses its
			// buffer: a registration allocates once.
			name: "retry_of_the_same_size_reuses_the_buffer",
			fn: func(t *testing.T) {
				q := newRegistrationQueue()
				q.enqueue(testHandshakeMessage(1337))
				first := messageBuffer(q)
				awaitRead(t, readAsync(q, make([]byte, fragment.MaxFragmentedMessageSize)))
				q.enqueue(testHandshakeMessage(1337))

				if messageBuffer(q) != first {
					t.Fatal("a retry of the same size must reuse the buffer of the first message")
				}
			},
		},
		{
			// A short buffer gets an error and the message stays for a read
			// with a buffer that fits it.
			name: "short_buffer_keeps_message",
			fn: func(t *testing.T) {
				q := newRegistrationQueue()
				q.enqueue([]byte("hello"))

				if _, err := q.ReadInto(make([]byte, 2)); !errors.Is(err, io.ErrShortBuffer) {
					t.Fatalf("ReadInto error = %v, want %v", err, io.ErrShortBuffer)
				}
				r := awaitRead(t, readAsync(q, make([]byte, 16)))
				if r.err != nil || string(r.data) != "hello" {
					t.Fatalf("ReadInto = (%q, %v), want hello", r.data, r.err)
				}
			},
		},
		{
			name: "close_drops_waiting_message",
			fn: func(t *testing.T) {
				q := newRegistrationQueue()
				q.enqueue([]byte("x"))
				q.Close()

				if _, err := q.ReadInto(make([]byte, 4)); !errors.Is(err, io.EOF) {
					t.Fatalf("ReadInto error = %v, want EOF", err)
				}
			},
		},
		{
			name: "close_multiple_times_is_safe",
			fn: func(t *testing.T) {
				q := newRegistrationQueue()
				q.Close()
				q.Close()
				q.Close()
			},
		},
		{
			name: "enqueue_after_close_is_ignored",
			fn: func(t *testing.T) {
				q := newRegistrationQueue()
				q.Close()
				q.enqueue([]byte("x"))

				if _, err := q.ReadInto(make([]byte, 4)); !errors.Is(err, io.EOF) {
					t.Fatalf("ReadInto error = %v, want EOF", err)
				}
			},
		},
		{
			// Concurrent writers, readers and Close for the race detector:
			// every reader returns, with a message or EOF.
			name: "concurrent_readers_writers_and_close",
			fn: func(t *testing.T) {
				q := newRegistrationQueue()
				var readers, writers sync.WaitGroup
				for range 5 {
					readers.Go(func() { _, _ = q.ReadInto(make([]byte, 8)) })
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
