package udp

import (
	"io"
	"sync"

	"tungo/internal/transport/fragment"
)

type registrationQueue struct {
	mu        sync.Mutex
	cond      *sync.Cond
	data      []byte
	closed    bool
	assembler fragment.Assembler
}

func newRegistrationQueue() *registrationQueue {
	queue := &registrationQueue{
		data: make([]byte, 0, fragment.MaxFragmentedMessageSize),
	}
	queue.cond = sync.NewCond(&queue.mu)
	return queue
}

func (q *registrationQueue) enqueue(pkt []byte) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	if len(pkt) == 0 {
		return
	}
	if pkt[0] == fragment.Marker {
		assembledPkt, done, err := q.assembler.Assemble(pkt[1:])
		if err != nil || !done {
			return
		}
		pkt = assembledPkt
	}
	if len(q.data) > 0 {
		// Drop new message if previous message was not yet processed.
		return
	}
	if len(pkt) > fragment.MaxFragmentedMessageSize {
		// Registration message is too large
		return
	}
	q.data = append(q.data[:0], pkt...)
	q.cond.Signal()
}

func (q *registrationQueue) ReadInto(dst []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.data) == 0 && !q.closed {
		q.cond.Wait()
	}
	if q.closed {
		return 0, io.EOF
	}
	if len(dst) < len(q.data) {
		return 0, io.ErrShortBuffer
	}
	n := copy(dst, q.data)
	q.data = q.data[:0]
	return n, nil
}

func (q *registrationQueue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	q.data = nil
	q.cond.Broadcast()
}
