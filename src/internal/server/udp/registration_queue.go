package udp

import (
	"io"
	"sync"

	"tungo/internal/transport/fragment"
)

type registrationQueue struct {
	mu                  sync.Mutex
	cond                *sync.Cond
	data                []byte
	registering, closed bool
	assembler           fragment.Assembler
	responder           responder
}

func newRegistrationQueue(r responder) *registrationQueue {
	queue := &registrationQueue{
		responder: r,
	}
	queue.cond = sync.NewCond(&queue.mu)
	return queue
}

// enqueue queues pkt, assembling fragments, and reports whether pkt completed
// the queue's first whole message: the caller starts the registration then, and only then.
func (q *registrationQueue) enqueue(pkt []byte) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return false
	}
	if len(pkt) == 0 {
		return false
	}
	if pkt[0] == fragment.Marker {
		assembled, done, err := q.assembler.Assemble(pkt[1:])
		if err != nil || !done {
			return false
		}
		if !q.responder.Accepts(assembled) {
			return false
		}
		pkt = assembled
	}
	if len(q.data) > 0 {
		// Drop new message if previous message was not yet processed.
		return false
	}
	if len(pkt) > fragment.MaxFragmentedMessageSize {
		// Registration message is too large
		return false
	}
	q.data = append(q.data[:0], pkt...)
	q.cond.Signal()
	if q.registering {
		return false
	}
	q.registering = true
	return true
}

func (q *registrationQueue) ReadMessage() ([]byte, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.data) == 0 && !q.closed {
		q.cond.Wait()
	}
	if q.closed {
		return nil, io.EOF
	}
	msg := q.data
	q.data = nil
	return msg, nil
}

func (q *registrationQueue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	q.data = nil
	q.assembler = fragment.Assembler{}
	q.cond.Broadcast()
}
