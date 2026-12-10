package udp

import (
	"io"
	"sync"
	transport "tungo/internal/transport/udp"
)

// registrationQueue is a bounded ring buffer of whole handshake messages for a
// single client during handshake. Datagrams tagged DatagramKindFragment are
// assembled before they are queued, so the handshake always reads a whole
// message; any other datagram is queued as is. Junk and unfinished fragments
// never take a slot.
type registrationQueue struct {
	mu        sync.Mutex
	cond      *sync.Cond
	queue     []registrationPacket
	head      int
	tail      int
	count     int
	closed    bool
	assembler transport.Assembler
}

func newRegistrationQueue(queueCapacity int) *registrationQueue {
	queue := &registrationQueue{
		queue: make([]registrationPacket, queueCapacity),
	}
	queue.cond = sync.NewCond(&queue.mu)
	return queue
}

// Enqueue copies the packet into the per-client buffer if there is space.
// A fragment is handed to the assembler and only the completed message is
// queued; malformed fragments are dropped. If the queue is full, the packet
// for this client is dropped, but other clients remain unaffected.
func (q *registrationQueue) enqueue(pkt []byte) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	if len(pkt) == 0 {
		return
	}
	if pkt[0] == transport.DatagramKindFragment {
		assembledPkt, done, err := q.assembler.Assemble(pkt[1:])
		if err != nil || !done {
			return
		}
		pkt = assembledPkt
	}
	if q.count == len(q.queue) {
		// Registration queue overflow for this client.
		// We drop the packet to avoid blocking global UDP processing.
		return
	}
	slot := &q.queue[q.tail]
	if len(pkt) > len(slot.buffer) {
		// Too large packet for our buffer, drop it.
		return
	}
	slot.n = copy(slot.buffer[:], pkt)
	q.tail = (q.tail + 1) % len(q.queue)
	q.count++
	q.cond.Signal()
}

// ReadInto blocks until there is a packet or the queue is closed.
// It copies the next datagram into dst and returns its length.
func (q *registrationQueue) ReadInto(dst []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for q.count == 0 && !q.closed {
		q.cond.Wait()
	}
	if q.count == 0 && q.closed {
		return 0, io.EOF
	}
	slot := &q.queue[q.head]
	if len(dst) < slot.n {
		return 0, io.ErrShortBuffer
	}
	n := copy(dst, slot.buffer[:slot.n])
	q.head = (q.head + 1) % len(q.queue)
	q.count--
	return n, nil
}

func (q *registrationQueue) Close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	q.queue = nil
	q.head, q.tail, q.count = 0, 0, 0
	q.cond.Broadcast()
}
