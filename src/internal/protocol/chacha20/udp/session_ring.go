package udp

import (
	"sync/atomic"
)

const ringCapacity = 4

// sessionRing stores the session of epoch e in slot e % ringCapacity.
// Epochs are allocated consecutively, so Insert of epoch e evicts epoch e-ringCapacity.
// Reads are lock-free; writes are serialized by Crypto.rekeyMu.
type sessionRing struct {
	buf [ringCapacity]atomic.Pointer[Session]
}

func newSessionRing(initial *Session) *sessionRing {
	r := &sessionRing{}
	r.buf[initial.epoch%ringCapacity].Store(initial)
	return r
}

func (r *sessionRing) Get(epoch uint16) (*Session, bool) {
	s := r.buf[epoch%ringCapacity].Load()
	if s == nil || s.epoch != epoch {
		return nil, false
	}
	return s, true
}

func (r *sessionRing) Insert(session *Session) {
	if old := r.buf[session.epoch%ringCapacity].Swap(session); old != nil {
		old.Zeroize()
	}
}

// ZeroizeAll zeros all sessions in the ring.
// Called during crypto teardown to ensure key material is cleared.
func (r *sessionRing) ZeroizeAll() {
	for i := range r.buf {
		if old := r.buf[i].Swap(nil); old != nil {
			old.Zeroize()
		}
	}
}
