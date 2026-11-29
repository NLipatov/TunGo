package udp

import (
	"sync/atomic"
)

const ringCapacity = 4

// EpochRing manages a fixed-capacity ring of UDP sessions indexed by epoch.
//
// SECURITY INVARIANT: ZeroizeAll MUST be called when the crypto instance is
// destroyed. This is enforced by the interface - implementations cannot omit it.
type EpochRing interface {
	Resolve(epoch uint16) (*Session, bool)
	Insert(session *Session)
	// ZeroizeAll zeros all sessions in the ring.
	// MUST be called during crypto teardown to ensure key material is cleared.
	// After this call, all sessions in the ring are unusable.
	ZeroizeAll()
}

// atomicPointerEpochRing stores the session of epoch e in slot e % ringCapacity.
// Epochs are allocated consecutively, so Insert of epoch e evicts epoch e-ringCapacity.
// Reads are lock-free; writes are serialized by Crypto.rekeyMu.
type atomicPointerEpochRing struct {
	buf [ringCapacity]atomic.Pointer[Session]
}

func NewEpochRing(initial *Session) EpochRing {
	r := &atomicPointerEpochRing{}
	r.buf[initial.epoch%ringCapacity].Store(initial)
	return r
}

func (r *atomicPointerEpochRing) Resolve(epoch uint16) (*Session, bool) {
	s := r.buf[epoch%ringCapacity].Load()
	if s == nil || s.epoch != epoch {
		return nil, false
	}
	return s, true
}

func (r *atomicPointerEpochRing) Insert(session *Session) {
	if old := r.buf[session.epoch%ringCapacity].Swap(session); old != nil {
		old.Zeroize()
	}
}

// ZeroizeAll zeros all sessions in the ring.
// Called during crypto teardown to ensure key material is cleared.
func (r *atomicPointerEpochRing) ZeroizeAll() {
	for i := range r.buf {
		if old := r.buf[i].Swap(nil); old != nil {
			old.Zeroize()
		}
	}
}
