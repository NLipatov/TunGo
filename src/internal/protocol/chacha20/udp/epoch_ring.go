package udp

import (
	"sync"
)

// EpochRing manages a fixed-capacity ring of UDP sessions indexed by epoch.
//
// SECURITY INVARIANT: ZeroizeAll MUST be called when the crypto instance is
// destroyed. This is enforced by the interface - implementations cannot omit it.
type EpochRing interface {
	Current() uint16
	Resolve(epoch uint16) (*Session, bool)
	Insert(session *Session)
	ResolveCurrent() (*Session, bool)
	Oldest() (uint16, bool)
	Len() int
	Capacity() int
	Remove(epoch uint16) bool
	// ZeroizeAll zeros all sessions in the ring.
	// MUST be called during crypto teardown to ensure key material is cleared.
	// After this call, all sessions in the ring are unusable.
	ZeroizeAll()
}

// defaultEpochRing is a fixed-capacity FIFO ring safe for concurrent Resolve calls.
// Insert may evict the oldest entry when capacity is exceeded.
type defaultEpochRing struct {
	mu       sync.RWMutex
	capacity int
	sessions []*Session
}

func NewEpochRing(capacity int, initial *Session) EpochRing {
	r := &defaultEpochRing{
		capacity: capacity,
	}
	r.sessions = append(r.sessions, initial)
	return r
}

func (r *defaultEpochRing) Current() uint16 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.sessions) == 0 {
		return 0
	}
	return r.sessions[len(r.sessions)-1].epoch
}

func (r *defaultEpochRing) Resolve(epoch uint16) (*Session, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, session := range r.sessions {
		if session.epoch == epoch {
			return session, true
		}
	}
	return nil, false
}

func (r *defaultEpochRing) Insert(session *Session) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.sessions) == r.capacity {
		// Evict oldest; zero key material before releasing.
		r.sessions[0].Zeroize()
		r.sessions = r.sessions[1:]
	}
	r.sessions = append(r.sessions, session)
}

func (r *defaultEpochRing) ResolveCurrent() (*Session, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.sessions) == 0 {
		return nil, false
	}
	return r.sessions[len(r.sessions)-1], true
}

func (r *defaultEpochRing) Oldest() (uint16, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.sessions) == 0 {
		return 0, false
	}
	return r.sessions[0].epoch, true
}

func (r *defaultEpochRing) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.sessions)
}

func (r *defaultEpochRing) Capacity() int {
	return r.capacity
}

func (r *defaultEpochRing) Remove(epoch uint16) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, session := range r.sessions {
		if session.epoch == epoch {
			session.Zeroize()
			r.sessions = append(r.sessions[:i], r.sessions[i+1:]...)
			return true
		}
	}
	return false
}

// ZeroizeAll zeros all sessions in the ring.
// Called during crypto teardown to ensure key material is cleared.
func (r *defaultEpochRing) ZeroizeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, session := range r.sessions {
		session.Zeroize()
	}
	r.sessions = nil
}
