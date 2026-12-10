package noise

import (
	"sync"
)

// ReplayGuard remembers the newest IKhfs msg1 timestamp accepted for each
// client static key, so a recorded msg1 cannot be replayed to evict the live
// session. A server shares one guard across all transports; otherwise a msg1
// recorded on one transport could be replayed through another.
type ReplayGuard struct {
	mu       sync.Mutex
	lastSeen map[string]uint64
}

// NewReplayGuard returns an empty guard.
func NewReplayGuard() *ReplayGuard {
	return &ReplayGuard{
		lastSeen: make(map[string]uint64),
	}
}

// Accept records timestamp for the client and returns nil if it is newer than
// every timestamp accepted for that client so far; otherwise it returns
// ErrStaleTimestamp and leaves the record unchanged. The check and the update
// happen atomically, so concurrent replays of one msg1 cannot both pass.
func (r *ReplayGuard) Accept(clientPubKey []byte, timestamp uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := string(clientPubKey)
	if timestamp <= r.lastSeen[k] {
		return ErrStaleTimestamp
	}
	r.lastSeen[k] = timestamp
	return nil
}
