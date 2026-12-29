package session

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"tungo/internal/config/settings"
)

// Repository is a thread-safe session repository.
//
// CONCURRENCY INVARIANT: All map operations are protected by RWMutex.
// - Read operations (Get*, Find*) acquire RLock for concurrent reads
// - Write operations (Add, Delete, TerminateByPubKey) acquire Lock for exclusive access
//
// LIFECYCLE INVARIANT: Delete zeroes key material AFTER removing from maps.
// This ensures no new lookups can return the peer while zeroing is in progress.
type Repository struct {
	mu            sync.RWMutex
	ip2Peer       map[netip.Addr]*Peer
	routeIDToPeer map[uint64]*Peer
	// pubKeyToPeers tracks sessions by client public key for revocation support.
	// Multiple sessions may exist for the same pubkey (e.g., TCP + UDP).
	pubKeyToPeers map[string][]*Peer
}

func NewRepository() *Repository {
	return &Repository{
		ip2Peer:       make(map[netip.Addr]*Peer),
		routeIDToPeer: make(map[uint64]*Peer),
		pubKeyToPeers: make(map[string][]*Peer),
	}
}

// Delete removes peer from repository and zeroes key material.
//
// LIFECYCLE INVARIANT: mark closed, close egress (stopping sender encryption),
// remove routes, then wait for in-flight Peer.Send/Decrypt calls before zeroing
// key material.
func (r *Repository) Delete(peer *Peer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deleteLocked(peer)
}

func (r *Repository) Stage(peer *Peer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	routeID, ok := peerRouteID(peer)
	if ok {
		r.routeIDToPeer[routeID] = peer
	}
	// Track by public key for revocation support
	if len(peer.clientPubKey) > 0 {
		key := string(peer.clientPubKey)
		r.pubKeyToPeers[key] = append(r.pubKeyToPeers[key], peer)
	}
	old, ok := r.ip2Peer[peer.internalIP.Unmap()]
	// if old peer found and its session is active
	if ok && time.Since(old.LastActivity()) < settings.StaleSessionAge {
		return
	}
	r.promoteLocked(peer)
}

func (r *Repository) Promote(peer *Peer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.promoteLocked(peer)
}

func (r *Repository) promoteLocked(peer *Peer) {
	if peer.IsClosed() || peer.IsPromoted() {
		return
	}
	// Index internal address for O(1) peer lookup (e.g. primary IPv4 address)
	if old, ok := r.ip2Peer[peer.internalIP.Unmap()]; ok && old != peer {
		slog.Info("replacing existing session", "peer", old)
		r.deleteLocked(old)
	}
	// Index allowed addresses for O(1) peer lookup (e.g. secondary IPv6 address)
	for addr := range peer.allowedAddrs {
		r.ip2Peer[addr] = peer
	}
	r.ip2Peer[peer.InternalAddr().Unmap()] = peer
	if routeID, ok := peerRouteID(peer); ok {
		r.routeIDToPeer[routeID] = peer
	}
	peer.isPromoted.Store(true)
}

func (r *Repository) GetByRouteID(routeID uint64) (*Peer, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	value, found := r.routeIDToPeer[routeID]
	if !found {
		return nil, false
	}
	return value, true
}

func (r *Repository) UpdateExternalAddr(peer *Peer, newAddr netip.AddrPort) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Guard against re-inserting a peer that was concurrently deleted.
	if peer.IsClosed() {
		return
	}

	peer.SetExternalAddrPort(newAddr)
	peer.updateEgressAddr(newAddr)
}

// FindByDestinationIP finds the peer that should receive packets destined for addr.
// Fast path: O(1) lookup by internal IP, then O(1) by AllowedIPs host-routes.
// Slow path: O(n) scan through all peers checking non-host AllowedIPs prefixes.
func (r *Repository) FindByDestinationIP(addr netip.Addr) (*Peer, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	normalized := addr.Unmap()
	if peer, found := r.ip2Peer[normalized]; found {
		return peer, nil
	}
	return nil, ErrNotFound
}

// TerminateByPubKey finds and terminates all sessions for the given public key.
// Returns the number of sessions terminated.
//
// SECURITY: Must be called after AllowedPeers config changes to prevent
// stale AllowedIPs snapshots from persisting.
//
// LIFECYCLE: First closes all egress paths (signals workers to exit),
// then removes from maps, then zeroes keys. This ordering prevents use-after-free.
func (r *Repository) TerminateByPubKey(pubKey []byte) int {
	if len(pubKey) == 0 {
		return 0
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	peers := r.pubKeyToPeers[string(pubKey)]
	if len(peers) == 0 {
		return 0
	}

	// Copy slice since deleteLocked modifies the index
	toDelete := make([]*Peer, len(peers))
	copy(toDelete, peers)

	for _, peer := range toDelete {
		r.deleteLocked(peer)
	}
	return len(toDelete)
}

// deleteLocked removes peer from repository. Caller MUST hold s.mu.Lock().
// This is the internal implementation used by both Delete and TerminateByPubKey.
//
// LIFECYCLE ORDER (prevents use-after-free):
// 1. Mark peer as closed (atomic flag - callers will see this immediately)
// 2. Close egress (returns only after the sender stops encrypting)
// 3. Remove from maps (no new lookups can find this peer)
// 4. Zero key material (safe - no active users possible)
func (r *Repository) deleteLocked(peer *Peer) {
	if peer.IsClosed() {
		return
	}
	// Step 1: Mark closed FIRST - this is checked by packet handlers
	// to abort before using crypto. Atomic operation visible immediately.
	peer.markClosed()

	// Step 2: Close egress to signal session termination
	if peer.sender != nil {
		_ = peer.sender.Close()
	}

	// Step 3: Remove from all maps
	ip := peer.InternalAddr().Unmap()
	if indexed, ok := r.ip2Peer[ip]; ok && indexed == peer {
		delete(r.ip2Peer, ip)
	}
	if routeID, ok := peerRouteID(peer); ok {
		if indexed := r.routeIDToPeer[routeID]; indexed == peer {
			delete(r.routeIDToPeer, routeID)
		}
	}

	// Remove allowed address entries from index
	for addr := range peer.allowedAddrs {
		if r.ip2Peer[addr] == peer {
			delete(r.ip2Peer, addr)
		}
	}

	// Remove from pubkey index
	if len(peer.clientPubKey) > 0 {
		key := string(peer.clientPubKey)
		peers := r.pubKeyToPeers[key]
		for i, p := range peers {
			if p == peer {
				peers[i] = peers[len(peers)-1]
				r.pubKeyToPeers[key] = peers[:len(peers)-1]
				break
			}
		}
		if len(r.pubKeyToPeers[key]) == 0 {
			delete(r.pubKeyToPeers, key)
		}
	}

	// Step 4: Zero key material after all in-flight Send/Decrypt calls finish;
	// encryption outside Send was stopped by sender.Close in step 2.
	peer.cryptoMu.Lock()
	if crypto := peer.crypto; crypto != nil {
		if zeroizer, ok := crypto.(interface{ Zeroize() }); ok {
			zeroizer.Zeroize()
		}
	}
	peer.cryptoMu.Unlock()
}

func peerRouteID(peer *Peer) (uint64, bool) {
	type routeIDProvider interface {
		RouteID() uint64
	}

	crypto := peer.crypto
	if crypto == nil {
		return 0, false
	}
	provider, ok := crypto.(routeIDProvider)
	if !ok {
		return 0, false
	}
	return provider.RouteID(), true
}

// ReapIdlePeersLoop closes and deletes peers that sent nothing for settings.ServerIdleTimeout,
// checking every settings.IdleReaperInterval, until ctx is done.
func (r *Repository) ReapIdlePeersLoop(ctx context.Context) {
	ticker := time.NewTicker(settings.IdleReaperInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reapedPeers := r.reapIdle(settings.ServerIdleTimeout)
			for _, peer := range reapedPeers {
				slog.Info(
					"reaped idle session",
					"idle_for", time.Since(peer.LastActivity()).Round(time.Second),
					"peer", peer,
				)
			}
		}
	}
}

// reapIdle deletes all sessions whose last activity is older than timeout.
// Safe to call concurrently; acquires write lock internally.
// pubKeyToPeers holds every staged peer: all transports register peers with a client public key.
func (r *Repository) reapIdle(timeout time.Duration) []*Peer {
	r.mu.Lock()
	defer r.mu.Unlock()
	cutoff := time.Now().Add(-timeout)
	var idle []*Peer
	for _, peers := range r.pubKeyToPeers {
		for _, peer := range peers {
			if peer.LastActivity().Before(cutoff) && !peer.IsClosed() {
				idle = append(idle, peer)
			}
		}
	}
	for _, peer := range idle {
		r.deleteLocked(peer)
	}
	return idle
}
