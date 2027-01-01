package session

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"tungo/internal/config/settings"
)

type testCrypto struct {
	mu        sync.Mutex
	zeroized  bool
	decryptCh chan struct{}
	releaseCh chan struct{}
}

func (c *testCrypto) Encrypt(data []byte) ([]byte, error) { return data, nil }
func (c *testCrypto) Decrypt(data []byte) ([]byte, uint16, error) {
	if c.decryptCh != nil {
		close(c.decryptCh)
		<-c.releaseCh
	}
	return data, 0, nil
}
func (c *testCrypto) Zeroize() {
	c.mu.Lock()
	c.zeroized = true
	c.mu.Unlock()
}

type routeCrypto struct {
	testCrypto
	id uint64
}

func (c *routeCrypto) RouteID() uint64 { return c.id }

type testEgress struct {
	closed bool
	addr   netip.AddrPort
}

func (*testEgress) Send([]byte) error   { return nil }
func (*testEgress) Append([]byte) error { return nil }
func (*testEgress) Flush() error        { return nil }
func (e *testEgress) Close() error {
	e.closed = true
	return nil
}
func (e *testEgress) SetAddrPort(addr netip.AddrPort) { e.addr = addr }

type blockingEgress struct {
	started chan struct{}
	release chan struct{}
}

func (e *blockingEgress) Send([]byte) error {
	close(e.started)
	<-e.release
	return nil
}
func (e *blockingEgress) Append(p []byte) error { return e.Send(p) }
func (e *blockingEgress) Flush() error          { return e.Send(nil) }
func (*blockingEgress) Close() error            { return nil }

func TestPeer_AuthAndLifecycle(t *testing.T) {
	internal := netip.MustParseAddr("10.0.0.2")
	external := netip.MustParseAddrPort("192.0.2.1:1000")
	ipv6 := netip.MustParseAddr("fd00::2")
	crypto := &testCrypto{}
	peer := newPeerWithAuth(
		crypto, nil, internal, external, []byte{1, 2, 3}, []netip.Prefix{netip.PrefixFrom(ipv6, 128)}, &testEgress{},
	)

	if peer.InternalAddr() != internal || peer.ExternalAddrPort() != external {
		t.Fatal("peer addresses were not preserved")
	}
	if !peer.IsSourceAllowed(internal) || !peer.IsSourceAllowed(ipv6) {
		t.Fatal("expected the internal IPv4 and IPv6 addresses to be allowed")
	}
	if peer.IsSourceAllowed(netip.MustParseAddr("10.0.0.3")) || peer.IsSourceAllowed(netip.MustParseAddr("fd00::3")) {
		t.Fatal("unexpected source address allowed")
	}
	plaintext, _, err := peer.Decrypt([]byte("data"))
	if err != nil || string(plaintext) != "data" {
		t.Fatalf("decrypt: plaintext=%q err=%v", plaintext, err)
	}
	if err := peer.Send([]byte("data")); err != nil {
		t.Fatalf("send: %v", err)
	}
	peer.markClosed()
	if _, _, err := peer.Decrypt(nil); !errors.Is(err, ErrPeerClosed) {
		t.Fatalf("closed peer decrypt error = %v", err)
	}
	if err := peer.Send(nil); !errors.Is(err, ErrPeerClosed) {
		t.Fatalf("closed peer send error = %v", err)
	}
	if err := peer.Append(nil); !errors.Is(err, ErrPeerClosed) {
		t.Fatalf("closed peer append error = %v", err)
	}
	if err := peer.Flush(); !errors.Is(err, ErrPeerClosed) {
		t.Fatalf("closed peer flush error = %v", err)
	}
}

func TestRepository_AddRouteUpdateAndDelete(t *testing.T) {
	repo := NewRepository()
	internal := netip.MustParseAddr("10.0.0.2")
	external := netip.MustParseAddrPort("192.0.2.1:1000")
	updated := netip.MustParseAddrPort("192.0.2.2:2000")
	crypto := &routeCrypto{id: 42}
	egress := &testEgress{}
	peer := newPeerWithAuth(
		crypto, nil, internal, external, []byte("identity"),
		[]netip.Prefix{netip.MustParsePrefix("2001:db8::2/128")},
		egress,
	)
	activate(t, repo, peer)

	assertPeer := func(got *Peer, err error) {
		t.Helper()
		if err != nil || got != peer {
			t.Fatalf("lookup: peer=%p err=%v", got, err)
		}
	}
	got, err := repo.FindByDestinationIP(internal)
	assertPeer(got, err)
	if got, found := repo.GetByRouteID(42); !found || got != peer {
		t.Fatalf("route ID lookup: peer=%p found=%v", got, found)
	}
	got, err = repo.FindByDestinationIP(netip.MustParseAddr("2001:db8::2"))
	assertPeer(got, err)

	repo.UpdateExternalAddr(peer, updated)
	if peer.ExternalAddrPort() != updated {
		t.Fatalf("peer external address = %v, want %v", peer.ExternalAddrPort(), updated)
	}
	if egress.addr != updated {
		t.Fatalf("egress address = %v, want %v", egress.addr, updated)
	}

	repo.Delete(peer)
	if !egress.closed || !crypto.zeroized || !peer.IsClosed() {
		t.Fatalf("delete did not close and zeroize peer: egress=%v crypto=%v peer=%v", egress.closed, crypto.zeroized, peer.IsClosed())
	}
	if _, err := repo.FindByDestinationIP(internal); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted peer lookup error = %v", err)
	}
	if _, found := repo.GetByRouteID(42); found {
		t.Fatal("deleted peer must not be found by route ID")
	}
}

func TestRepository_DeleteWaitsForDecrypt(t *testing.T) {
	crypto := &testCrypto{decryptCh: make(chan struct{}), releaseCh: make(chan struct{})}
	peer := NewPeer(crypto, nil, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddrPort("192.0.2.1:1"), nil)
	repo := NewRepository()
	activate(t, repo, peer)

	decryptDone := make(chan struct{})
	go func() {
		_, _, _ = peer.Decrypt([]byte("x"))
		close(decryptDone)
	}()
	<-crypto.decryptCh
	deleteDone := make(chan struct{})
	go func() {
		repo.Delete(peer)
		close(deleteDone)
	}()
	select {
	case <-deleteDone:
		t.Fatal("delete completed while decrypt still held crypto")
	case <-time.After(20 * time.Millisecond):
	}
	close(crypto.releaseCh)
	<-decryptDone
	<-deleteDone
	if !crypto.zeroized {
		t.Fatal("crypto was not zeroized")
	}
}

func TestRepository_DeleteWaitsForEgress(t *testing.T) {
	for _, tt := range []struct {
		name string
		call func(*Peer) error
	}{
		{"Send", func(p *Peer) error { return p.Send([]byte("x")) }},
		{"Append", func(p *Peer) error { return p.Append([]byte("x")) }},
		{"Flush", (*Peer).Flush},
	} {
		t.Run(tt.name, func(t *testing.T) {
			crypto := &testCrypto{}
			egress := &blockingEgress{started: make(chan struct{}), release: make(chan struct{})}
			peer := newPeer(
				crypto, nil, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddrPort("192.0.2.1:1"), egress,
			)
			repo := NewRepository()
			activate(t, repo, peer)

			callDone := make(chan error, 1)
			go func() { callDone <- tt.call(peer) }()
			<-egress.started
			deleteDone := make(chan struct{})
			go func() {
				repo.Delete(peer)
				close(deleteDone)
			}()
			select {
			case <-deleteDone:
				t.Fatal("delete completed while the egress call still held crypto")
			case <-time.After(20 * time.Millisecond):
			}
			close(egress.release)
			if err := <-callDone; err != nil {
				t.Fatal(err)
			}
			<-deleteDone
			if !crypto.zeroized {
				t.Fatal("crypto was not zeroized")
			}
		})
	}
}

func TestRepository_RevocationAndIdleReaping(t *testing.T) {
	repo := NewRepository()
	pubKey := []byte("client-key")
	active := NewPeerWithAuth(&routeCrypto{id: 1}, nil, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddrPort("192.0.2.1:1"), pubKey, nil, nil)
	idle := NewPeerWithAuth(&routeCrypto{id: 2}, nil, netip.MustParseAddr("10.0.0.3"), netip.MustParseAddrPort("192.0.2.2:2"), []byte("other"), nil, nil)
	idle.lastActivity.Store(time.Now().Add(-time.Hour).Unix())
	activate(t, repo, active)
	activate(t, repo, idle)

	if reaped := repo.reapIdle(time.Minute); len(reaped) != 1 || reaped[0] != idle || !idle.IsClosed() {
		t.Fatalf("reaped=%v idleClosed=%v, want only the idle peer", reaped, idle.IsClosed())
	}
	if count := repo.TerminateByPubKey(pubKey); count != 1 || !active.IsClosed() {
		t.Fatalf("revoked=%d activeClosed=%v", count, active.IsClosed())
	}
}

// newStreamPeer builds a peer the way TCP and WebSocket registration does:
// its crypto has no route ID, so the peer never enters the route ID index.
func newStreamPeer(internal string, pubKey []byte) (*Peer, *testEgress) {
	egress := &testEgress{}
	return NewPeerWithAuth(&testCrypto{}, nil, netip.MustParseAddr(internal),
		netip.MustParseAddrPort("192.0.2.1:1"), pubKey, nil, egress), egress
}

// TCP and WebSocket sessions have no read deadline: the reaper is the only thing
// that ends a session whose client stopped sending without closing the connection.
func TestRepository_ReapIdleClosesStreamPeers(t *testing.T) {
	t.Run("promoted", func(t *testing.T) {
		repo := NewRepository()
		idle, egress := newStreamPeer("10.0.0.2", []byte("key"))
		activate(t, repo, idle)
		idle.lastActivity.Store(time.Now().Add(-time.Hour).Unix())

		if reaped := repo.reapIdle(time.Minute); len(reaped) != 1 {
			t.Fatalf("reaped %d sessions, want 1", len(reaped))
		}
		if !idle.IsClosed() || !egress.closed {
			t.Fatalf("idle stream session left open: closed=%v senderClosed=%v", idle.IsClosed(), egress.closed)
		}
		if _, err := repo.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); err == nil {
			t.Fatal("the reaped session still routes its internal address")
		}
	})

	// A reconnect that never sends a frame stays staged behind the active
	// session; it is in no routing index, and must still be reaped.
	t.Run("staged behind an active session", func(t *testing.T) {
		repo := NewRepository()
		active, activeEgress := newStreamPeer("10.0.0.2", []byte("key"))
		activate(t, repo, active)
		staged, stagedEgress := newStreamPeer("10.0.0.2", []byte("key"))
		staged.lastActivity.Store(time.Now().Add(-time.Hour).Unix())
		repo.Stage(staged)
		if staged.IsPromoted() {
			t.Fatal("setup: the staged peer must wait behind the active session")
		}

		if reaped := repo.reapIdle(time.Minute); len(reaped) != 1 {
			t.Fatalf("reaped %d sessions, want 1", len(reaped))
		}
		if !staged.IsClosed() || !stagedEgress.closed {
			t.Fatalf("idle staged session left open: closed=%v senderClosed=%v", staged.IsClosed(), stagedEgress.closed)
		}
		if active.IsClosed() || activeEgress.closed {
			t.Fatal("the active session was reaped")
		}
		if got, err := repo.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); err != nil || got != active {
			t.Fatalf("the active session lost its route: peer=%p err=%v", got, err)
		}
	})
}

// Sessions are reaped only after the timeout; one idle session per client
// key does not take the others with it.
func TestRepository_ReapIdleKeepsActiveSessions(t *testing.T) {
	repo := NewRepository()
	key := []byte("key")
	idle, _ := newStreamPeer("10.0.0.2", key)
	recent, _ := newStreamPeer("10.0.0.3", key)
	activate(t, repo, idle)
	activate(t, repo, recent)
	idle.lastActivity.Store(time.Now().Add(-time.Hour).Unix())
	recent.lastActivity.Store(time.Now().Add(-30 * time.Second).Unix())

	if reaped := repo.reapIdle(time.Minute); len(reaped) != 1 || reaped[0] != idle || !idle.IsClosed() {
		t.Fatalf("reaped=%v idleClosed=%v, want only the idle session", reaped, idle.IsClosed())
	}
	if recent.IsClosed() {
		t.Fatal("a session active within the timeout was reaped")
	}
	if count := repo.TerminateByPubKey(key); count != 1 {
		t.Fatalf("the key index holds %d sessions after the reap, want 1", count)
	}
}

// activate registers a peer the way a transport does: staged at registration,
// promoted by its first authenticated packet.
func activate(t *testing.T, repo *Repository, peer *Peer) {
	t.Helper()
	repo.Stage(peer)
	repo.Promote(peer)
}

func newRoutedPeer(routeID uint64, internal string, pubKey []byte) *Peer {
	return NewPeerWithAuth(&routeCrypto{id: routeID}, nil, netip.MustParseAddr(internal),
		netip.MustParseAddrPort("192.0.2.1:1"), pubKey, nil, &testEgress{})
}

// staleness ages a peer past StaleSessionAge.
func staleness(peer *Peer) {
	peer.lastActivity.Store(time.Now().Add(-settings.StaleSessionAge - 2*time.Second).Unix())
}

// A client's first session has nothing to protect, so it is promoted at once.
func TestRepository_StagePromotesWithoutOwner(t *testing.T) {
	repo := NewRepository()
	peer := newRoutedPeer(1, "10.0.0.2", []byte("key"))
	repo.Stage(peer)

	if !peer.IsPromoted() {
		t.Fatal("a session without an owner of its address must be promoted at once")
	}
	if got, err := repo.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); err != nil || got != peer {
		t.Fatalf("the session must own its internal address: peer=%p err=%v", got, err)
	}
}

// A new session replaces a silent one at once: the client reconnected after
// its old session died.
func TestRepository_StageReplacesSilentOwner(t *testing.T) {
	repo := NewRepository()
	old := newRoutedPeer(1, "10.0.0.2", []byte("key"))
	activate(t, repo, old)
	staleness(old)
	current := newRoutedPeer(2, "10.0.0.2", []byte("key"))
	repo.Stage(current)

	if !current.IsPromoted() || !old.IsClosed() {
		t.Fatalf("a silent session must be replaced at once: promoted=%v oldClosed=%v", current.IsPromoted(), old.IsClosed())
	}
	if got, err := repo.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); err != nil || got != current {
		t.Fatalf("the internal address must route to the new session: peer=%p err=%v", got, err)
	}
}

// While the owner of the address is active, a new session may be a replay:
// it is found by its route ID but owns no route until it is promoted.
func TestRepository_StageWaitsWhileOwnerIsActive(t *testing.T) {
	repo := NewRepository()
	owner := newRoutedPeer(1, "10.0.0.2", []byte("key"))
	activate(t, repo, owner)
	peer := newRoutedPeer(2, "10.0.0.2", []byte("key"))
	repo.Stage(peer)

	if got, found := repo.GetByRouteID(2); !found || got != peer {
		t.Fatal("a staged peer must be found by its route ID")
	}
	if got, err := repo.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); err != nil || got != owner {
		t.Fatalf("the active session must keep its internal address: peer=%p err=%v", got, err)
	}
	if peer.IsPromoted() || owner.IsClosed() {
		t.Fatalf("an active owner must not be replaced at registration: promoted=%v ownerClosed=%v", peer.IsPromoted(), owner.IsClosed())
	}

	repo.Promote(peer)
	if got, err := repo.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); err != nil || got != peer {
		t.Fatalf("a promoted peer must own its internal address: peer=%p err=%v", got, err)
	}
}

// A session that keeps receiving stays protected however old it is.
func TestRepository_ActivityKeepsOwnerProtected(t *testing.T) {
	repo := NewRepository()
	owner := newRoutedPeer(1, "10.0.0.2", []byte("key"))
	activate(t, repo, owner)
	staleness(owner)
	owner.TouchActivity()
	peer := newRoutedPeer(2, "10.0.0.2", []byte("key"))
	repo.Stage(peer)

	if peer.IsPromoted() || owner.IsClosed() {
		t.Fatal("a session that just received a packet must not be replaced at registration")
	}
}

// Promoting a new session of a client replaces its previous session.
func TestRepository_PromoteReplacesPreviousOwner(t *testing.T) {
	repo := NewRepository()
	key := []byte("key")
	old := newRoutedPeer(1, "10.0.0.2", key)
	activate(t, repo, old)
	current := newRoutedPeer(2, "10.0.0.2", key)
	repo.Stage(current)

	repo.Promote(current)

	if !old.IsClosed() {
		t.Fatal("the previous session must be closed")
	}
	if _, found := repo.GetByRouteID(1); found {
		t.Fatal("the previous session must leave the route ID index")
	}
	if got, err := repo.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); err != nil || got != current {
		t.Fatalf("the internal address must route to the new session: peer=%p err=%v", got, err)
	}
	if count := repo.TerminateByPubKey(key); count != 1 {
		t.Fatalf("revocation closed %d sessions, want 1: the public key index holds stale or duplicate entries", count)
	}
}

// A staged peer that never proves itself, such as one built from a replayed
// msg1, must not touch the active session of the same client when it goes.
func TestRepository_RemovingStagedPeerKeepsActiveRoute(t *testing.T) {
	for name, remove := range map[string]func(*Repository, *Peer){
		"delete":    func(repo *Repository, peer *Peer) { repo.Delete(peer) },
		"idle reap": func(repo *Repository, _ *Peer) { repo.reapIdle(time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			repo := NewRepository()
			active := newRoutedPeer(1, "10.0.0.2", []byte("key"))
			activate(t, repo, active)
			staged := newRoutedPeer(2, "10.0.0.2", []byte("key"))
			staged.lastActivity.Store(time.Now().Add(-time.Hour).Unix())
			repo.Stage(staged)

			remove(repo, staged)

			if !staged.IsClosed() {
				t.Fatal("the staged peer must be removed")
			}
			if active.IsClosed() {
				t.Fatal("the active session must stay open")
			}
			if got, err := repo.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); err != nil || got != active {
				t.Fatalf("the internal address must still route to the active session: peer=%p err=%v", got, err)
			}
		})
	}
}

// A client revoked between its handshake and its first packet must not get a
// session.
func TestRepository_RevokedStagedPeerIsNotPromoted(t *testing.T) {
	repo := NewRepository()
	owner := newRoutedPeer(1, "10.0.0.2", []byte("owner-key"))
	activate(t, repo, owner)
	key := []byte("key")
	peer := newRoutedPeer(2, "10.0.0.2", key)
	repo.Stage(peer)

	if count := repo.TerminateByPubKey(key); count != 1 {
		t.Fatalf("revocation closed %d sessions, want the staged one", count)
	}
	repo.Promote(peer)
	if peer.IsPromoted() {
		t.Fatal("a revoked peer must not be promoted")
	}
	if got, err := repo.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); err != nil || got != owner {
		t.Fatalf("a revoked peer must not take the internal address: peer=%p err=%v", got, err)
	}
}

// A dual-stack listener reports IPv4 clients as IPv4-mapped IPv6 addresses;
// logs show them as plain IPv4, with the port that tells NATed clients apart.
func TestPeer_LogValueUnmapsAddresses(t *testing.T) {
	peer := NewPeer(&testCrypto{}, nil,
		netip.MustParseAddr("::ffff:10.0.0.2"),
		netip.MustParseAddrPort("[::ffff:192.0.2.1]:57696"),
		&testEgress{})
	var out bytes.Buffer
	slog.New(slog.NewTextHandler(&out, nil)).Info("event", "peer", peer)

	for _, want := range []string{"peer.external_addr=192.0.2.1:57696", "peer.internal_ip=10.0.0.2"} {
		if !bytes.Contains(out.Bytes(), []byte(want)) {
			t.Errorf("log line lacks %q:\n%s", want, &out)
		}
	}
}

func TestRepository_ReapIdlePeersLoopStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		NewRepository().ReapIdlePeersLoop(ctx)
	}()

	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ReapIdlePeersLoop kept running after its context ended")
	}
}
