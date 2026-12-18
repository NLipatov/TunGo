package udp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	"tungo/internal/protocol/noise"
	tunnelrekey "tungo/internal/protocol/rekey"
	"tungo/internal/server/session"
)

// udpRegEpochManager is a mock epoch manager.
type udpRegEpochManager struct{}

func (udpRegEpochManager) StageEpoch(_, _ []byte) (uint16, error) { return 0, nil }
func (udpRegEpochManager) PromoteSendEpoch(uint16)                {}
func (udpRegEpochManager) RetirePreviousEpoch() bool              { return true }

// udpRegCrypto is a mock crypto.
// udpRegCrypto is a mock crypto; like the UDP crypto it has a route ID, by
// which a staged peer is found.
type udpRegCrypto struct{ routeID uint64 }

func (udpRegCrypto) Encrypt(b []byte) ([]byte, error)         { return b, nil }
func (udpRegCrypto) Decrypt(b []byte) ([]byte, uint16, error) { return b, 0, nil }
func (c udpRegCrypto) RouteID() uint64                        { return c.routeID }

// udpRegHandshake is a mock handshake that reads from registration queue.
type udpRegHandshake struct {
	clientID int
	err      error
	id       [32]byte
	c2s, s2c []byte
}

func (h *udpRegHandshake) ID() [32]byte              { return h.id }
func (h *udpRegHandshake) KeyClientToServer() []byte { return h.c2s }
func (h *udpRegHandshake) KeyServerToClient() []byte { return h.s2c }
func (h *udpRegHandshake) ClientSideHandshake(_ io.ReadWriter) error {
	return nil
}
func (h *udpRegHandshake) ServerSideHandshake(transport noise.HandshakeTransport) (int, error) {
	// Simulate handshake: read from queue, write response.
	buf := make([]byte, 1024)
	if _, err := transport.Read(buf); err != nil {
		return 0, err
	}
	if _, err := transport.Write([]byte("ok")); err != nil {
		return 0, err
	}
	if h.err != nil {
		return 0, h.err
	}
	return h.clientID, nil
}

func (*udpRegHandshake) RespondRekey(_, _ []byte, _ noise.HandshakePattern) ([]byte, []byte, []byte, error) {
	return nil, nil, nil, errors.New("rekey is not used by registration tests")
}

type udpRegHandshakeFactory struct {
	handshake *udpRegHandshake
}

func (f *udpRegHandshakeFactory) NewHandshake() handshake {
	return f.handshake
}

type udpRegCryptoFactory struct {
	crypto chacha20.Crypto
	ctrl   epochController
	err    error
}

func (f *udpRegCryptoFactory) FromHandshake(chacha20.KeyMaterial, bool) (chacha20.Crypto, epochController, error) {
	if f.err != nil {
		return nil, nil, f.err
	}
	return f.crypto, f.ctrl, nil
}

func registrationTestSockets(t *testing.T) (*net.UDPConn, registrationKey) {
	t.Helper()
	listen := func() *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	server, client := listen(), listen()
	return server, registrationKey{
		clientAddrPort: client.LocalAddr().(*net.UDPAddr).AddrPort(),
		serverAddr:     server.LocalAddr().(*net.UDPAddr).AddrPort().Addr(),
	}
}

func registrationCount(r *registrar) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.registrations)
}

func TestNewRegistrar_CreatesEmptyRegistrations(t *testing.T) {
	ctx := context.Background()
	r := newRegistrar(ctx, nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})
	if r == nil {
		t.Fatal("expected non-nil registrar")
	}
	if registrationCount(r) != 0 {
		t.Fatal("expected empty registrations map")
	}
}

func TestGetOrCreateRegistrationQueue_CreatesNew(t *testing.T) {
	ctx := context.Background()
	r := newRegistrar(ctx, nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})

	addr := netip.MustParseAddrPort("192.168.1.1:1234")
	key := registrationKey{clientAddrPort: addr, serverAddr: netip.MustParseAddr("192.0.2.1")}
	q, isNew := r.getOrCreateRegistrationQueue(key)
	if !isNew {
		t.Fatal("expected isNew=true for first call")
	}
	if q == nil {
		t.Fatal("expected non-nil queue")
	}

	// Second call returns existing.
	q2, isNew2 := r.getOrCreateRegistrationQueue(key)
	if isNew2 {
		t.Fatal("expected isNew=false for second call")
	}
	if q2 != q {
		t.Fatal("expected same queue on second call")
	}
}

func TestCloseAll_ClearsRegistrations(t *testing.T) {
	ctx := context.Background()
	r := newRegistrar(ctx, nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})

	q1, _ := r.getOrCreateRegistrationQueue(registrationKey{clientAddrPort: netip.MustParseAddrPort("192.168.1.1:1234"), serverAddr: netip.MustParseAddr("192.0.2.1")})
	q2, _ := r.getOrCreateRegistrationQueue(registrationKey{clientAddrPort: netip.MustParseAddrPort("192.168.1.2:5678"), serverAddr: netip.MustParseAddr("192.0.2.1")})
	defer func() {
		if !queueClosed(q1) || !queueClosed(q2) {
			t.Fatal("closeAll must close every queue")
		}
	}()

	if registrationCount(r) != 2 {
		t.Fatalf("expected 2 registrations, got %d", registrationCount(r))
	}

	r.closeAll()

	if registrationCount(r) != 0 {
		t.Fatalf("expected 0 registrations after CloseAll, got %d", registrationCount(r))
	}
	r.mu.Lock()
	cursor := r.ringBufferCur
	ringEmpty := !slices.ContainsFunc(r.ringBuffer, func(q *registrationQueue) bool { return q != nil })
	r.mu.Unlock()
	if cursor != 0 || !ringEmpty {
		t.Fatalf("closeAll must reset the ring: cursor=%d empty=%v", cursor, ringEmpty)
	}
}

func TestEnqueuePacket_CreatesQueueAndStartsRegistration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()

	hf := &udpRegHandshakeFactory{
		handshake: &udpRegHandshake{
			err: errors.New("handshake fail"), // cause registration to fail
		},
	}
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}

	r := newRegistrar(ctx, listener, repo, hf.NewHandshake, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})

	r.enqueuePacket(key, []byte("hello"))

	// After registration failure, the queue should be removed.
	// Give time for the registration goroutine to complete.
	time.Sleep(100 * time.Millisecond)
	if registrationCount(r) != 0 {
		t.Fatalf("expected registration removed after failure, got %d", registrationCount(r))
	}
}

func TestRegisterClient_Success(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()

	hf := &udpRegHandshakeFactory{
		handshake: &udpRegHandshake{
			clientID: 1,
			c2s:      make([]byte, 32),
			s2c:      make([]byte, 32),
		},
	}
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}

	r := newRegistrar(ctx, listener, repo, hf.NewHandshake, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})

	q, _ := r.getOrCreateRegistrationQueue(key)

	done := make(chan struct{})
	go func() {
		r.registerClient(key, q)
		close(done)
	}()

	// Feed the handshake a packet (simulate client hello).
	q.enqueue([]byte("client-hello"))

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for RegisterClient to complete")
	}

	// The session is staged: found by its route ID, but owning no route to
	// its internal address until its first authenticated packet.
	ip := netip.MustParseAddr("10.0.0.2") // AllocateClientIP(10.0.0.0/24, 1) → 10.0.0.2
	peer, found := repo.GetByRouteID(0)
	if !found || peer.IsPromoted() {
		t.Fatalf("expected a staged peer: found=%v", found)
	}
	if _, err := repo.FindByDestinationIP(ip); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("a staged peer must not own its internal address: err=%v", err)
	}
}

func TestRegisterClient_CryptoFactoryError_FailsGracefully(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()

	hf := &udpRegHandshakeFactory{
		handshake: &udpRegHandshake{
			clientID: 1,
			c2s:      make([]byte, 32),
			s2c:      make([]byte, 32),
		},
	}
	cf := &udpRegCryptoFactory{err: errors.New("crypto failed")}

	r := newRegistrar(ctx, listener, repo, hf.NewHandshake, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})

	q, _ := r.getOrCreateRegistrationQueue(key)

	done := make(chan struct{})
	go func() {
		r.registerClient(key, q)
		close(done)
	}()

	q.enqueue([]byte("client-hello"))

	select {
	case <-done:
		// Registration completed (with failure)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for RegisterClient to complete")
	}

	// No session should have been staged due to crypto error
	if _, found := repo.GetByRouteID(0); found {
		t.Fatal("expected no session in repo after crypto error")
	}
}

func TestRegisterClient_NegativeClientID_FailsAllocation(t *testing.T) {
	// Negative clientID causes AllocateClientIP to fail.
	// UDP registrar logs and returns silently, no session added.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()

	hf := &udpRegHandshakeFactory{
		handshake: &udpRegHandshake{
			clientID: -1, // invalid
			c2s:      make([]byte, 32),
			s2c:      make([]byte, 32),
		},
	}
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}

	r := newRegistrar(ctx, listener, repo, hf.NewHandshake, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})

	q, _ := r.getOrCreateRegistrationQueue(key)

	done := make(chan struct{})
	go func() {
		r.registerClient(key, q)
		close(done)
	}()

	q.enqueue([]byte("client-hello"))

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for RegisterClient to complete")
	}

	// No session should be staged due to allocation failure.
	if _, found := repo.GetByRouteID(0); found {
		t.Fatal("expected no session in repo after allocation failure")
	}
}

type udpRegHandshakeResult struct {
	pubKey     []byte
	allowedIPs []netip.Prefix
}

func (r *udpRegHandshakeResult) ClientPubKey() []byte       { return r.pubKey }
func (r *udpRegHandshakeResult) AllowedIPs() []netip.Prefix { return r.allowedIPs }

// udpRegHandshakeWithResult extends udpRegHandshake with HandshakeWithResult.
type udpRegHandshakeWithResult struct {
	udpRegHandshake
	result *udpRegHandshakeResult
}

func (h *udpRegHandshakeWithResult) ClientPubKey() []byte       { return h.result.ClientPubKey() }
func (h *udpRegHandshakeWithResult) AllowedIPs() []netip.Prefix { return h.result.AllowedIPs() }

type udpRegHandshakeWithResultFactory struct {
	handshake *udpRegHandshakeWithResult
}

func (f *udpRegHandshakeWithResultFactory) NewHandshake() handshake {
	return f.handshake
}

func registrationKeyN(i int) registrationKey {
	ip := netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
	return registrationKey{clientAddrPort: netip.AddrPortFrom(ip, 1234), serverAddr: netip.MustParseAddr("192.0.2.1")}
}

func queueClosed(q *registrationQueue) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.closed
}

// A full table evicts its oldest registration instead of refusing new ones,
// so junk from spoofed addresses cannot lock out real clients.
func TestGetOrCreateRegistrationQueue_FullTableEvictsOldest(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})
	queues := make([]*registrationQueue, maxConcurrentRegistrations)
	for i := range queues {
		queues[i], _ = r.getOrCreateRegistrationQueue(registrationKeyN(i))
	}

	newest, isNew := r.getOrCreateRegistrationQueue(registrationKeyN(maxConcurrentRegistrations))
	if !isNew || newest == nil || queueClosed(newest) {
		t.Fatal("a full table must still accept a new registration")
	}
	if !queueClosed(queues[0]) {
		t.Fatal("the oldest registration must be evicted")
	}
	for i, q := range queues[1:] {
		if queueClosed(q) {
			t.Fatalf("registration %d was evicted out of order", i+1)
		}
	}

	// The cursor moves on: the next new registration evicts the next oldest.
	r.getOrCreateRegistrationQueue(registrationKeyN(maxConcurrentRegistrations + 1))
	if !queueClosed(queues[1]) || queueClosed(queues[2]) {
		t.Fatal("the second new registration must evict the second oldest")
	}

	// An evicted registration leaves the map when its goroutine exits.
	r.removeRegistrationQueue(registrationKeyN(0), queues[0])
	r.removeRegistrationQueue(registrationKeyN(1), queues[1])
	if got := registrationCount(r); got != maxConcurrentRegistrations {
		t.Fatalf("registrations = %d, want %d", got, maxConcurrentRegistrations)
	}
}

// A packet for an existing registration does not take a ring slot.
func TestGetOrCreateRegistrationQueue_ExistingKeyDoesNotEvict(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})
	first, _ := r.getOrCreateRegistrationQueue(registrationKeyN(0))
	for i := 1; i < maxConcurrentRegistrations; i++ {
		r.getOrCreateRegistrationQueue(registrationKeyN(i))
	}
	for range maxConcurrentRegistrations {
		r.getOrCreateRegistrationQueue(registrationKeyN(maxConcurrentRegistrations - 1))
	}
	if queueClosed(first) {
		t.Fatal("repeated packets of one registration must not evict others")
	}
}

// The goroutine of an old registration must not remove or close a newer
// registration of the same endpoint pair when it exits.
func TestRemoveRegistrationQueue_KeepsNewerRegistrationOfSameKey(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})
	key := registrationKeyN(0)
	old, _ := r.getOrCreateRegistrationQueue(key)
	r.closeAll()
	newer, isNew := r.getOrCreateRegistrationQueue(key)
	if !isNew || newer == old {
		t.Fatal("expected a new registration for the same key")
	}

	r.removeRegistrationQueue(key, old)

	if registrationCount(r) != 1 {
		t.Fatal("the newer registration was removed from the map")
	}
	if queueClosed(newer) {
		t.Fatal("the newer registration was closed")
	}
}

func TestRemoveRegistrationQueue_RemovesAndClosesOwnQueue(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})
	key := registrationKeyN(0)
	q, _ := r.getOrCreateRegistrationQueue(key)

	r.removeRegistrationQueue(key, q)

	if registrationCount(r) != 0 || !queueClosed(q) {
		t.Fatal("a registration must leave the map and close its queue")
	}
}

func TestRegisterClient_HandshakeWithResult_IPv6(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()

	hf := &udpRegHandshakeWithResultFactory{
		handshake: &udpRegHandshakeWithResult{
			udpRegHandshake: udpRegHandshake{
				clientID: 1,
				c2s:      make([]byte, 32),
				s2c:      make([]byte, 32),
			},
			result: &udpRegHandshakeResult{
				pubKey:     []byte("test-client-pub-key-32-bytes!!!!"),
				allowedIPs: []netip.Prefix{netip.MustParsePrefix("192.168.100.0/24")},
			},
		},
	}
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}

	r := newRegistrar(ctx, listener, repo, hf.NewHandshake, cf.FromHandshake,
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("fd00::/64"),
	)

	q, _ := r.getOrCreateRegistrationQueue(key)

	done := make(chan struct{})
	go func() {
		r.registerClient(key, q)
		close(done)
	}()

	q.enqueue([]byte("client-hello"))

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for RegisterClient to complete")
	}

	// Verify session has auth data.
	peer, found := repo.GetByRouteID(0)
	if !found {
		t.Fatal("expected a staged peer in repo")
	}

	// HandshakeWithResult allowedIPs (192.168.100.0/24) should be applied.
	if !peer.IsSourceAllowed(netip.MustParseAddr("192.168.100.5")) {
		t.Fatal("expected allowedIPs from handshake result to be applied")
	}

	// IPv6 allocation (fd00::2 for clientID=1) should be in allowedAddrs.
	if !peer.IsSourceAllowed(netip.MustParseAddr("fd00::2")) {
		t.Fatal("expected IPv6 address to be allowed")
	}
}

// udpRegCookieHandshake returns ErrCookieRequired (after reading from transport)
// so the retry loop creates a fresh handshake.
type udpRegCookieHandshake struct {
	udpRegHandshake
}

func (h *udpRegCookieHandshake) ServerSideHandshake(transport noise.HandshakeTransport) (int, error) {
	buf := make([]byte, 1024)
	if _, err := transport.Read(buf); err != nil {
		return 0, err
	}
	if _, err := transport.Write([]byte("cookie")); err != nil {
		return 0, err
	}
	return 0, noise.ErrCookieRequired
}

// udpRegCookieHandshakeFactory returns a cookie handshake first, then a
// successful handshake on the second call.
type udpRegCookieHandshakeFactory struct {
	calls    int
	clientID int
}

func (f *udpRegCookieHandshakeFactory) NewHandshake() handshake {
	f.calls++
	if f.calls == 1 {
		return &udpRegCookieHandshake{}
	}
	return &udpRegHandshake{
		clientID: f.clientID,
		c2s:      make([]byte, 32),
		s2c:      make([]byte, 32),
	}
}

func TestRegisterClient_CookieRetry_Success(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()

	hf := &udpRegCookieHandshakeFactory{clientID: 1}
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}

	r := newRegistrar(ctx, listener, repo, hf.NewHandshake, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})

	q, _ := r.getOrCreateRegistrationQueue(key)

	done := make(chan struct{})
	go func() {
		r.registerClient(key, q)
		close(done)
	}()

	// First packet triggers cookie response, second packet is the retry.
	q.enqueue([]byte("client-hello"))
	q.enqueue([]byte("client-hello-with-cookie"))

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for RegisterClient to complete")
	}

	// Verify session was staged after cookie retry.
	if _, found := repo.GetByRouteID(0); !found {
		t.Fatal("expected a staged peer in repo after cookie retry")
	}
	if hf.calls != 2 {
		t.Fatalf("expected 2 handshake attempts (cookie + retry), got %d", hf.calls)
	}
}

// Registration must not touch the client's active session: only the new
// session's first authenticated packet replaces it.
func TestRegisterClient_KeepsExistingSessionUntilPromoted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()
	hf := &udpRegHandshakeFactory{
		handshake: &udpRegHandshake{
			clientID: 1,
			c2s:      make([]byte, 32),
			s2c:      make([]byte, 32),
		},
	}
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}

	r := newRegistrar(ctx, listener, repo, hf.NewHandshake, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})
	internalIP := netip.MustParseAddr("10.0.0.2")
	staleRekey := tunnelrekey.NewServerRekeyCoordinator(
		rekey.NewStateMachine(udpRegEpochManager{}, []byte("old-c2s"), []byte("old-s2c")),
		nil,
	)
	existing := session.NewPeerWithAuth(
		udpRegCrypto{routeID: 1}, staleRekey, internalIP, netip.MustParseAddrPort("192.168.1.10:1234"), nil, nil,
		newPeerSender(io.Discard, udpRegCrypto{}),
	)
	repo.Stage(existing)
	if err := repo.Promote(existing); err != nil {
		t.Fatal(err)
	}

	q, _ := r.getOrCreateRegistrationQueue(key)
	done := make(chan struct{})
	go func() {
		r.registerClient(key, q)
		close(done)
	}()
	q.enqueue([]byte("client-hello"))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for RegisterClient to complete")
	}

	staged, found := repo.GetByRouteID(0)
	if !found {
		t.Fatal("expected the new session to be staged")
	}
	if existing.IsClosed() {
		t.Fatal("registration must not close the active session")
	}
	if routed, err := repo.FindByDestinationIP(internalIP); err != nil || routed != existing {
		t.Fatalf("the active session must keep its internal address: peer=%p err=%v", routed, err)
	}

	if err := repo.Promote(staged); err != nil {
		t.Fatal(err)
	}
	if !existing.IsClosed() {
		t.Fatal("promoting the new session must close the previous one")
	}
	if routed, err := repo.FindByDestinationIP(internalIP); err != nil || routed != staged {
		t.Fatalf("the internal address must route to the new session: peer=%p err=%v", routed, err)
	}
}

func TestGetOrCreateRegistrationQueue_SecondCallReusesQueue(t *testing.T) {
	ctx := context.Background()
	r := newRegistrar(ctx, nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{})

	addr := netip.MustParseAddrPort("192.168.1.1:1234")
	key := registrationKey{clientAddrPort: addr, serverAddr: netip.MustParseAddr("192.0.2.1")}

	q1, isNew1 := r.getOrCreateRegistrationQueue(key)
	if !isNew1 {
		t.Fatal("expected isNew=true for first call")
	}

	q2, isNew2 := r.getOrCreateRegistrationQueue(key)
	if isNew2 {
		t.Fatal("expected isNew=false for second call")
	}
	if q1 != q2 {
		t.Fatal("expected same queue instance on second call")
	}

	// Different address gets a new queue.
	addr2 := netip.MustParseAddrPort("192.168.1.2:5678")
	q3, isNew3 := r.getOrCreateRegistrationQueue(registrationKey{clientAddrPort: addr2, serverAddr: key.serverAddr})
	if !isNew3 {
		t.Fatal("expected isNew=true for different address")
	}
	if q3 == q1 {
		t.Fatal("expected different queue for different address")
	}

	// A client can contact multiple IPs of a wildcard listener from one port.
	// Each handshake must retain its own reply source, including cookie retries.
	otherLocal := registrationKey{clientAddrPort: addr, serverAddr: netip.MustParseAddr("192.0.2.2")}
	q4, isNew4 := r.getOrCreateRegistrationQueue(otherLocal)
	if !isNew4 || q4 == q1 {
		t.Fatal("handshakes to different local IPs must use different queues")
	}
	r.removeRegistrationQueue(key, q1)
	if _, err := q1.ReadInto(make([]byte, 1)); err != io.EOF {
		t.Fatalf("removed queue read error = %v, want EOF", err)
	}
	q4.enqueue([]byte("retry"))
	buf := make([]byte, 5)
	if n, err := q4.ReadInto(buf); err != nil || string(buf[:n]) != "retry" {
		t.Fatalf("other local IP's queue was affected: n=%d err=%v data=%q", n, err, buf[:n])
	}
}
