package udp

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	serverconfig "tungo/internal/config/server"
	"tungo/internal/config/settings"
	"tungo/internal/protocol"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	"tungo/internal/protocol/noise"
	tunnelrekey "tungo/internal/protocol/rekey"
	"tungo/internal/server/session"
	"tungo/internal/transport/fragment"
	tcptransport "tungo/internal/transport/tcp"

	noiselib "github.com/flynn/noise"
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

// udpRegResponder is a mock responder: it reads one message from the
// registration queue and answers it, then authenticates clientID with
// handshake, or a zero handshake when it is nil, or fails with err. Like the
// real responder it closes the transport when it fails.
type udpRegResponder struct {
	clientID  int
	handshake *noise.Handshake
	err       error
}

func (*udpRegResponder) Accepts([]byte) bool { return true }

func (r *udpRegResponder) Respond(_ context.Context, _ time.Duration, transport noise.ServerTransportCloser) (int, *noise.Handshake, error) {
	clientID, h, err := r.respond(transport)
	if err != nil {
		_ = transport.Close()
		return 0, nil, err
	}
	return clientID, h, nil
}

func (r *udpRegResponder) respond(transport noise.ServerTransport) (int, *noise.Handshake, error) {
	if _, err := transport.ReadMessage(); err != nil {
		return 0, nil, err
	}
	if _, err := transport.Write([]byte("ok")); err != nil {
		return 0, nil, err
	}
	if r.err != nil {
		return 0, nil, r.err
	}
	if r.handshake != nil {
		return r.clientID, r.handshake, nil
	}
	return r.clientID, new(noise.Handshake), nil
}

type udpRegPeers map[string]serverconfig.AllowedPeer

func (p udpRegPeers) Lookup(publicKey []byte) (serverconfig.AllowedPeer, bool) {
	peer, ok := p[string(publicKey)]
	return peer, ok
}

// authenticatedHandshake returns the server side of a real handshake with an
// ML-KEM client and that client's public key: a session made from it carries
// the client's key as registration takes it from a real handshake.
func authenticatedHandshake(t *testing.T) (*noise.Handshake, []byte) {
	t.Helper()
	serverMLKEM, err := noiselib.MLKEM1024.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	serverX25519, err := noiselib.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientMLKEM, err := noiselib.MLKEM1024.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, protocol.PresharedKeyLength)
	if _, err := rand.Read(psk); err != nil {
		t.Fatal(err)
	}
	cookies, err := noise.NewCookieManager()
	if err != nil {
		t.Fatal(err)
	}
	responder := noise.NewResponder(
		serverMLKEM.Public, serverMLKEM.Private, serverX25519.Public, serverX25519.Private,
		udpRegPeers{string(clientMLKEM.Public): {
			MLKEMPublicKey: clientMLKEM.Public, PresharedKey: psk, Enabled: true, ClientID: 1,
		}},
		cookies, noise.NewLoadMonitor(noise.DefaultLoadThreshold),
		func(w io.Writer) io.Writer { return w },
	)

	// The handshake runs over a framed in-memory pipe: what it authenticates
	// does not depend on the transport.
	const frameCap = 8192
	clientEnd, serverEnd := net.Pipe()
	t.Cleanup(func() { _ = clientEnd.Close(); _ = serverEnd.Close() })
	clientConn, err := tcptransport.NewFramedConn(clientEnd, frameCap)
	if err != nil {
		t.Fatal(err)
	}
	serverConn, err := tcptransport.NewFramedConn(serverEnd, frameCap)
	if err != nil {
		t.Fatal(err)
	}
	clientErr := make(chan error, 1)
	go func() {
		client := noise.NewHandshakeClient(clientMLKEM.Public, clientMLKEM.Private, psk, serverMLKEM.Public)
		clientErr <- client.ClientSideHandshake(fragment.NewMessageReadWriter(clientConn, clientConn, frameCap))
	}()
	_, h, err := responder.Respond(context.Background(), settings.HandshakeTimeBudget, struct {
		noise.MessageReader
		net.Conn
	}{fragment.NewMessageReader(serverConn), serverConn})
	if err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if err := <-clientErr; err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	return h, clientMLKEM.Public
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

func hasRegistration(r *registrar, key registrationKey) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.registrations[key]
	return ok
}

// waitFor waits up to a second for cond: AfterFunc removes registrations on a
// goroutine of its own.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestNewRegistrar_CreatesEmptyRegistrations(t *testing.T) {
	ctx := context.Background()
	r := newRegistrar(ctx, nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	if r == nil {
		t.Fatal("expected non-nil registrar")
	}
	if registrationCount(r) != 0 {
		t.Fatal("expected empty registrations map")
	}
}

func TestGetOrCreateRegistration_CreatesNew(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	key := registrationKey{clientAddrPort: netip.MustParseAddrPort("192.168.1.1:1234"), serverAddr: netip.MustParseAddr("192.0.2.1")}

	reg := r.getOrCreateRegistration(key)
	if reg.queue == nil || reg.ctx == nil || reg.cancel == nil {
		t.Fatal("a new registration must have a queue and a context")
	}
	if again := r.getOrCreateRegistration(key); again.queue != reg.queue {
		t.Fatal("expected the same registration on the second call")
	}
}

// A registration lives for the handshake budget from its first packet: the
// budget covers fragment assembly as well as the handshake.
func TestGetOrCreateRegistration_ContextHasHandshakeBudget(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	before := time.Now()
	reg := r.getOrCreateRegistration(registrationKeyN(0))

	deadline, ok := reg.ctx.Deadline()
	if !ok {
		t.Fatal("a registration context must have a deadline")
	}
	if deadline.Before(before.Add(settings.HandshakeTimeBudget)) || deadline.After(time.Now().Add(settings.HandshakeTimeBudget)) {
		t.Fatalf("deadline = %v after creation, want the handshake budget %v", deadline.Sub(before), settings.HandshakeTimeBudget)
	}
}

func TestCloseAll_ClearsRegistrations(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	reg1 := r.getOrCreateRegistration(registrationKey{clientAddrPort: netip.MustParseAddrPort("192.168.1.1:1234"), serverAddr: netip.MustParseAddr("192.0.2.1")})
	reg2 := r.getOrCreateRegistration(registrationKey{clientAddrPort: netip.MustParseAddrPort("192.168.1.2:5678"), serverAddr: netip.MustParseAddr("192.0.2.1")})
	if registrationCount(r) != 2 {
		t.Fatalf("expected 2 registrations, got %d", registrationCount(r))
	}

	r.closeAll()

	if registrationCount(r) != 0 {
		t.Fatalf("expected 0 registrations after CloseAll, got %d", registrationCount(r))
	}
	for i, reg := range []registration{reg1, reg2} {
		if !queueClosed(reg.queue) || reg.ctx.Err() == nil {
			t.Fatalf("registration %d: closeAll must close its queue and cancel its context", i+1)
		}
	}
	r.mu.Lock()
	cursor := r.ringBufferCur
	ringEmpty := !slices.ContainsFunc(r.ringBuffer, func(reg registration) bool { return reg.queue != nil })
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

	responder := &udpRegResponder{err: errors.New("handshake fail")} // cause registration to fail
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}

	r := newRegistrar(ctx, listener, repo, responder, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)

	r.enqueuePacket(key, []byte("hello"))

	// After registration failure, the registration leaves the table.
	waitFor(t, "the failed registration to leave the table", func() bool { return registrationCount(r) == 0 })
}

func TestRegisterClient_Success(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()

	responder := &udpRegResponder{clientID: 1}
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}

	r := newRegistrar(ctx, listener, repo, responder, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)

	reg := r.getOrCreateRegistration(key)
	q := reg.queue

	done := make(chan struct{})
	go func() {
		r.registerClient(key, reg)
		close(done)
	}()

	// Feed the handshake a packet (simulate client hello).
	q.enqueue([]byte("client-hello"))

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for RegisterClient to complete")
	}
	// The registration leaves the table as its goroutine exits, not later
	// through its AfterFunc.
	if hasRegistration(r, key) || reg.ctx.Err() == nil {
		t.Fatal("a finished registration must leave the table and cancel its context at once")
	}

	// The client has no other session, so its first one takes its internal
	// address at once.
	ip := netip.MustParseAddr("10.0.0.2") // AllocateClientIP(10.0.0.0/24, 1) → 10.0.0.2
	peer, found := repo.GetByRouteID(0)
	if !found {
		t.Fatal("expected the session to be registered")
	}
	if routed, err := repo.FindByDestinationIP(ip); !peer.IsPromoted() || err != nil || routed != peer {
		t.Fatalf("a first session must own its internal address at once: promoted=%v peer=%p err=%v", peer.IsPromoted(), routed, err)
	}
}

func TestRegisterClient_CryptoFactoryError_FailsGracefully(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()

	responder := &udpRegResponder{clientID: 1}
	cf := &udpRegCryptoFactory{err: errors.New("crypto failed")}

	r := newRegistrar(ctx, listener, repo, responder, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)

	reg := r.getOrCreateRegistration(key)
	q := reg.queue

	done := make(chan struct{})
	go func() {
		r.registerClient(key, reg)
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

	responder := &udpRegResponder{clientID: -1}
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}

	r := newRegistrar(ctx, listener, repo, responder, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)

	reg := r.getOrCreateRegistration(key)
	q := reg.queue

	done := make(chan struct{})
	go func() {
		r.registerClient(key, reg)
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
// so junk from spoofed addresses cannot lock out real clients. The evicted
// registration leaves the table, so the ring bounds it.
func TestGetOrCreateRegistration_FullTableEvictsOldest(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	regs := make([]registration, maxConcurrentRegistrations)
	for i := range regs {
		regs[i] = r.getOrCreateRegistration(registrationKeyN(i))
	}

	newest := r.getOrCreateRegistration(registrationKeyN(maxConcurrentRegistrations))
	if newest.queue == nil || queueClosed(newest.queue) {
		t.Fatal("a full table must still accept a new registration")
	}
	if !queueClosed(regs[0].queue) || regs[0].ctx.Err() == nil {
		t.Fatal("the oldest registration must be evicted")
	}
	for i, reg := range regs[1:] {
		if queueClosed(reg.queue) {
			t.Fatalf("registration %d was evicted out of order", i+1)
		}
	}
	waitFor(t, "the evicted registration to leave the table", func() bool {
		return !hasRegistration(r, registrationKeyN(0)) && registrationCount(r) == maxConcurrentRegistrations
	})

	// The cursor moves on: the next new registration evicts the next oldest.
	r.getOrCreateRegistration(registrationKeyN(maxConcurrentRegistrations + 1))
	if !queueClosed(regs[1].queue) || queueClosed(regs[2].queue) {
		t.Fatal("the second new registration must evict the second oldest")
	}
	waitFor(t, "the second evicted registration to leave the table", func() bool {
		return !hasRegistration(r, registrationKeyN(1)) && registrationCount(r) == maxConcurrentRegistrations
	})
}

// A packet for an existing registration does not take a ring slot.
func TestGetOrCreateRegistration_ExistingKeyDoesNotEvict(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	first := r.getOrCreateRegistration(registrationKeyN(0))
	for i := 1; i < maxConcurrentRegistrations; i++ {
		r.getOrCreateRegistration(registrationKeyN(i))
	}
	for range maxConcurrentRegistrations {
		r.getOrCreateRegistration(registrationKeyN(maxConcurrentRegistrations - 1))
	}
	if queueClosed(first.queue) {
		t.Fatal("repeated packets of one registration must not evict others")
	}
}

// A late removal of an old registration, such as its AfterFunc running after
// closeAll, must not remove or close a newer registration of the same key.
func TestRemoveRegistration_KeepsNewerRegistrationOfSameKey(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	key := registrationKeyN(0)
	old := r.getOrCreateRegistration(key)
	r.closeAll()
	newer := r.getOrCreateRegistration(key)
	if newer.queue == old.queue {
		t.Fatal("expected a new registration for the same key")
	}

	r.removeRegistration(key, old)

	if registrationCount(r) != 1 {
		t.Fatal("the newer registration was removed from the table")
	}
	if queueClosed(newer.queue) || newer.ctx.Err() != nil {
		t.Fatal("the newer registration was closed")
	}
}

func TestRemoveRegistration_RemovesClosesAndCancelsOwnRegistration(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	key := registrationKeyN(0)
	reg := r.getOrCreateRegistration(key)

	r.removeRegistration(key, reg)

	if registrationCount(r) != 0 || !queueClosed(reg.queue) || reg.ctx.Err() == nil {
		t.Fatal("a registration must leave the table, close its queue and cancel its context")
	}
}

// A registration whose context ends leaves the table without a goroutine of
// its own: one held by unfinished fragments is removed by its budget, and all
// are removed when the server stops.
func TestRegistration_ContextEndRemovesRegistrationWithoutGoroutine(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := newRegistrar(ctx, nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	datagrams := taggedFragments(t, testHandshakeMessage(1337), 1232)
	r.enqueuePacket(registrationKeyN(0), datagrams[0]) // the last fragment never arrives
	reg := r.getOrCreateRegistration(registrationKeyN(0))

	cancel()

	waitFor(t, "the registration to leave the table", func() bool { return registrationCount(r) == 0 })
	if !queueClosed(reg.queue) {
		t.Fatal("the registration's queue must be closed")
	}
}

// A registered session keeps the client's key, so revoking the client in the
// configuration closes it, and gets the client's IPv6 address.
// After NAT roaming the peer's packets must go to the new address.
func TestRegisterClient_PeerFollowsAddressChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listener, key := registrationTestSockets(t)
	roamed, _ := registrationTestSockets(t)
	repo := session.NewRepository()
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	r := newRegistrar(ctx, listener, repo, &udpRegResponder{clientID: 1}, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	reg := r.getOrCreateRegistration(key)
	reg.queue.enqueue([]byte("client-hello"))
	r.registerClient(key, reg)
	peer, found := repo.GetByRouteID(0)
	if !found {
		t.Fatal("expected the session to be registered")
	}

	repo.UpdateExternalAddr(peer, roamed.LocalAddr().(*net.UDPAddr).AddrPort())
	if err := peer.Send([]byte("packet")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, settings.DefaultMTU)
	n, err := roamed.Read(buf)
	if err != nil {
		t.Fatalf("the packet did not reach the new address: %v", err)
	}
	if !bytes.HasSuffix(buf[:n], []byte("packet")) {
		t.Fatalf("got %q at the new address", buf[:n])
	}
}

func TestRegisterClient_RegisteredPeerCanSend(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	// The listener doubles as the client: datagrams sent to it can be read back.
	key.clientAddrPort = listener.LocalAddr().(*net.UDPAddr).AddrPort()
	r := newRegistrar(ctx, listener, repo, &udpRegResponder{clientID: 1}, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	reg := r.getOrCreateRegistration(key)
	reg.queue.enqueue([]byte("client-hello"))
	r.registerClient(key, reg)
	peer, found := repo.GetByRouteID(0)
	if !found {
		t.Fatal("expected the session to be registered")
	}

	if err := peer.Send([]byte("packet")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, settings.DefaultMTU)
	for {
		n, err := listener.Read(buf)
		if err != nil {
			t.Fatalf("the peer's packet was not sent: %v", err)
		}
		if bytes.HasSuffix(buf[:n], []byte("packet")) {
			break
		}
	}
}

func TestRegisterClient_KeepsClientKeyAndIPv6(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()

	handshake, pubKey := authenticatedHandshake(t)
	responder := &udpRegResponder{clientID: 1, handshake: handshake}
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}

	r := newRegistrar(ctx, listener, repo, responder, cf.FromHandshake,
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("fd00::/64"),
		settings.DefaultMTU,
	)

	reg := r.getOrCreateRegistration(key)
	q := reg.queue

	done := make(chan struct{})
	go func() {
		r.registerClient(key, reg)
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

	// IPv6 allocation (fd00::2 for clientID=1) should be in allowedAddrs.
	if !peer.IsSourceAllowed(netip.MustParseAddr("fd00::2")) {
		t.Fatal("expected IPv6 address to be allowed")
	}
	if count := repo.TerminateByPubKey(pubKey); count != 1 || !peer.IsClosed() {
		t.Fatalf("revoking the client key closed %d sessions, closed=%v; want the registered one", count, peer.IsClosed())
	}
}

// Registration must not touch the client's active session: only the new
// session's first authenticated packet replaces it.
func TestRegisterClient_KeepsExistingSessionUntilPromoted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()
	responder := &udpRegResponder{clientID: 1}
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}

	r := newRegistrar(ctx, listener, repo, responder, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	internalIP := netip.MustParseAddr("10.0.0.2")
	staleRekey := tunnelrekey.NewServerRekeyCoordinator(
		rekey.NewStateMachine(udpRegEpochManager{}, []byte("old-c2s"), []byte("old-s2c")),
		nil,
	)
	existing := session.NewPeerWithAuth(
		udpRegCrypto{routeID: 1}, staleRekey, internalIP, netip.MustParseAddrPort("192.168.1.10:1234"), nil, nil,
		newSender(io.Discard, udpRegCrypto{}, settings.DefaultMTU),
	)
	repo.Stage(existing)
	repo.Promote(existing)

	reg := r.getOrCreateRegistration(key)
	q := reg.queue
	done := make(chan struct{})
	go func() {
		r.registerClient(key, reg)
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

	repo.Promote(staged)
	if !existing.IsClosed() {
		t.Fatal("promoting the new session must close the previous one")
	}
	if routed, err := repo.FindByDestinationIP(internalIP); err != nil || routed != staged {
		t.Fatalf("the internal address must route to the new session: peer=%p err=%v", routed, err)
	}
}

func TestGetOrCreateRegistration_SecondCallReusesRegistration(t *testing.T) {
	r := newRegistrar(context.Background(), nil, nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)
	addr := netip.MustParseAddrPort("192.168.1.1:1234")
	key := registrationKey{clientAddrPort: addr, serverAddr: netip.MustParseAddr("192.0.2.1")}

	reg1 := r.getOrCreateRegistration(key)
	if reg2 := r.getOrCreateRegistration(key); reg2.queue != reg1.queue {
		t.Fatal("expected the same registration on the second call")
	}

	// A different address gets a new registration.
	reg3 := r.getOrCreateRegistration(registrationKey{clientAddrPort: netip.MustParseAddrPort("192.168.1.2:5678"), serverAddr: key.serverAddr})
	if reg3.queue == reg1.queue {
		t.Fatal("expected a different registration for a different address")
	}

	// A client can contact multiple IPs of a wildcard listener from one port.
	// Each handshake must retain its own reply source, including cookie retries.
	otherLocal := registrationKey{clientAddrPort: addr, serverAddr: netip.MustParseAddr("192.0.2.2")}
	reg4 := r.getOrCreateRegistration(otherLocal)
	if reg4.queue == reg1.queue {
		t.Fatal("handshakes to different local IPs must use different registrations")
	}
	r.removeRegistration(key, reg1)
	if _, err := reg1.queue.ReadMessage(); err != io.EOF {
		t.Fatalf("removed queue read error = %v, want EOF", err)
	}
	reg4.queue.enqueue([]byte("retry"))
	if msg, err := reg4.queue.ReadMessage(); err != nil || string(msg) != "retry" {
		t.Fatalf("other local IP's queue was affected: err=%v data=%q", err, msg)
	}
}

// recordingResponder counts registrations and hands every message they read
// to the test, until the registration's queue closes.
type recordingResponder struct {
	calls    atomic.Int32
	messages chan []byte
	rejects  bool         // Accepts rejects every message when set
	screened atomic.Int32 // messages passed to Accepts
}

func (r *recordingResponder) Accepts([]byte) bool {
	r.screened.Add(1)
	return !r.rejects
}

func newRecordingResponder() *recordingResponder {
	return &recordingResponder{messages: make(chan []byte, 4)}
}

func (r *recordingResponder) Respond(_ context.Context, _ time.Duration, transport noise.ServerTransportCloser) (int, *noise.Handshake, error) {
	r.calls.Add(1)
	for {
		msg, err := transport.ReadMessage()
		if err != nil {
			_ = transport.Close()
			return 0, nil, err
		}
		r.messages <- msg
	}
}

func (r *recordingResponder) nextMessage(t *testing.T) []byte {
	t.Helper()
	select {
	case msg := <-r.messages:
		return msg
	case <-time.After(time.Second):
		t.Fatal("the registration did not read a message")
		return nil
	}
}

func newRecordingRegistrar(t *testing.T, responder *recordingResponder) (*registrar, registrationKey) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel) // ends every registration and its goroutine
	listener, key := registrationTestSockets(t)
	return newRegistrar(ctx, listener, session.NewRepository(), responder, nil,
		netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU), key
}

// Fragments alone start no registration goroutine: it starts once msg1 is
// whole, so junk fragments cost no goroutine.
func TestEnqueuePacket_StartsRegistrationOnWholeMessage(t *testing.T) {
	responder := newRecordingResponder()
	r, key := newRecordingRegistrar(t, responder)
	msg := testHandshakeMessage(1337)
	datagrams := taggedFragments(t, msg, 400)

	for _, d := range datagrams[:len(datagrams)-1] {
		r.enqueuePacket(key, d)
	}
	time.Sleep(20 * time.Millisecond)
	if got := responder.calls.Load(); got != 0 {
		t.Fatalf("registrations started on fragments = %d, want 0", got)
	}

	r.enqueuePacket(key, datagrams[len(datagrams)-1])

	if got := responder.nextMessage(t); !bytes.Equal(got, msg) {
		t.Fatal("the registration must read the assembled msg1")
	}
	if got := responder.calls.Load(); got != 1 {
		t.Fatalf("registrations started = %d, want 1", got)
	}
}

// A second whole message, such as a cookie retry, goes to the running
// registration: a registration starts once.
func TestEnqueuePacket_RetryDoesNotStartAnotherRegistration(t *testing.T) {
	responder := newRecordingResponder()
	r, key := newRecordingRegistrar(t, responder)

	r.enqueuePacket(key, []byte("msg1"))
	responder.nextMessage(t)
	r.enqueuePacket(key, []byte("msg1 with cookie"))

	if got := responder.nextMessage(t); string(got) != "msg1 with cookie" {
		t.Fatalf("the running registration read %q, want the retry", got)
	}
	if got := responder.calls.Load(); got != 1 {
		t.Fatalf("registrations started = %d, want 1", got)
	}
}

// A fragment cannot be screened before assembly: it reaches its registration,
// and only the assembled message is screened.
func TestEnqueuePacket_ScreensFragmentsOnlyOnceAssembled(t *testing.T) {
	responder := newRecordingResponder()
	r, key := newRecordingRegistrar(t, responder)
	datagrams := taggedFragments(t, testHandshakeMessage(1337), 400)

	for _, d := range datagrams[:len(datagrams)-1] {
		r.enqueuePacket(key, d)
	}
	if registrationCount(r) != 1 || responder.screened.Load() != 0 {
		t.Fatalf("registrations = %d, screened = %d; want fragments queued unscreened", registrationCount(r), responder.screened.Load())
	}

	r.enqueuePacket(key, datagrams[len(datagrams)-1])
	responder.nextMessage(t)
	if responder.screened.Load() != 1 {
		t.Fatalf("screened = %d, want the assembled message once", responder.screened.Load())
	}
}

// An assembled message the responder does not accept starts no registration
// goroutine.
func TestEnqueuePacket_RejectedAssembledMessageStartsNoRegistration(t *testing.T) {
	responder := newRecordingResponder()
	responder.rejects = true
	r, key := newRecordingRegistrar(t, responder)

	for _, d := range taggedFragments(t, testHandshakeMessage(1337), 400) {
		r.enqueuePacket(key, d)
	}

	time.Sleep(20 * time.Millisecond)
	if got := responder.calls.Load(); got != 0 {
		t.Fatalf("registrations started = %d, want 0", got)
	}
	if responder.screened.Load() != 1 {
		t.Fatalf("screened = %d, want the assembled message once", responder.screened.Load())
	}
}

// datagramRecorder keeps every Write as one datagram, as a UDP socket sends.
type datagramRecorder struct{ datagrams [][]byte }

func (d *datagramRecorder) Write(p []byte) (int, error) {
	d.datagrams = append(d.datagrams, bytes.Clone(p))
	return len(p), nil
}

func (*datagramRecorder) Read([]byte) (int, error) { return 0, io.EOF }

// A real ML-KEM client's msg1 is too large for one datagram: its fragments
// pass the screen, the assembled msg1 passes it, and the real responder
// registers the client.
func TestEnqueuePacket_RegistersFragmentedMLKEMClientThroughRealResponder(t *testing.T) {
	serverMLKEM, err := noiselib.MLKEM1024.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	serverX25519, err := noiselib.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientMLKEM, err := noiselib.MLKEM1024.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	psk := make([]byte, protocol.PresharedKeyLength)
	if _, err := rand.Read(psk); err != nil {
		t.Fatal(err)
	}
	cookies, err := noise.NewCookieManager()
	if err != nil {
		t.Fatal(err)
	}
	const budget = 1232
	responder := noise.NewResponder(
		serverMLKEM.Public, serverMLKEM.Private, serverX25519.Public, serverX25519.Private,
		udpRegPeers{string(clientMLKEM.Public): {
			MLKEMPublicKey: clientMLKEM.Public, PresharedKey: psk, Enabled: true, ClientID: 1,
		}},
		cookies, noise.NewLoadMonitor(noise.DefaultLoadThreshold),
		func(w io.Writer) io.Writer { return fragment.NewWriter(w, budget) },
	)

	// The client sends msg1; its reply never comes, which ends the client side.
	sent := &datagramRecorder{}
	client := noise.NewHandshakeClient(clientMLKEM.Public, clientMLKEM.Private, psk, serverMLKEM.Public)
	_ = client.ClientSideHandshake(fragment.NewMessageReadWriter(sent, sent, budget))
	if len(sent.datagrams) < 2 {
		t.Fatalf("msg1 went out in %d datagrams, want fragments", len(sent.datagrams))
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	listener, key := registrationTestSockets(t)
	repo := session.NewRepository()
	cf := &udpRegCryptoFactory{
		crypto: udpRegCrypto{},
		ctrl:   rekey.NewStateMachine(udpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	r := newRegistrar(ctx, listener, repo, responder, cf.FromHandshake, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU)

	for _, d := range sent.datagrams {
		r.enqueuePacket(key, d)
	}

	waitFor(t, "the client to be registered", func() bool {
		_, found := repo.GetByRouteID(0)
		return found
	})
}
