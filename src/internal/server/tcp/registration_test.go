package tcp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	"tungo/internal/protocol/noise"
	"tungo/internal/server/session"
	tcptransport "tungo/internal/transport/tcp"
)

// tcpRegHandshake is a mock handshake.
type tcpRegHandshake struct {
	clientID int
	id       [32]byte
	c2s, s2c []byte
	err      error
}

func (h *tcpRegHandshake) ID() [32]byte              { return h.id }
func (h *tcpRegHandshake) KeyClientToServer() []byte { return h.c2s }
func (h *tcpRegHandshake) KeyServerToClient() []byte { return h.s2c }
func (*tcpRegHandshake) ClientSideHandshake(_ io.ReadWriter) error {
	return nil
}
func (h *tcpRegHandshake) ServerSideHandshake(_ noise.HandshakeTransport) (int, error) {
	if h.err != nil {
		return 0, h.err
	}
	return h.clientID, nil
}

func (*tcpRegHandshake) RespondRekey(_, _ []byte, _ noise.HandshakePattern) ([]byte, []byte, []byte, error) {
	return nil, nil, nil, errors.New("rekey is not used by registration tests")
}

// tcpRegHandshakeFactory returns a pre-configured handshake.
type tcpRegHandshakeFactory struct {
	handshake *tcpRegHandshake
}

func (f *tcpRegHandshakeFactory) NewHandshake() handshake {
	return f.handshake
}

// tcpRegCrypto is a mock crypto.
type tcpRegCrypto struct{}

func (tcpRegCrypto) Encrypt(b []byte) ([]byte, error)         { return b, nil }
func (tcpRegCrypto) Decrypt(b []byte) ([]byte, uint16, error) { return b, 0, nil }

// tcpRegEpochManager is a mock epoch manager.
type tcpRegEpochManager struct{}

func (tcpRegEpochManager) StageEpoch(_, _ []byte) (uint16, error) { return 0, nil }
func (tcpRegEpochManager) PromoteSendEpoch(uint16)                {}
func (tcpRegEpochManager) RetirePreviousEpoch() bool              { return true }

// tcpRegCryptoFactory returns a pre-configured crypto.
type tcpRegCryptoFactory struct {
	crypto chacha20.Crypto
	ctrl   epochController
	err    error
}

func (f *tcpRegCryptoFactory) FromHandshake(chacha20.KeyMaterial, bool) (chacha20.Crypto, epochController, error) {
	if f.err != nil {
		return nil, nil, f.err
	}
	return f.crypto, f.ctrl, nil
}

// tcpRegConn is a mock net.Conn backed by a pipe.
type tcpRegConn struct {
	net.Conn
	remoteAddr net.Addr
	reader     io.Reader
	closed     atomic.Bool
}

func (c *tcpRegConn) RemoteAddr() net.Addr { return c.remoteAddr }
func (c *tcpRegConn) Close() error         { c.closed.Store(true); return nil }
func (c *tcpRegConn) Read(b []byte) (int, error) {
	if c.reader != nil {
		return c.reader.Read(b)
	}
	// Simulate a blocking read for the framing adapter.
	time.Sleep(time.Millisecond)
	return 0, errors.New("read error")
}
func (*tcpRegConn) Write(b []byte) (int, error)      { return len(b), nil }
func (*tcpRegConn) SetDeadline(time.Time) error      { return nil }
func (*tcpRegConn) SetReadDeadline(time.Time) error  { return nil }
func (*tcpRegConn) SetWriteDeadline(time.Time) error { return nil }
func (*tcpRegConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}
}

func TestNewRegistrar(t *testing.T) {
	r := newRegistrar(nil, nil, nil, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)
	if r == nil {
		t.Fatal("expected non-nil registrar")
	}
}

func TestRegisterClient_HandshakeError_ClosesConn(t *testing.T) {
	hsErr := errors.New("handshake failed")
	hf := &tcpRegHandshakeFactory{
		handshake: &tcpRegHandshake{err: hsErr},
	}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(hf.NewHandshake, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

	conn := &tcpRegConn{
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	peer, _, transport, err := reg.registerClient(context.Background(), conn)
	if err == nil {
		t.Fatal("expected error from handshake failure")
	}
	if peer != nil || transport != nil {
		t.Fatal("expected nil peer and transport on error")
	}
	if !conn.closed.Load() {
		t.Fatal("expected conn to be closed on handshake failure")
	}
}

func TestRegisterClient_CryptoFactoryError_ClosesConn(t *testing.T) {
	hf := &tcpRegHandshakeFactory{
		handshake: &tcpRegHandshake{
			clientID: 1,
			c2s:      make([]byte, 32),
			s2c:      make([]byte, 32),
		},
	}
	cryptoErr := errors.New("crypto init failed")
	cf := &tcpRegCryptoFactory{err: cryptoErr}
	repo := session.NewRepository()
	reg := newRegistrar(hf.NewHandshake, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

	conn := &tcpRegConn{
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	peer, _, transport, err := reg.registerClient(context.Background(), conn)
	if err == nil {
		t.Fatal("expected error from crypto factory failure")
	}
	if peer != nil || transport != nil {
		t.Fatal("expected nil peer and transport on error")
	}
	if !conn.closed.Load() {
		t.Fatal("expected conn to be closed on crypto failure")
	}
}

func TestRegisterClient_Success(t *testing.T) {
	hf := &tcpRegHandshakeFactory{
		handshake: &tcpRegHandshake{
			clientID: 1,
			c2s:      make([]byte, 32),
			s2c:      make([]byte, 32),
		},
	}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(hf.NewHandshake, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

	conn := &tcpRegConn{
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	peer, _, transport, err := reg.registerClient(context.Background(), conn)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Cleanup(func() { repo.Delete(peer) })
	if peer == nil {
		t.Fatal("expected non-nil peer")
	}
	if transport == nil {
		t.Fatal("expected non-nil transport")
	}
	// Verify peer is in repo. AllocateClientIP(10.0.0.0/24, 1) → 10.0.0.2
	ip := netip.MustParseAddr("10.0.0.2")
	found, findErr := repo.GetByInternalAddrPort(ip)
	if findErr != nil {
		t.Fatalf("expected peer in repo, got error: %v", findErr)
	}
	if found != peer {
		t.Fatal("expected same peer in repo")
	}
}

// tcpRegWriter tracks Close calls.
type tcpRegWriter struct {
	closed bool
}

func (*tcpRegWriter) Write(packet []byte) (int, error) { return len(packet), nil }
func (w *tcpRegWriter) Close() error                   { w.closed = true; return nil }

func TestRegisterClient_ReplacesExistingSession(t *testing.T) {
	hf := &tcpRegHandshakeFactory{
		handshake: &tcpRegHandshake{
			clientID: 1,
			c2s:      make([]byte, 32),
			s2c:      make([]byte, 32),
		},
	}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()

	// Pre-populate repo with an existing session for the same internal IP.
	// AllocateClientIP(10.0.0.0/24, 1) → 10.0.0.2
	ip := netip.MustParseAddr("10.0.0.2")
	oldWriter := &tcpRegWriter{}
	existingPeer := session.NewPeer(
		tcpRegCrypto{}, nil, ip, netip.MustParseAddrPort("192.168.1.100:9999"), startPeerSender(t, oldWriter, tcpRegCrypto{}),
	)
	repo.Add(existingPeer)

	reg := newRegistrar(hf.NewHandshake, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

	conn := &tcpRegConn{
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	// RegisterClient should replace the existing session.
	peer, _, _, err := reg.registerClient(context.Background(), conn)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Cleanup(func() { repo.Delete(peer) })
	if peer == nil {
		t.Fatal("expected non-nil peer")
	}

	// Old peer's egress should be closed.
	if !oldWriter.closed {
		t.Fatal("expected old peer's egress to be closed")
	}
	// New conn must NOT be closed — it's the active connection.
	if conn.closed.Load() {
		t.Fatal("new conn must not be closed when replacing existing session")
	}

	// Old peer should be gone — new peer should be found.
	found, findErr := repo.GetByInternalAddrPort(ip)
	if findErr != nil {
		t.Fatalf("expected peer in repo: %v", findErr)
	}
	if found == existingPeer {
		t.Fatal("expected existing peer to be replaced")
	}
}

func TestRegisterClient_NonTCPAddr_ClosesConn(t *testing.T) {
	hf := &tcpRegHandshakeFactory{
		handshake: &tcpRegHandshake{
			clientID: 1,
			c2s:      make([]byte, 32),
			s2c:      make([]byte, 32),
		},
	}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(hf.NewHandshake, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

	// Use a UDP address instead of TCP.
	conn := &tcpRegConn{
		remoteAddr: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	_, _, _, err := reg.registerClient(context.Background(), conn)
	if err == nil {
		t.Fatal("expected error for non-TCP remote address")
	}
	if !conn.closed.Load() {
		t.Fatal("expected conn to be closed")
	}
}

// tcpRegFailingRepo returns a non-ErrNotFound error from GetByInternalAddrPort.
type tcpRegFailingRepo struct {
	err error
}

func (*tcpRegFailingRepo) Add(*session.Peer)    {}
func (*tcpRegFailingRepo) Delete(*session.Peer) {}
func (r *tcpRegFailingRepo) GetByInternalAddrPort(netip.Addr) (*session.Peer, error) {
	return nil, r.err
}
func (r *tcpRegFailingRepo) GetByExternalAddrPort(netip.AddrPort) (*session.Peer, error) {
	return nil, r.err
}
func (r *tcpRegFailingRepo) FindByDestinationIP(netip.Addr) (*session.Peer, error) {
	return nil, r.err
}
func (*tcpRegFailingRepo) AllPeers() []*session.Peer { return nil }

func TestRegisterClient_LookupError_ClosesConn(t *testing.T) {
	hf := &tcpRegHandshakeFactory{
		handshake: &tcpRegHandshake{
			clientID: 1,
			c2s:      make([]byte, 32),
			s2c:      make([]byte, 32),
		},
	}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := &tcpRegFailingRepo{err: errors.New("database unavailable")}
	reg := newRegistrar(hf.NewHandshake, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

	conn := &tcpRegConn{
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	peer, _, transport, err := reg.registerClient(context.Background(), conn)
	if err == nil {
		t.Fatal("expected error from lookup failure")
	}
	if peer != nil || transport != nil {
		t.Fatal("expected nil peer and transport on lookup error")
	}
	if !conn.closed.Load() {
		t.Fatal("expected conn to be closed on lookup error")
	}
}

func TestRegisterClient_NegativeClientID_FailsAllocation(t *testing.T) {
	// Negative clientID causes AllocateClientIP to fail.
	hf := &tcpRegHandshakeFactory{
		handshake: &tcpRegHandshake{
			clientID: -1, // invalid
			c2s:      make([]byte, 32),
			s2c:      make([]byte, 32),
		},
	}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(hf.NewHandshake, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

	conn := &tcpRegConn{
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	peer, _, transport, err := reg.registerClient(context.Background(), conn)
	if err == nil {
		t.Fatal("expected error from IP allocation with negative clientID")
	}
	if peer != nil || transport != nil {
		t.Fatal("expected nil peer and transport on allocation error")
	}
}

type tcpRegHandshakeResult struct {
	pubKey     []byte
	allowedIPs []netip.Prefix
}

func (r *tcpRegHandshakeResult) ClientPubKey() []byte       { return r.pubKey }
func (r *tcpRegHandshakeResult) AllowedIPs() []netip.Prefix { return r.allowedIPs }

// tcpRegHandshakeWithResult extends tcpRegHandshake with HandshakeWithResult.
type tcpRegHandshakeWithResult struct {
	tcpRegHandshake
	result *tcpRegHandshakeResult
}

func (h *tcpRegHandshakeWithResult) ClientPubKey() []byte       { return h.result.ClientPubKey() }
func (h *tcpRegHandshakeWithResult) AllowedIPs() []netip.Prefix { return h.result.AllowedIPs() }

// tcpRegHandshakeWithResultFactory returns a HandshakeWithResult mock.
type tcpRegHandshakeWithResultFactory struct {
	handshake *tcpRegHandshakeWithResult
}

func (f *tcpRegHandshakeWithResultFactory) NewHandshake() handshake {
	return f.handshake
}

// tcpRegCookieHandshakeFactory returns ErrCookieRequired on the first
// NewHandshake call, then a successful handshake on the second.
type tcpRegCookieHandshakeFactory struct {
	calls    int
	clientID int
}

func (f *tcpRegCookieHandshakeFactory) NewHandshake() handshake {
	f.calls++
	if f.calls == 1 {
		return &tcpRegHandshake{err: noise.ErrCookieRequired}
	}
	return &tcpRegHandshake{
		clientID: f.clientID,
		c2s:      make([]byte, 32),
		s2c:      make([]byte, 32),
	}
}

func TestRegisterClient_CookieRetry_Success(t *testing.T) {
	hf := &tcpRegCookieHandshakeFactory{clientID: 1}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(hf.NewHandshake, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

	conn := &tcpRegConn{
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	peer, _, transport, err := reg.registerClient(context.Background(), conn)
	if err != nil {
		t.Fatalf("expected success after cookie retry, got: %v", err)
	}
	t.Cleanup(func() { repo.Delete(peer) })
	if peer == nil || transport == nil {
		t.Fatal("expected non-nil peer and transport")
	}
	if conn.closed.Load() {
		t.Fatal("connection must not be closed on successful retry")
	}
	if hf.calls != 2 {
		t.Fatalf("expected 2 handshake attempts (cookie + retry), got %d", hf.calls)
	}
}

func TestRegisterClient_CookieRetry_SecondFailure_ClosesConn(t *testing.T) {
	// Both attempts return ErrCookieRequired — second should close.
	hf := &tcpRegHandshakeFactory{
		handshake: &tcpRegHandshake{err: noise.ErrCookieRequired},
	}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(hf.NewHandshake, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

	conn := &tcpRegConn{
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	_, _, _, err := reg.registerClient(context.Background(), conn)
	if err == nil {
		t.Fatal("expected error when cookie retry also fails")
	}
	if !conn.closed.Load() {
		t.Fatal("expected conn to be closed after second cookie failure")
	}
}

func TestRegisterClient_HandshakeWithResult_IPv6(t *testing.T) {
	hf := &tcpRegHandshakeWithResultFactory{
		handshake: &tcpRegHandshakeWithResult{
			tcpRegHandshake: tcpRegHandshake{
				clientID: 1,
				c2s:      make([]byte, 32),
				s2c:      make([]byte, 32),
			},
			result: &tcpRegHandshakeResult{
				pubKey:     []byte("test-client-pub-key-32-bytes!!!!"),
				allowedIPs: []netip.Prefix{netip.MustParsePrefix("192.168.100.0/24")},
			},
		},
	}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(hf.NewHandshake, cf.FromHandshake, repo,
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("fd00::/64"),
		settings.DefaultEthernetMTU,
	)

	conn := &tcpRegConn{
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	peer, _, transport, err := reg.registerClient(context.Background(), conn)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Cleanup(func() { repo.Delete(peer) })
	if peer == nil || transport == nil {
		t.Fatal("expected non-nil peer and transport")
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

// tcpRegPipeConn is a pipe end with a TCP remote address, so registration
// accepts it and a blocked read ends only when the conn is closed.
type tcpRegPipeConn struct{ net.Conn }

func (tcpRegPipeConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345}
}

// tcpRegReadingHandshake reads one handshake message before it succeeds.
type tcpRegReadingHandshake struct{ tcpRegHandshake }

func (h *tcpRegReadingHandshake) ServerSideHandshake(transport noise.HandshakeTransport) (int, error) {
	if _, err := transport.Read(make([]byte, 64)); err != nil {
		return 0, err
	}
	return h.clientID, nil
}

func newReadingRegistrar(repo *session.Repository) *registrar {
	h := &tcpRegReadingHandshake{tcpRegHandshake{clientID: 1, c2s: make([]byte, 32), s2c: make([]byte, 32)}}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	return newRegistrar(func() handshake { return h }, cf.FromHandshake, repo,
		netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)
}

// Stopping the server ends a handshake that waits for the client and closes
// its connection.
func TestRegisterClient_ServerStopAbortsHandshake(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)

	_, _, _, err := newReadingRegistrar(session.NewRepository()).registerClient(ctx, tcpRegPipeConn{server})

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("registerClient error = %v, want %v", err, context.Canceled)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("the connection of an aborted handshake must be closed")
	}
}

// The handshake budget must not close the connection of a session that
// completed its handshake, even when the server context ends later.
func TestRegisterClient_CompletedHandshakeKeepsConn(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	go func() {
		framed, err := tcptransport.NewFramedConn(client, tcptransport.FrameBudget(settings.DefaultEthernetMTU))
		if err == nil {
			_, _ = framed.Write([]byte{1, 2, 3})
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	repo := session.NewRepository()

	peer, _, _, err := newReadingRegistrar(repo).registerClient(ctx, tcpRegPipeConn{server})
	if err != nil {
		t.Fatalf("registerClient error = %v", err)
	}
	t.Cleanup(func() { repo.Delete(peer) })
	cancel()

	_ = client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("client read error = %v, want %v: the session conn was closed", err, os.ErrDeadlineExceeded)
	}
}
