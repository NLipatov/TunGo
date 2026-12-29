package tcp

import (
	"bytes"
	"context"
	"encoding/binary"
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

// tcpRegResponder is a mock responder: it authenticates clientID or fails
// with err without reading the transport.
type tcpRegResponder struct {
	clientID int
	err      error
}

func (r *tcpRegResponder) Respond(context.Context, time.Duration, noise.ServerTransportCloser) (int, *noise.Handshake, error) {
	if r.err != nil {
		return 0, nil, r.err
	}
	return r.clientID, new(noise.Handshake), nil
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

// A failed handshake ends the registration and its connection: the responder
// closes the transport, and so the client's connection.
func TestRegisterClient_HandshakeError_ClosesConn(t *testing.T) {
	client := newTCPRegRealClient(t, 1)
	reg := newTCPRegRealRegistrar(client, session.NewRepository(), netip.Prefix{})
	server, clientEnd := net.Pipe()
	defer func() { _ = clientEnd.Close() }()
	go func() {
		framed, err := tcptransport.NewFramedConn(clientEnd, tcptransport.FrameBudget(settings.DefaultEthernetMTU))
		if err == nil {
			_, _ = framed.Write([]byte("not a handshake message"))
		}
	}()

	peer, _, transport, err := reg.registerClient(context.Background(), tcpRegPipeConn{server})
	if err == nil {
		t.Fatal("expected error from handshake failure")
	}
	if peer != nil || transport != nil {
		t.Fatal("expected nil peer and transport on error")
	}
	if _, err := clientEnd.Read(make([]byte, 1)); err == nil {
		t.Fatal("the connection of a failed handshake must be closed")
	}
}

func TestRegisterClient_CryptoFactoryError_ClosesConn(t *testing.T) {
	responder := &tcpRegResponder{clientID: 1}
	cryptoErr := errors.New("crypto init failed")
	cf := &tcpRegCryptoFactory{err: cryptoErr}
	repo := session.NewRepository()
	reg := newRegistrar(responder, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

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
	responder := &tcpRegResponder{clientID: 1}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(responder, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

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
	// The client has no other session, so its first one takes its internal
	// address at once. AllocateClientIP(10.0.0.0/24, 1) → 10.0.0.2
	ip := netip.MustParseAddr("10.0.0.2")
	if found, err := repo.FindByDestinationIP(ip); !peer.IsPromoted() || err != nil || found != peer {
		t.Fatalf("a first session must own its internal address at once: promoted=%v peer=%p err=%v", peer.IsPromoted(), found, err)
	}
}

// The idle reaper ends TCP and WS sessions by deleting them from the
// repository; with no read deadline left, that deletion must close the
// client's connection.
func TestRegisterClient_DeletingSessionClosesConn(t *testing.T) {
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(&tcpRegResponder{clientID: 1}, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)
	conn := &tcpRegConn{remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345}}

	peer, _, _, err := reg.registerClient(context.Background(), conn)
	if err != nil {
		t.Fatalf("registerClient error = %v", err)
	}
	if conn.closed.Load() {
		t.Fatal("registration closed the session conn")
	}

	repo.Delete(peer)

	if !conn.closed.Load() {
		t.Fatal("deleting the session left its conn open")
	}
}

// tcpRegCaptureConn records what the server writes to the client.
type tcpRegCaptureConn struct {
	tcpRegConn
	writes chan []byte
}

func (c *tcpRegCaptureConn) Write(b []byte) (int, error) {
	c.writes <- bytes.Clone(b)
	return len(b), nil
}

// The session sender writes through the connection's framing adapter: the
// client has to read each packet as exactly one length-prefixed frame.
func TestRegisterClient_SenderWritesSingleFramedPackets(t *testing.T) {
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(&tcpRegResponder{clientID: 1}, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)
	conn := &tcpRegCaptureConn{
		tcpRegConn: tcpRegConn{remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345}},
		writes:     make(chan []byte, 1),
	}

	peer, sender, _, err := reg.registerClient(context.Background(), conn)
	if err != nil {
		t.Fatalf("registerClient error = %v", err)
	}
	t.Cleanup(func() { repo.Delete(peer) })
	payload := []byte("packet")
	if err := sender.Send(payload); err != nil {
		t.Fatalf("Send error = %v", err)
	}

	var written []byte
	select {
	case written = <-conn.writes:
	case <-time.After(testWaitTimeout):
		t.Fatal("timed out waiting for the sender to write")
	}
	// tcpRegCrypto passes the epoch prefix and payload through unchanged.
	frame := append(make([]byte, chacha20.TCPEpochPrefixSize), payload...)
	want := append(binary.BigEndian.AppendUint16(nil, uint16(len(frame))), frame...)
	if !bytes.Equal(written, want) {
		t.Fatalf("written = %x, want one frame %x", written, want)
	}
}

// tcpRegWriter tracks Close calls.
type tcpRegWriter struct {
	closed bool
}

func (*tcpRegWriter) WriteFrames([][]byte) error { return nil }
func (w *tcpRegWriter) Close() error             { w.closed = true; return nil }

// Registration must not touch the client's active session: only the new
// session's first authenticated packet replaces it.
func TestRegisterClient_KeepsExistingSessionUntilPromoted(t *testing.T) {
	responder := &tcpRegResponder{clientID: 1}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()

	// An active session for the same internal IP.
	// AllocateClientIP(10.0.0.0/24, 1) → 10.0.0.2
	ip := netip.MustParseAddr("10.0.0.2")
	oldWriter := &tcpRegWriter{}
	existingPeer := session.NewPeer(
		tcpRegCrypto{}, nil, ip, netip.MustParseAddrPort("192.168.1.100:9999"), startSender(t, oldWriter, tcpRegCrypto{}, settings.DefaultEthernetMTU),
	)
	repo.Stage(existingPeer)
	repo.Promote(existingPeer)

	reg := newRegistrar(responder, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)
	conn := &tcpRegConn{
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	peer, _, _, err := reg.registerClient(context.Background(), conn)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Cleanup(func() { repo.Delete(peer) })

	if oldWriter.closed || existingPeer.IsClosed() {
		t.Fatal("registration must not close the active session")
	}
	if found, err := repo.FindByDestinationIP(ip); err != nil || found != existingPeer {
		t.Fatalf("the active session must keep its internal address: peer=%p err=%v", found, err)
	}

	repo.Promote(peer)
	if !oldWriter.closed || !existingPeer.IsClosed() {
		t.Fatal("promoting the new session must close the previous one")
	}
	if conn.closed.Load() {
		t.Fatal("the new connection must stay open")
	}
	if found, err := repo.FindByDestinationIP(ip); err != nil || found != peer {
		t.Fatalf("the internal address must route to the new session: peer=%p err=%v", found, err)
	}
}

func TestRegisterClient_NonTCPAddr_ClosesConn(t *testing.T) {
	responder := &tcpRegResponder{clientID: 1}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(responder, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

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

func TestRegisterClient_NegativeClientID_FailsAllocation(t *testing.T) {
	// Negative clientID causes AllocateClientIP to fail.
	responder := &tcpRegResponder{clientID: -1}
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	repo := session.NewRepository()
	reg := newRegistrar(responder, cf.FromHandshake, repo, netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultEthernetMTU)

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

// A registered session keeps the client's key, so revoking the client in the
// configuration closes it, and gets the client's IPv6 address.
func TestRegisterClient_KeepsClientKeyAndIPv6(t *testing.T) {
	client := newTCPRegRealClient(t, 1)
	repo := session.NewRepository()
	reg := newTCPRegRealRegistrar(client, repo, netip.MustParsePrefix("fd00::/64"))
	server, clientEnd := net.Pipe()
	defer func() { _ = clientEnd.Close() }()
	clientErr := make(chan error, 1)
	go func() { clientErr <- client.handshake(clientEnd) }()

	peer, _, transport, err := reg.registerClient(context.Background(), tcpRegPipeConn{server})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Cleanup(func() { repo.Delete(peer) })
	if err := <-clientErr; err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if peer == nil || transport == nil {
		t.Fatal("expected non-nil peer and transport")
	}

	// IPv6 allocation (fd00::2 for clientID=1) should be in allowedAddrs.
	if !peer.IsSourceAllowed(netip.MustParseAddr("fd00::2")) {
		t.Fatal("expected IPv6 address to be allowed")
	}
	if count := repo.TerminateByPubKey(client.keys.Public); count != 1 || !peer.IsClosed() {
		t.Fatalf("revoking the client key closed %d sessions, closed=%v; want the registered one", count, peer.IsClosed())
	}
}

// tcpRegPipeConn is a pipe end with a TCP remote address, so registration
// accepts it and a blocked read ends only when the conn is closed.
type tcpRegPipeConn struct{ net.Conn }

func (tcpRegPipeConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345}
}

// Stopping the server ends a handshake that waits for the client and closes
// its connection.
func TestRegisterClient_ServerStopAbortsHandshake(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	reg := newTCPRegRealRegistrar(newTCPRegRealClient(t, 1), session.NewRepository(), netip.Prefix{})

	_, _, _, err := reg.registerClient(ctx, tcpRegPipeConn{server})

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
	client := newTCPRegRealClient(t, 1)
	repo := session.NewRepository()
	reg := newTCPRegRealRegistrar(client, repo, netip.Prefix{})
	server, clientEnd := net.Pipe()
	defer func() { _ = clientEnd.Close() }()
	clientErr := make(chan error, 1)
	go func() { clientErr <- client.handshake(clientEnd) }()
	ctx, cancel := context.WithCancel(context.Background())

	peer, _, _, err := reg.registerClient(ctx, tcpRegPipeConn{server})
	if err != nil {
		t.Fatalf("registerClient error = %v", err)
	}
	t.Cleanup(func() { repo.Delete(peer) })
	if err := <-clientErr; err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	cancel()

	_ = clientEnd.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := clientEnd.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("client read error = %v, want %v: the session conn was closed", err, os.ErrDeadlineExceeded)
	}
}
