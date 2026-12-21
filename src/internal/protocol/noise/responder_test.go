package noise

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testResponderBudget = 5 * time.Second

// responderTransport records how Respond uses a transport: the cookie replies
// it writes and whether it closes the transport.
type responderTransport struct {
	net.Conn
	remoteAddr    net.Addr
	cookieReplies atomic.Int32
	closeOnce     sync.Once
	closed        chan struct{}
}

func newResponderTransport(conn net.Conn) *responderTransport {
	return &responderTransport{
		Conn:       conn,
		remoteAddr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("203.0.113.10:55000")),
		closed:     make(chan struct{}),
	}
}

func (t *responderTransport) RemoteAddr() net.Addr { return t.remoteAddr }

func (t *responderTransport) ReadMessage() ([]byte, error) { return readTestMessage(t.Conn) }

func (t *responderTransport) Write(p []byte) (int, error) {
	if IsCookieReply(p) {
		t.cookieReplies.Add(1)
	}
	return t.Conn.Write(p)
}

func (t *responderTransport) Close() error {
	t.closeOnce.Do(func() { close(t.closed) })
	return t.Conn.Close()
}

func (t *responderTransport) isClosed() bool {
	select {
	case <-t.closed:
		return true
	default:
		return false
	}
}

// closesWithin reports whether the transport is closed within d: a close by
// the budget's callback runs on its own goroutine.
func (t *responderTransport) closesWithin(d time.Duration) bool {
	select {
	case <-t.closed:
		return true
	case <-time.After(d):
		return false
	}
}

func newTestResponder(t *testing.T, keys testServerKeys, lm *LoadMonitor, peers ...testPeer) *Responder {
	t.Helper()
	return NewResponder(
		keys.mlkem.Public,
		keys.mlkem.Private,
		keys.x25519.Public,
		keys.x25519.Private,
		newTestAllowedPeers(peers),
		mustCookieManager(t),
		lm,
		passthroughWriter,
	)
}

// underLoadMonitor reports load until the test ends: its rate never resets.
func underLoadMonitor() *LoadMonitor {
	lm := NewLoadMonitor(1)
	lm.handshakesPerSecond.Store(2)
	lm.lastResetTime.Store(math.MaxInt64)
	return lm
}

// respondToClient runs Respond against a real client over a framed pipe.
func respondToClient(t *testing.T, responder *Responder, client *Handshake) (*responderTransport, int, *Handshake, error) {
	t.Helper()
	clientEnd, serverEnd := framedPipe(t)
	transport := newResponderTransport(serverEnd)
	clientErr := make(chan error, 1)
	go func() { clientErr <- client.ClientSideHandshake(clientEnd) }()

	clientID, h, err := responder.Respond(context.Background(), testResponderBudget, transport)
	if err == nil {
		if cerr := <-clientErr; cerr != nil {
			t.Fatalf("client handshake: %v", cerr)
		}
	}
	return transport, clientID, h, err
}

// A completed handshake returns the client and keeps the transport open for
// the session, also after Respond's budget context ends.
func TestResponder_Success_KeepsTransportOpen(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	responder := newTestResponder(t, keys, NewLoadMonitor(DefaultLoadThreshold), client.peer(5, true))

	transport, clientID, h, err := respondToClient(t, responder, client.handshake(keys))
	if err != nil {
		t.Fatalf("Respond: %v", err)
	}
	if clientID != 5 {
		t.Fatalf("clientID = %d, want 5", clientID)
	}
	if h == nil || !bytes.Equal(h.ClientPubKey(), client.kp.Public) {
		t.Fatal("Respond must return the handshake that authenticated the client")
	}
	if transport.cookieReplies.Load() != 0 {
		t.Fatal("a server not under load must not ask for a cookie")
	}
	if transport.closesWithin(50 * time.Millisecond) {
		t.Fatal("a completed handshake must keep its transport open")
	}
}

// Under load the first msg1 gets a cookie reply; the client's retry with the
// cookie completes the handshake within the same Respond.
func TestResponder_CookieRetry_Success(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	responder := newTestResponder(t, keys, underLoadMonitor(), client.peer(5, true))

	transport, clientID, h, err := respondToClient(t, responder, client.handshake(keys))
	if err != nil {
		t.Fatalf("Respond: %v", err)
	}
	if clientID != 5 || h == nil {
		t.Fatalf("Respond = (%d, %v), want client 5 and its handshake", clientID, h)
	}
	if got := transport.cookieReplies.Load(); got != 1 {
		t.Fatalf("cookie replies = %d, want 1", got)
	}
	if transport.isClosed() {
		t.Fatal("a handshake completed after a cookie must keep its transport open")
	}
}

// A client that ignores the cookie gets one retry only: Respond fails and
// closes the transport without reading a third msg1.
func TestResponder_CookieRetry_SecondCookieRequired_Fails(t *testing.T) {
	keys := newTestServerKeys(t)
	clientKP, err := ikCipherSuite.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	peer := testPeer{PublicKey: clientKP.Public, Enabled: true, ClientID: 2}
	responder := newTestResponder(t, keys, underLoadMonitor(), peer)
	msg1 := newClientMsg1WithVersion(t, clientKP.Private, clientKP.Public, keys.x25519.Public)
	queue := &queueRemoteTransport{
		queueTransport: queueTransport{reads: [][]byte{msg1, msg1, msg1}},
		addr:           netip.MustParseAddrPort("203.0.113.10:55000"),
	}
	transport := newResponderTransport(queue)

	_, h, err := responder.Respond(context.Background(), testResponderBudget, transport)
	if !errors.Is(err, ErrCookieRequired) {
		t.Fatalf("Respond error = %v, want %v", err, ErrCookieRequired)
	}
	if h != nil {
		t.Fatal("a failed Respond must not return a handshake")
	}
	if len(queue.reads) != 1 {
		t.Fatalf("Respond read %d msg1, want 2", 3-len(queue.reads))
	}
	if !transport.isClosed() {
		t.Fatal("a failed Respond must close the transport")
	}
}

// A handshake error other than a cookie request is not retried, and Respond
// closes the transport.
func TestResponder_HandshakeError_ClosesTransport(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	responder := newTestResponder(t, keys, NewLoadMonitor(DefaultLoadThreshold), client.peer(5, true))
	garbage := make([]byte, 64)
	garbage[0] = byte(NoiseIK)
	queue := &queueRemoteTransport{
		queueTransport: queueTransport{reads: [][]byte{garbage, garbage}},
		addr:           netip.MustParseAddrPort("203.0.113.10:55000"),
	}
	transport := newResponderTransport(queue)

	_, h, err := responder.Respond(context.Background(), testResponderBudget, transport)
	if err == nil || h != nil {
		t.Fatalf("Respond = (%v, %v), want an error and no handshake", h, err)
	}
	if len(queue.reads) != 1 {
		t.Fatal("Respond must not retry a handshake that failed without a cookie request")
	}
	if !transport.isClosed() {
		t.Fatal("a failed Respond must close the transport")
	}
}

// A handshake that waits for the client is ended by its budget or by the
// server's context: Respond closes the transport to interrupt the read and
// reports why it ended.
func TestResponder_InterruptedHandshake_ClosesTransport(t *testing.T) {
	for _, tt := range []struct {
		name    string
		budget  time.Duration
		cancel  bool
		wantErr error
	}{
		{name: "budget exceeded", budget: 20 * time.Millisecond, wantErr: context.DeadlineExceeded},
		{name: "server stopped", budget: testResponderBudget, cancel: true, wantErr: context.Canceled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			responder := newTestResponder(t, newTestServerKeys(t), NewLoadMonitor(DefaultLoadThreshold))
			_, serverEnd := framedPipe(t) // the client never writes
			transport := newResponderTransport(serverEnd)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.cancel {
				time.AfterFunc(20*time.Millisecond, cancel)
			}

			_, h, err := responder.Respond(ctx, tt.budget, transport)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Respond error = %v, want %v", err, tt.wantErr)
			}
			if h != nil {
				t.Fatal("an interrupted Respond must not return a handshake")
			}
			if !transport.isClosed() {
				t.Fatal("an interrupted Respond must close the transport")
			}
		})
	}
}

// sentMsg1 returns the sealed msg1 a client sends; the client gets no reply.
func sentMsg1(t *testing.T, client *Handshake) []byte {
	t.Helper()
	tr := &queueTransport{}
	_ = client.ClientSideHandshake(tr)
	if len(tr.writes) == 0 {
		t.Fatal("the client sent no msg1")
	}
	return tr.writes[0]
}

func TestResponder_Accepts(t *testing.T) {
	keys := newTestServerKeys(t)
	other := newTestServerKeys(t)
	responder := newTestResponder(t, keys, NewLoadMonitor(DefaultLoadThreshold))

	kemMsg1 := sentMsg1(t, newTestKEMClient(t).handshake(keys))
	ikClient, err := ikCipherSuite.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	ikMsg1 := newClientMsg1WithVersion(t, ikClient.Private, ikClient.Public, keys.x25519.Public)
	relabeled := bytes.Clone(ikMsg1)
	relabeled[0] = byte(NoiseIKnossPSK)

	for _, tt := range []struct {
		name string
		msg  []byte
		want bool
	}{
		{"IKnoss+psk2 msg1 for this server", kemMsg1, true},
		{"legacy IK msg1 for this server", ikMsg1, true},
		{"IKnoss+psk2 msg1 for another server", sentMsg1(t, newTestKEMClient(t).handshake(other)), false},
		{"legacy IK msg1 for another server", newClientMsg1WithVersion(t, ikClient.Private, ikClient.Public, other.x25519.Public), false},
		{"IK msg1 relabeled as IKnoss+psk2", relabeled, false},
		{"truncated msg1", kemMsg1[:len(kemMsg1)/2], false},
		{"unknown pattern", append([]byte{0xFF}, kemMsg1[1:]...), false},
		{"pattern byte only", kemMsg1[:1], false},
		{"empty", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := responder.Accepts(tt.msg); got != tt.want {
				t.Fatalf("Accepts() = %v, want %v", got, tt.want)
			}
		})
	}
}
