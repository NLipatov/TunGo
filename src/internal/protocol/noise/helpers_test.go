package noise

import (
	"crypto/rand"
	"io"
	"net"
	"testing"

	serverconfig "tungo/internal/config/server"
	"tungo/internal/protocol"

	noiselib "github.com/flynn/noise"
)

type testPeer struct {
	PublicKey    []byte
	PresharedKey []byte
	Enabled      bool
	ClientID     int
}

type testPeers map[string]testPeer

func newTestAllowedPeers(peers []testPeer) AllowedPeersLookup {
	lookup := make(testPeers, len(peers))
	for _, peer := range peers {
		lookup[string(peer.PublicKey)] = peer
	}
	return lookup
}

// Lookup mirrors the server lookup: the key length tells the peer kind.
func (a testPeers) Lookup(publicKey []byte) (serverconfig.AllowedPeer, bool) {
	peer, ok := a[string(publicKey)]
	if !ok {
		return serverconfig.AllowedPeer{}, false
	}
	allowed := serverconfig.AllowedPeer{
		PresharedKey: peer.PresharedKey,
		Enabled:      peer.Enabled,
		ClientID:     peer.ClientID,
	}
	if len(peer.PublicKey) == protocol.MLKEM1024PublicKeyLength {
		allowed.MLKEMPublicKey = peer.PublicKey
	} else {
		allowed.X25519PublicKey = peer.PublicKey
	}
	return allowed, true
}

// testServerKeys holds both server static pairs: X25519 for legacy IK
// clients and ML-KEM-1024 for IKnoss+psk2 clients.
type testServerKeys struct {
	x25519 noiselib.DHKey
	mlkem  noiselib.DHKey
}

func newTestServerKeys(t *testing.T) testServerKeys {
	t.Helper()
	x25519, err := ikCipherSuite.GenerateKeypair(nil)
	if err != nil {
		t.Fatalf("generate server X25519 keypair: %v", err)
	}
	return testServerKeys{x25519: x25519, mlkem: newTestMLKEMKeypair(t)}
}

func newTestMLKEMKeypair(t *testing.T) noiselib.DHKey {
	t.Helper()
	kp, err := noiselib.MLKEM1024.GenerateKeypair()
	if err != nil {
		t.Fatalf("generate ML-KEM-1024 keypair: %v", err)
	}
	return kp
}

func newTestPSK(t *testing.T) []byte {
	t.Helper()
	psk := make([]byte, protocol.PresharedKeyLength)
	if _, err := rand.Read(psk); err != nil {
		t.Fatal(err)
	}
	return psk
}

// testKEMClient is the identity of an IKnoss+psk2 client.
type testKEMClient struct {
	kp  noiselib.DHKey
	psk []byte
}

func newTestKEMClient(t *testing.T) testKEMClient {
	t.Helper()
	return testKEMClient{kp: newTestMLKEMKeypair(t), psk: newTestPSK(t)}
}

func (c testKEMClient) peer(clientID int, enabled bool) testPeer {
	return testPeer{PublicKey: c.kp.Public, PresharedKey: c.psk, Enabled: enabled, ClientID: clientID}
}

func (c testKEMClient) handshake(keys testServerKeys) *Handshake {
	return NewHandshakeClient(c.kp.Public, c.kp.Private, c.psk, keys.mlkem.Public)
}

func newTestServer(t *testing.T, keys testServerKeys, cm *CookieManager, lm *LoadMonitor, peers ...testPeer) *Handshake {
	t.Helper()
	return NewHandshakeServer(
		keys.mlkem.Public,
		keys.mlkem.Private,
		keys.x25519.Public,
		keys.x25519.Private,
		newTestAllowedPeers(peers),
		cm,
		lm,
		passthroughWriter,
	)
}

// passthroughWriter stands in for the transport's fragment writer: these tests
// exchange whole messages, so KEM replies are written as they are.
func passthroughWriter(w io.Writer) io.Writer { return w }

func mustCookieManager(t *testing.T) *CookieManager {
	t.Helper()
	cm, err := NewCookieManager()
	if err != nil {
		t.Fatalf("new cookie manager: %v", err)
	}
	return cm
}

var ikCipherSuite = noiselib.NewCipherSuite(noiselib.DH25519, noiselib.CipherChaChaPoly, noiselib.HashSHA256)

type queueTransport struct {
	net.Conn
	reads    [][]byte
	writes   [][]byte
	readErr  error
	writeErr error
}

func (t *queueTransport) Read(p []byte) (int, error) {
	if len(t.reads) > 0 {
		msg := t.reads[0]
		t.reads = t.reads[1:]
		copy(p, msg)
		return len(msg), nil
	}
	if t.readErr != nil {
		return 0, t.readErr
	}
	return 0, io.EOF
}

func (t *queueTransport) Write(p []byte) (int, error) {
	if t.writeErr != nil {
		return 0, t.writeErr
	}
	msg := make([]byte, len(p))
	copy(msg, p)
	t.writes = append(t.writes, msg)
	return len(p), nil
}

func (t *queueTransport) Close() error { return nil }

func (t *queueTransport) ReadMessage() ([]byte, error) { return readTestMessage(t) }

// testMessageSize fits any handshake message, including a sealed ML-KEM-1024
// msg1, in one read.
const testMessageSize = 1 << 16

// readTestMessage reads one whole message from r, which keeps message
// boundaries: every Read returns one message.
func readTestMessage(r io.Reader) ([]byte, error) {
	buf := make([]byte, testMessageSize)
	n, err := r.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// messageConn reads a conn that keeps message boundaries, such as a framed
// conn, as whole handshake messages.
type messageConn struct{ net.Conn }

func (c messageConn) ReadMessage() ([]byte, error) { return readTestMessage(c.Conn) }

func (t *queueTransport) RemoteAddr() net.Addr { return nil }

func testIKInitiator(t *testing.T, clientKP noiselib.DHKey, serverPubKey, prologue []byte) *noiselib.HandshakeState {
	t.Helper()
	hs, err := noiselib.NewHandshakeState(noiselib.Config{
		CipherSuite:   ikCipherSuite,
		Pattern:       noiselib.HandshakeIK,
		Initiator:     true,
		StaticKeypair: clientKP,
		PeerStatic:    serverPubKey,
		Prologue:      prologue,
	})
	if err != nil {
		t.Fatalf("initiator state: %v", err)
	}
	return hs
}
