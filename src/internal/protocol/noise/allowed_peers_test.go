package noise

import (
	"crypto/rand"
	"io"
	"testing"

	serverconfig "tungo/internal/config/server"
	"tungo/internal/protocol"

	noiselib "github.com/flynn/noise"
)

// testFrameCap fits a sealed ML-KEM-1024 msg1 (~4.8 KB) in one framed message.
const testFrameCap = 8192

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

func (c testKEMClient) handshake(keys testServerKeys) *IKHandshake {
	return NewIKHandshakeClient(c.kp.Public, c.kp.Private, c.psk, keys.mlkem.Public)
}

func newTestServer(t *testing.T, keys testServerKeys, cm *CookieManager, lm *LoadMonitor, peers ...testPeer) *IKHandshake {
	t.Helper()
	return NewIKHandshakeServer(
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
