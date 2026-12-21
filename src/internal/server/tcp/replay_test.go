package tcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"

	serverconfig "tungo/internal/config/server"
	"tungo/internal/config/settings"
	"tungo/internal/protocol"
	"tungo/internal/protocol/chacha20/rekey"
	"tungo/internal/protocol/noise"
	"tungo/internal/server/session"
	"tungo/internal/transport/fragment"
	tcptransport "tungo/internal/transport/tcp"

	noiselib "github.com/flynn/noise"
)

type replayTestPeers map[string]serverconfig.AllowedPeer

func (p replayTestPeers) Lookup(publicKey []byte) (serverconfig.AllowedPeer, bool) {
	peer, ok := p[string(publicKey)]
	return peer, ok
}

// recordingConn keeps every byte written to the connection.
type recordingConn struct {
	net.Conn
	mu      sync.Mutex
	written bytes.Buffer
}

func (c *recordingConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.written.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *recordingConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.written.Bytes())
}

// tcpRegRealClient is an allowed ML-KEM client and the responder of a server
// that accepts it, for registrations over a real handshake.
type tcpRegRealClient struct {
	responder    *noise.Responder
	serverPubKey []byte
	keys         noiselib.DHKey
	psk          []byte
}

func newTCPRegRealClient(t *testing.T, clientID int) tcpRegRealClient {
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
	peers := replayTestPeers{string(clientMLKEM.Public): {
		MLKEMPublicKey: clientMLKEM.Public, PresharedKey: psk, Enabled: true, ClientID: clientID,
	}}
	cookies, err := noise.NewCookieManager()
	if err != nil {
		t.Fatal(err)
	}
	budget := tcptransport.FrameBudget(settings.DefaultEthernetMTU)
	return tcpRegRealClient{
		responder: noise.NewResponder(
			serverMLKEM.Public, serverMLKEM.Private, serverX25519.Public, serverX25519.Private,
			peers, cookies, noise.NewLoadMonitor(noise.DefaultLoadThreshold),
			func(w io.Writer) io.Writer { return fragment.NewWriter(w, budget) },
		),
		serverPubKey: serverMLKEM.Public,
		keys:         clientMLKEM,
		psk:          psk,
	}
}

// handshake runs the client side of the handshake over conn.
func (c tcpRegRealClient) handshake(conn net.Conn) error {
	budget := tcptransport.FrameBudget(settings.DefaultEthernetMTU)
	framed, err := tcptransport.NewFramedConn(conn, budget)
	if err != nil {
		return err
	}
	client := noise.NewHandshakeClient(c.keys.Public, c.keys.Private, c.psk, c.serverPubKey)
	return client.ClientSideHandshake(fragment.NewMessageReadWriter(framed, framed, budget))
}

// newTCPRegRealRegistrar registers clients of the 10.0.0.0/24 network, and of
// ipv6Subnet when it is valid, over real handshakes with client's server.
func newTCPRegRealRegistrar(client tcpRegRealClient, repo *session.Repository, ipv6Subnet netip.Prefix) *registrar {
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	return newRegistrar(client.responder, cf.FromHandshake, repo,
		netip.MustParsePrefix("10.0.0.0/24"), ipv6Subnet, settings.DefaultEthernetMTU)
}

// A msg1 recorded from a real client's handshake must not let anyone who
// replays it replace that client's active session: the replayer cannot derive
// the session keys, so the server must not trust the new handshake yet.
func TestRegisterClient_ReplayedMsg1DoesNotReplaceActiveSession(t *testing.T) {
	client := newTCPRegRealClient(t, 1)
	repo := session.NewRepository()
	reg := newTCPRegRealRegistrar(client, repo, netip.Prefix{})
	internalIP := netip.MustParseAddr("10.0.0.2") // AllocateClientIP(10.0.0.0/24, 1)

	// The real client registers; its wire bytes are recorded on the way.
	serverEnd, clientEnd := net.Pipe()
	t.Cleanup(func() { _ = clientEnd.Close() })
	recorded := &recordingConn{Conn: clientEnd}
	clientErr := make(chan error, 1)
	go func() { clientErr <- client.handshake(recorded) }()
	legit, _, _, err := reg.registerClient(context.Background(), tcpRegPipeConn{serverEnd})
	if err != nil {
		t.Fatalf("real client registration: %v", err)
	}
	t.Cleanup(func() { repo.Delete(legit) })
	if err := <-clientErr; err != nil {
		t.Fatalf("real client handshake: %v", err)
	}
	msg1 := recorded.bytes()
	// The real client's first packet decrypts under the session keys, which
	// promotes its session, as handleFrame does.
	repo.Promote(legit)

	// An observer replays the recorded msg1 on its own connection.
	replayServerEnd, replayerEnd := net.Pipe()
	t.Cleanup(func() { _ = replayerEnd.Close() })
	go func() {
		_, _ = replayerEnd.Write(msg1)
		_, _ = io.Copy(io.Discard, replayerEnd) // msg2 is useless without the client's keys
	}()
	replayed, _, _, err := reg.registerClient(context.Background(), tcpRegPipeConn{replayServerEnd})
	if err != nil {
		t.Fatalf("the server answers a replayed msg1 like any other: %v", err)
	}
	assertActive := func(stage string) {
		t.Helper()
		if legit.IsClosed() {
			t.Fatalf("%s: the real client's session was closed", stage)
		}
		active, err := repo.FindByDestinationIP(internalIP)
		if err != nil || active != legit {
			t.Fatalf("%s: the real client's session lost its route: peer=%p err=%v", stage, active, err)
		}
	}
	assertActive("after the replay")

	// The replayer cannot derive the session keys, so no packet of its session
	// ever decrypts and its session is never promoted. When its connection
	// ends, the server removes the staged session, as serveClient does.
	if replayed.IsPromoted() {
		t.Fatal("a replayed session must not be promoted")
	}
	repo.Delete(replayed)
	assertActive("after the replayed session ended")
}

// A real ML-KEM msg1 does not fit one frame: the client sends it as fragments
// and registration must assemble them before the handshake reads msg1.
func TestRegisterClient_AssemblesFragmentedMsg1(t *testing.T) {
	client := newTCPRegRealClient(t, 1)
	repo := session.NewRepository()
	reg := newTCPRegRealRegistrar(client, repo, netip.Prefix{})
	serverEnd, clientEnd := net.Pipe()
	t.Cleanup(func() { _ = clientEnd.Close() })
	recorded := &recordingConn{Conn: clientEnd}
	clientErr := make(chan error, 1)
	go func() { clientErr <- client.handshake(recorded) }()

	peer, _, _, err := reg.registerClient(context.Background(), tcpRegPipeConn{serverEnd})
	if err != nil {
		t.Fatalf("registration of a fragmented msg1: %v", err)
	}
	t.Cleanup(func() { repo.Delete(peer) })
	if err := <-clientErr; err != nil {
		t.Fatalf("client handshake: %v", err)
	}

	var fragments int
	for wire := recorded.bytes(); len(wire) >= 2; {
		length := int(wire[0])<<8 | int(wire[1])
		if len(wire) < 2+length {
			t.Fatalf("truncated frame on the wire: %d of %d bytes", len(wire)-2, length)
		}
		if length > 0 && wire[2] == fragment.Marker {
			fragments++
		}
		wire = wire[2+length:]
	}
	if fragments < 2 {
		t.Fatalf("msg1 went out in %d fragments, want several: the test must exercise assembly", fragments)
	}
}
