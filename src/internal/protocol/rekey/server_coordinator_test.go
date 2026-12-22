package rekey

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	serverconfig "tungo/internal/config/server"
	"tungo/internal/protocol"
	"tungo/internal/protocol/chacha20/rekey"
	"tungo/internal/protocol/keys"
	"tungo/internal/protocol/noise"
	"tungo/internal/protocol/servicepacket"
	transport "tungo/internal/transport/tcp"

	noiselib "github.com/flynn/noise"
)

type rekeyTestEpochManager struct {
	nextEpoch uint16
}

type testPeer struct {
	PublicKey    []byte
	PresharedKey []byte
	Enabled      bool
	ClientID     int
}

type testPeers map[string]testPeer

func newTestAllowedPeers(peers []testPeer) testPeers {
	lookup := make(testPeers, len(peers))
	for _, peer := range peers {
		lookup[string(peer.PublicKey)] = peer
	}
	return lookup
}

// Lookup mirrors the server lookup: the key length tells the peer kind.
func (p testPeers) Lookup(publicKey []byte) (serverconfig.AllowedPeer, bool) {
	peer, found := p[string(publicKey)]
	if !found {
		return serverconfig.AllowedPeer{}, false
	}
	allowed := serverconfig.AllowedPeer{PresharedKey: peer.PresharedKey, Enabled: peer.Enabled, ClientID: peer.ClientID}
	if len(peer.PublicKey) == protocol.MLKEM1024PublicKeyLength {
		allowed.MLKEMPublicKey = peer.PublicKey
	} else {
		allowed.X25519PublicKey = peer.PublicKey
	}
	return allowed, true
}

func (r *rekeyTestEpochManager) StageEpoch(_, _ []byte) (uint16, error) {
	r.nextEpoch++
	return r.nextEpoch, nil
}
func (*rekeyTestEpochManager) PromoteSendEpoch(uint16)   {}
func (*rekeyTestEpochManager) RetirePreviousEpoch() bool { return true }

func buildRekeyInitPacket(t *testing.T, crypto keys.KeyDeriver) ([]byte, [32]byte) {
	t.Helper()
	pub, priv, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pkt := make([]byte, v1PacketLen)
	if _, err := servicepacket.Put(pkt, servicepacket.RekeyInit, nil); err != nil {
		t.Fatal(err)
	}
	copy(pkt[3:], pub)
	return pkt, priv
}

func handleServerRekeyInit(
	crypto keys.KeyDeriver,
	controller epochController,
	packet []byte,
) ([]byte, uint16, bool, error) {
	return NewServerRekeyCoordinator(controller, nil).Handle(0, crypto, packet)
}

func TestServerRekeyCoordinator_Handle_NilController(t *testing.T) {
	_, _, ok, err := handleServerRekeyInit(&keys.DefaultKeyDeriver{}, nil, nil)
	if err != nil || ok {
		t.Fatalf("expected ok=false with nil controller, got ok=%v err=%v", ok, err)
	}
}

func TestServerRekeyCoordinator_Handle_NilCrypto(t *testing.T) {
	rk := &rekeyTestEpochManager{}
	fsm := rekey.NewStateMachine(rk, []byte("c2s"), []byte("s2c"))
	_, _, ok, err := handleServerRekeyInit(nil, fsm, nil)
	if err != nil || ok {
		t.Fatalf("expected ok=false with nil crypto, got ok=%v err=%v", ok, err)
	}
}

func TestServerRekeyCoordinator_Handle_ShortPacket(t *testing.T) {
	rk := &rekeyTestEpochManager{}
	fsm := rekey.NewStateMachine(rk, []byte("c2s"), []byte("s2c"))
	_, _, ok, err := handleServerRekeyInit(&keys.DefaultKeyDeriver{}, fsm, make([]byte, 10))
	if err != nil || ok {
		t.Fatalf("expected ok=false for short packet, got ok=%v err=%v", ok, err)
	}
}

func TestServerRekeyCoordinator_Handle_NotReady(t *testing.T) {
	rk := &rekeyTestEpochManager{}
	fsm := rekey.NewStateMachine(rk, []byte("c2s"), []byte("s2c"))
	// Make the FSM unavailable by starting a rekey.
	_, _ = fsm.StartRekey(make([]byte, 32), make([]byte, 32))

	crypto := &keys.DefaultKeyDeriver{}
	pkt, _ := buildRekeyInitPacket(t, crypto)

	_, _, ok, err := handleServerRekeyInit(crypto, fsm, pkt)
	if err != nil || ok {
		t.Fatalf("expected ok=false when FSM is not ready, got ok=%v err=%v", ok, err)
	}
}

func TestServerRekeyCoordinator_Handle_Success(t *testing.T) {
	rk := &rekeyTestEpochManager{}
	crypto := &keys.DefaultKeyDeriver{}
	fsm := rekey.NewStateMachine(rk, make([]byte, 32), make([]byte, 32))

	pkt, _ := buildRekeyInitPacket(t, crypto)

	serverPub, epoch, ok, err := handleServerRekeyInit(crypto, fsm, pkt)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true")
	}
	if len(serverPub) != v1PacketLen || bytes.Equal(serverPub[servicepacket.HeaderLen:], make([]byte, v1PublicKeyLen)) {
		t.Fatal("expected non-zero server public key")
	}
	if epoch == 0 {
		t.Fatal("expected non-zero epoch")
	}
}

var legacyIKSuite = noiselib.NewCipherSuite(noiselib.DH25519, noiselib.CipherChaChaPoly, noiselib.HashSHA256)

// legacyRekeyV2Client is the client side of a pre-ML-KEM session: Noise IK
// handshake advertising Rekey V2, then Rekey V2 as a Noise IK rehandshake.
// New clients use IKnoss+psk2, so this stands in for old clients the server still supports.
type legacyRekeyV2Client struct {
	t         *testing.T
	clientKP  noiselib.DHKey
	serverPub []byte
	pending   *noiselib.HandshakeState
}

func (c *legacyRekeyV2Client) newState(prologue []byte) *noiselib.HandshakeState {
	c.t.Helper()
	hs, err := noiselib.NewHandshakeState(noiselib.Config{
		CipherSuite:   legacyIKSuite,
		Pattern:       noiselib.HandshakeIK,
		Initiator:     true,
		StaticKeypair: c.clientKP,
		PeerStatic:    c.serverPub,
		Prologue:      prologue,
	})
	if err != nil {
		c.t.Fatalf("legacy client state: %v", err)
	}
	return hs
}

func (c *legacyRekeyV2Client) StartRekeyV2(prologue []byte) ([]byte, error) {
	c.pending = c.newState(prologue)
	msg1, _, _, err := c.pending.WriteMessage(nil, nil)
	return msg1, err
}

func (c *legacyRekeyV2Client) FinishRekeyV2(msg2 []byte) ([]byte, []byte, error) {
	_, cs1, cs2, err := c.pending.ReadMessage(nil, msg2)
	c.pending = nil
	if err != nil {
		return nil, nil, err
	}
	c2s, s2c := legacyTrafficKeys(cs1, cs2)
	return c2s, s2c, nil
}

func legacyTrafficKeys(cs1, cs2 *noiselib.CipherState) ([]byte, []byte) {
	c2s := cs1.UnsafeKey()
	s2c := cs2.UnsafeKey()
	return append([]byte(nil), c2s[:]...), append([]byte(nil), s2c[:]...)
}

// completeLegacyRekeyV2Handshake runs a legacy client handshake against server
// and returns the client with the initial traffic keys.
func completeLegacyRekeyV2Handshake(
	t *testing.T,
	server *noise.Handshake,
	clientKP noiselib.DHKey,
	serverPub []byte,
) (*legacyRekeyV2Client, []byte, []byte) {
	t.Helper()
	client := &legacyRekeyV2Client{t: t, clientKP: clientKP, serverPub: serverPub}
	hs := client.newState(nil)
	msg1, _, _, err := hs.WriteMessage(nil, []byte{byte(noise.CapabilityRekeyV2)})
	if err != nil {
		t.Fatalf("legacy client msg1: %v", err)
	}
	// Legacy IK envelope: [pattern][msg1][MAC1][MAC2]. MAC2 is unchecked
	// while the server is not under load.
	sealed := append([]byte{byte(noise.NoiseIK)}, msg1...)
	sealed = append(sealed, noise.ComputeMAC1(msg1, serverPub, noise.NoiseIK)...)
	sealed = append(sealed, make([]byte, noise.MAC2Size)...)

	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()
	clientTransport, err := transport.NewFramedConn(clientConn, 8192)
	if err != nil {
		t.Fatal(err)
	}
	serverTransport, err := transport.NewFramedConn(serverConn, 8192)
	if err != nil {
		t.Fatal(err)
	}
	serverResult := make(chan error, 1)
	go func() {
		_, handshakeErr := server.ServerSideHandshake(framedMessages{serverTransport})
		serverResult <- handshakeErr
	}()
	if _, err := clientTransport.Write(sealed); err != nil {
		t.Fatalf("legacy client send msg1: %v", err)
	}
	msg2 := make([]byte, 2048)
	n, err := clientTransport.Read(msg2)
	if err != nil {
		t.Fatalf("legacy client read msg2: %v", err)
	}
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
	selected, cs1, cs2, err := hs.ReadMessage(nil, msg2[:n])
	if err != nil {
		t.Fatalf("legacy client msg2: %v", err)
	}
	if !bytes.Equal(selected, []byte{byte(noise.CapabilityRekeyV2)}) {
		t.Fatalf("server did not select Rekey V2 for legacy client, got %v", selected)
	}
	c2s, s2c := legacyTrafficKeys(cs1, cs2)
	return client, c2s, s2c
}

// newTestServerHandshake returns a server holding the given X25519 pair and
// ML-KEM pair, which accepts peer.
func newTestServerHandshake(t *testing.T, x25519, mlkem noiselib.DHKey, peer testPeer) *noise.Handshake {
	t.Helper()
	cookies, err := noise.NewCookieManager()
	if err != nil {
		t.Fatal(err)
	}
	return noise.NewHandshakeServer(
		mlkem.Public,
		mlkem.Private,
		x25519.Public,
		x25519.Private,
		newTestAllowedPeers([]testPeer{peer}),
		cookies,
		noise.NewLoadMonitor(noise.DefaultLoadThreshold),
		func(w io.Writer) io.Writer { return w },
	)
}

func generateTestMLKEMKeyPair(t *testing.T) noiselib.DHKey {
	t.Helper()
	kp, err := noiselib.MLKEM1024.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func generateTestKeyPair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	pub, priv, err := (&keys.DefaultKeyDeriver{}).GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv[:]
}

// Old IK clients that negotiated Rekey V2 keep rotating keys with V2.
func TestRekeyV2_LegacyClient(t *testing.T) {
	crypto := &keys.DefaultKeyDeriver{}
	serverPub, serverPriv := generateTestKeyPair(t)
	clientPub, clientPriv := generateTestKeyPair(t)
	serverHandshake := newTestServerHandshake(t,
		noiselib.DHKey{Private: serverPriv, Public: serverPub},
		generateTestMLKEMKeyPair(t),
		testPeer{PublicKey: clientPub, Enabled: true, ClientID: 1},
	)
	legacyClient, initialC2S, initialS2C := completeLegacyRekeyV2Handshake(
		t,
		serverHandshake,
		noiselib.DHKey{Private: clientPriv, Public: clientPub},
		serverPub,
	)
	clientController := rekey.NewStateMachine(&rekeyTestEpochManager{}, initialC2S, initialS2C)
	serverEpochs := &rekeyTestEpochManager{}
	serverController := rekey.NewStateMachine(serverEpochs, initialC2S, initialS2C)
	serverCoordinator := NewServerRekeyCoordinator(serverController, serverHandshake)

	prologue := rekeyPrologue(clientController, "tungo-rekey-v2")
	msg1, err := legacyClient.StartRekeyV2(prologue[:])
	if err != nil {
		t.Fatal(err)
	}
	init := make([]byte, servicepacket.HeaderLen+len(msg1))
	if _, err := servicepacket.Put(init, servicepacket.RekeyInitV2, msg1); err != nil {
		t.Fatal(err)
	}

	ack, serverEpoch, ok, err := serverCoordinator.Handle(0, crypto, init)
	if err != nil || !ok {
		t.Fatalf("handle RekeyInitV2: ok=%v err=%v", ok, err)
	}
	repeatedAck, repeatedEpoch, ok, err := serverCoordinator.Handle(0, crypto, init)
	if err != nil || !ok || repeatedEpoch != serverEpoch || !bytes.Equal(repeatedAck, ack) {
		t.Fatalf("repeated init changed transaction: ok=%v epoch=%d err=%v", ok, repeatedEpoch, err)
	}
	if serverEpochs.nextEpoch != 1 {
		t.Fatalf("repeated init staged %d epochs", serverEpochs.nextEpoch)
	}
	if kind, _, parsed := servicepacket.Parse(ack); !parsed || kind != servicepacket.RekeyAckV2 {
		t.Fatalf("unexpected ack type: kind=%v parsed=%v", kind, parsed)
	}

	clientC2S, clientS2C, err := legacyClient.FinishRekeyV2(ack[servicepacket.HeaderLen:])
	if err != nil {
		t.Fatalf("legacy client finish V2: %v", err)
	}
	serverCoordinator.ActivateSendEpoch(serverEpoch)
	serverC2S, serverS2C := serverController.CurrentKeys()
	if !bytes.Equal(clientC2S, serverC2S) || !bytes.Equal(clientS2C, serverS2C) {
		t.Fatal("client and server derived different V2 keys")
	}
	if bytes.Equal(serverC2S, initialC2S) || bytes.Equal(serverS2C, initialS2C) {
		t.Fatal("V2 did not replace the initial traffic keys")
	}
}

// completeKEMHandshake runs the primary IKnoss+psk2 handshake and returns both sides.
func completeKEMHandshake(t *testing.T) (client, server *noise.Handshake) {
	t.Helper()
	serverPub, serverPriv := generateTestKeyPair(t)
	serverMLKEM := generateTestMLKEMKeyPair(t)
	clientMLKEM := generateTestMLKEMKeyPair(t)
	psk := bytes.Repeat([]byte{7}, protocol.PresharedKeyLength)
	server = newTestServerHandshake(t,
		noiselib.DHKey{Private: serverPriv, Public: serverPub},
		serverMLKEM,
		testPeer{PublicKey: clientMLKEM.Public, PresharedKey: psk, Enabled: true, ClientID: 1},
	)
	client = noise.NewHandshakeClient(clientMLKEM.Public, clientMLKEM.Private, psk, serverMLKEM.Public)

	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()
	clientTransport, err := transport.NewFramedConn(clientConn, 8192)
	if err != nil {
		t.Fatal(err)
	}
	serverTransport, err := transport.NewFramedConn(serverConn, 8192)
	if err != nil {
		t.Fatal(err)
	}
	serverResult := make(chan error, 1)
	go func() {
		_, handshakeErr := server.ServerSideHandshake(framedMessages{serverTransport})
		serverResult <- handshakeErr
	}()
	if err := client.ClientSideHandshake(framedMessages{clientTransport}); err != nil {
		t.Fatalf("client KEM handshake: %v", err)
	}
	if err := <-serverResult; err != nil {
		t.Fatalf("server KEM handshake: %v", err)
	}
	return client, server
}

// New KEM clients negotiate nothing in the handshake and rekey with V3.
func TestRekeyV3_EndToEnd(t *testing.T) {
	crypto := &keys.DefaultKeyDeriver{}
	clientHandshake, serverHandshake := completeKEMHandshake(t)
	initialC2S := clientHandshake.KeyClientToServer()
	initialS2C := clientHandshake.KeyServerToClient()

	clientController := rekey.NewStateMachine(&rekeyTestEpochManager{}, initialC2S, initialS2C)
	serverEpochs := &rekeyTestEpochManager{}
	serverController := rekey.NewStateMachine(serverEpochs, serverHandshake.KeyClientToServer(), serverHandshake.KeyServerToClient())
	clientCoordinator := NewClientRekeyCoordinator(clientController, time.Millisecond, time.Now().Add(-time.Second), clientHandshake)
	serverCoordinator := NewServerRekeyCoordinator(serverController, serverHandshake)

	// An ML-KEM RekeyInitV3 is ~4.7 KB, larger than one MTU.
	init, ok, err := clientCoordinator.MaybeBuildRekeyInit(time.Now(), make([]byte, 8192))
	if err != nil || !ok {
		t.Fatalf("build RekeyInitV3: ok=%v err=%v", ok, err)
	}
	if kind, _, parsed := servicepacket.Parse(init); !parsed || kind != servicepacket.RekeyInitV3 {
		t.Fatalf("unexpected init type: kind=%v parsed=%v", kind, parsed)
	}

	ack, serverEpoch, ok, err := serverCoordinator.Handle(0, crypto, init)
	if err != nil || !ok {
		t.Fatalf("handle RekeyInitV3: ok=%v err=%v", ok, err)
	}
	if kind, _, parsed := servicepacket.Parse(ack); !parsed || kind != servicepacket.RekeyAckV3 {
		t.Fatalf("unexpected ack type: kind=%v parsed=%v", kind, parsed)
	}
	// A duplicated ack must be ignored instead of tearing the session down.
	// The client's service handler passes the ack body, msg2, to the coordinator.
	_, msg2, _ := servicepacket.Parse(ack)
	if ok, err := clientCoordinator.HandleRekeyAck(0, msg2); err != nil || !ok {
		t.Fatalf("handle RekeyAckV3: ok=%v err=%v", ok, err)
	}
	if ok, err := clientCoordinator.HandleRekeyAck(0, msg2); err != nil || ok {
		t.Fatalf("duplicate RekeyAckV3: ok=%v err=%v", ok, err)
	}
	serverCoordinator.ActivateSendEpoch(serverEpoch)

	clientC2S, clientS2C := clientController.CurrentKeys()
	serverC2S, serverS2C := serverController.CurrentKeys()
	if !bytes.Equal(clientC2S, serverC2S) || !bytes.Equal(clientS2C, serverS2C) {
		t.Fatal("client and server installed different V3 keys")
	}
	if bytes.Equal(clientC2S, initialC2S) || bytes.Equal(clientS2C, initialS2C) {
		t.Fatal("V3 did not replace the initial traffic keys")
	}
}

// The rekey kind is chosen by the frame type alone: V1 still works when the
// session has a Noise responder, and V3 when V2 was never negotiated.
func TestServerRekeyCoordinator_AcceptsAnyKnownKind(t *testing.T) {
	crypto := &keys.DefaultKeyDeriver{}
	responder := &patternRecorder{}

	fsm := rekey.NewStateMachine(&rekeyTestEpochManager{}, make([]byte, 32), make([]byte, 32))
	v1Packet, _ := buildRekeyInitPacket(t, crypto)
	if _, _, ok, err := NewServerRekeyCoordinator(fsm, responder).Handle(0, crypto, v1Packet); err != nil || !ok {
		t.Fatalf("V1 with a Noise responder: ok=%v err=%v", ok, err)
	}
	if responder.calls != 0 {
		t.Fatal("V1 must not call the Noise responder")
	}

	for _, tc := range []struct {
		init    servicepacket.HeaderType
		ack     servicepacket.HeaderType
		pattern noise.HandshakePattern
	}{
		{servicepacket.RekeyInitV2, servicepacket.RekeyAckV2, noise.NoiseIK},
		{servicepacket.RekeyInitV3, servicepacket.RekeyAckV3, noise.NoiseIKnossPSK},
	} {
		fsm := rekey.NewStateMachine(&rekeyTestEpochManager{}, make([]byte, 32), make([]byte, 32))
		init := make([]byte, servicepacket.HeaderLen+len("noise-msg1"))
		if _, err := servicepacket.Put(init, tc.init, []byte("noise-msg1")); err != nil {
			t.Fatal(err)
		}
		ack, _, ok, err := NewServerRekeyCoordinator(fsm, responder).Handle(0, crypto, init)
		if err != nil || !ok {
			t.Fatalf("%v: ok=%v err=%v", tc.init, ok, err)
		}
		if kind, _, _ := servicepacket.Parse(ack); kind != tc.ack {
			t.Fatalf("%v: ack type=%v, want %v", tc.init, kind, tc.ack)
		}
		if responder.pattern != tc.pattern || string(responder.msg1) != "noise-msg1" {
			t.Fatalf("%v: responder got pattern=%d msg1=%q", tc.init, responder.pattern, responder.msg1)
		}
	}
}

func TestServerRekeyCoordinator_RejectsEmptyNoiseInit(t *testing.T) {
	for _, kind := range []servicepacket.HeaderType{servicepacket.RekeyInitV2, servicepacket.RekeyInitV3} {
		fsm := rekey.NewStateMachine(&rekeyTestEpochManager{}, make([]byte, 32), make([]byte, 32))
		responder := &patternRecorder{}
		init := make([]byte, servicepacket.HeaderLen)
		if _, err := servicepacket.Put(init, kind, nil); err != nil {
			t.Fatal(err)
		}
		if _, _, ok, err := NewServerRekeyCoordinator(fsm, responder).Handle(0, &keys.DefaultKeyDeriver{}, init); err != nil || ok {
			t.Fatalf("%v without msg1: ok=%v err=%v", kind, ok, err)
		}
		if responder.calls != 0 {
			t.Fatalf("%v without msg1 reached the responder", kind)
		}
	}
}

// patternRecorder is a Noise rekey responder that records what it was asked to do.
type patternRecorder struct {
	calls   int
	pattern noise.HandshakePattern
	msg1    []byte
}

func (r *patternRecorder) RespondRekey(_, msg1 []byte, pattern noise.HandshakePattern) ([]byte, []byte, []byte, error) {
	r.calls++
	r.pattern = pattern
	r.msg1 = append([]byte(nil), msg1...)
	return []byte("noise-msg2"), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32), nil
}

func TestServerRekeyCoordinator_RepeatedInitReturnsSameTransaction(t *testing.T) {
	router := &rekeyTestEpochManager{}
	crypto := &keys.DefaultKeyDeriver{}
	fsm := rekey.NewStateMachine(router, make([]byte, 32), make([]byte, 32))
	coordinator := NewServerRekeyCoordinator(fsm, nil)
	packet, _ := buildRekeyInitPacket(t, crypto)

	firstPub, firstEpoch, firstOK, err := coordinator.Handle(0, crypto, packet)
	if err != nil || !firstOK {
		t.Fatalf("first init: ok=%v err=%v", firstOK, err)
	}
	secondPub, secondEpoch, secondOK, err := coordinator.Handle(0, crypto, packet)
	if err != nil || !secondOK {
		t.Fatalf("repeated init: ok=%v err=%v", secondOK, err)
	}
	if !bytes.Equal(firstPub, secondPub) || firstEpoch != secondEpoch {
		t.Fatal("repeated init returned a different transaction")
	}
	if router.nextEpoch != 1 {
		t.Fatalf("expected one staged epoch, got %d", router.nextEpoch)
	}
}

func TestServerRekeyCoordinator_ConcurrentRepeatedInitStagesOnce(t *testing.T) {
	router := &rekeyTestEpochManager{}
	crypto := &keys.DefaultKeyDeriver{}
	fsm := rekey.NewStateMachine(router, make([]byte, 32), make([]byte, 32))
	coordinator := NewServerRekeyCoordinator(fsm, nil)
	packet, _ := buildRekeyInitPacket(t, crypto)

	type result struct {
		serverPub []byte
		epoch     uint16
		ok        bool
		err       error
	}
	results := make([]result, 16)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i].serverPub, results[i].epoch, results[i].ok, results[i].err = coordinator.Handle(0, crypto, packet)
		}()
	}
	wg.Wait()

	for i := range results {
		if results[i].err != nil || !results[i].ok {
			t.Fatalf("result %d: ok=%v err=%v", i, results[i].ok, results[i].err)
		}
		if i > 0 && (!bytes.Equal(results[i].serverPub, results[0].serverPub) || results[i].epoch != results[0].epoch) {
			t.Fatalf("result %d returned a different transaction", i)
		}
	}
	if router.nextEpoch != 1 {
		t.Fatalf("expected one staged epoch, got %d", router.nextEpoch)
	}
}

func TestServerRekeyCoordinator_RejectsDifferentInitUntilTransitionCompletes(t *testing.T) {
	router := &rekeyTestEpochManager{}
	crypto := &keys.DefaultKeyDeriver{}
	fsm := rekey.NewStateMachine(router, make([]byte, 32), make([]byte, 32))
	coordinator := NewServerRekeyCoordinator(fsm, nil)
	firstPacket, _ := buildRekeyInitPacket(t, crypto)
	secondPacket, _ := buildRekeyInitPacket(t, crypto)

	_, epoch, ok, err := coordinator.Handle(0, crypto, firstPacket)
	if err != nil || !ok {
		t.Fatalf("first init: ok=%v err=%v", ok, err)
	}
	if _, _, ok, err = coordinator.Handle(0, crypto, secondPacket); err != nil || ok {
		t.Fatalf("different in-flight init: ok=%v err=%v", ok, err)
	}

	coordinator.ActivateSendEpoch(epoch)
	if _, _, ok, err = coordinator.Handle(0, crypto, secondPacket); err != nil || ok {
		t.Fatalf("init before peer confirmation: ok=%v err=%v", ok, err)
	}

	coordinator.ObservePeerEpoch(epoch)
	if _, _, ok, err = coordinator.Handle(0, crypto, firstPacket); err != nil || ok {
		t.Fatalf("completed transaction replay: ok=%v err=%v", ok, err)
	}
	_, nextEpoch, ok, err := coordinator.Handle(epoch, crypto, secondPacket)
	if err != nil || !ok {
		t.Fatalf("init after completed transition: ok=%v err=%v", ok, err)
	}
	if nextEpoch != epoch+1 {
		t.Fatalf("expected epoch %d, got %d", epoch+1, nextEpoch)
	}
}

func TestServerRekeyCoordinator_RejectsStaleInitAcrossTransactions(t *testing.T) {
	router := &rekeyTestEpochManager{}
	crypto := &keys.DefaultKeyDeriver{}
	fsm := rekey.NewStateMachine(router, make([]byte, 32), make([]byte, 32))
	coordinator := NewServerRekeyCoordinator(fsm, nil)
	firstPacket, _ := buildRekeyInitPacket(t, crypto)
	secondPacket, _ := buildRekeyInitPacket(t, crypto)
	thirdPacket, _ := buildRekeyInitPacket(t, crypto)

	_, firstEpoch, ok, err := coordinator.Handle(0, crypto, firstPacket)
	if err != nil || !ok {
		t.Fatalf("first init: ok=%v err=%v", ok, err)
	}
	coordinator.ActivateSendEpoch(firstEpoch)
	coordinator.ObservePeerEpoch(firstEpoch)

	_, secondEpoch, ok, err := coordinator.Handle(firstEpoch, crypto, secondPacket)
	if err != nil || !ok {
		t.Fatalf("second init: ok=%v err=%v", ok, err)
	}
	coordinator.ActivateSendEpoch(secondEpoch)
	coordinator.ObservePeerEpoch(secondEpoch)

	if _, _, ok, err = coordinator.Handle(0, crypto, firstPacket); err != nil || ok {
		t.Fatalf("stale first init: ok=%v err=%v", ok, err)
	}
	if router.nextEpoch != secondEpoch {
		t.Fatalf("stale init staged epoch %d, want %d", router.nextEpoch, secondEpoch)
	}

	_, thirdEpoch, ok, err := coordinator.Handle(secondEpoch, crypto, thirdPacket)
	if err != nil || !ok {
		t.Fatalf("third init after stale packet: ok=%v err=%v", ok, err)
	}
	if thirdEpoch != secondEpoch+1 {
		t.Fatalf("third epoch = %d, want %d", thirdEpoch, secondEpoch+1)
	}
}

// mockCrypto is a controllable mock of keys.KeyDeriver for testing error paths.
type mockCrypto struct {
	genPub    []byte
	genPriv   [32]byte
	genErr    error
	deriveErr error
	deriveN   int // 1-based: which call to DeriveKey should fail; 0 = never
	deriveCnt int
}

func (f *mockCrypto) GenerateX25519KeyPair() ([]byte, [32]byte, error) {
	if f.genErr != nil {
		return nil, f.genPriv, f.genErr
	}
	if f.genPub != nil {
		return f.genPub, f.genPriv, nil
	}
	return (&keys.DefaultKeyDeriver{}).GenerateX25519KeyPair()
}
func (f *mockCrypto) DeriveKey(_, _, _ []byte) ([]byte, error) {
	f.deriveCnt++
	if f.deriveN > 0 && f.deriveCnt == f.deriveN {
		return nil, f.deriveErr
	}
	return make([]byte, 32), nil
}

func TestServerRekeyCoordinator_Handle_GenerateKeyPairError(t *testing.T) {
	genErr := errors.New("keygen failed")
	crypto := &mockCrypto{genErr: genErr}
	rk := &rekeyTestEpochManager{}
	fsm := rekey.NewStateMachine(rk, make([]byte, 32), make([]byte, 32))

	pkt, _ := buildRekeyInitPacket(t, &keys.DefaultKeyDeriver{})

	_, _, ok, err := handleServerRekeyInit(crypto, fsm, pkt)
	if !errors.Is(err, genErr) {
		t.Fatalf("expected keygen error, got %v", err)
	}
	if ok {
		t.Fatal("expected ok=false")
	}
}

func TestServerRekeyCoordinator_Handle_DeriveKeyError_FirstCall(t *testing.T) {
	deriveErr := errors.New("derive c2s failed")
	crypto := &mockCrypto{deriveErr: deriveErr, deriveN: 1}
	rk := &rekeyTestEpochManager{}
	fsm := rekey.NewStateMachine(rk, make([]byte, 32), make([]byte, 32))

	pkt, _ := buildRekeyInitPacket(t, &keys.DefaultKeyDeriver{})

	_, _, ok, err := handleServerRekeyInit(crypto, fsm, pkt)
	if !errors.Is(err, deriveErr) {
		t.Fatalf("expected derive error, got %v", err)
	}
	if ok {
		t.Fatal("expected ok=false")
	}
}

func TestServerRekeyCoordinator_Handle_DeriveKeyError_SecondCall(t *testing.T) {
	deriveErr := errors.New("derive s2c failed")
	crypto := &mockCrypto{deriveErr: deriveErr, deriveN: 2}
	rk := &rekeyTestEpochManager{}
	fsm := rekey.NewStateMachine(rk, make([]byte, 32), make([]byte, 32))

	pkt, _ := buildRekeyInitPacket(t, &keys.DefaultKeyDeriver{})

	_, _, ok, err := handleServerRekeyInit(crypto, fsm, pkt)
	if !errors.Is(err, deriveErr) {
		t.Fatalf("expected derive error on second call, got %v", err)
	}
	if ok {
		t.Fatal("expected ok=false")
	}
}

func TestServerRekeyCoordinator_Handle_WrongSizePublicKey(t *testing.T) {
	crypto := &mockCrypto{genPub: make([]byte, 31)} // wrong size
	rk := &rekeyTestEpochManager{}
	fsm := rekey.NewStateMachine(rk, make([]byte, 32), make([]byte, 32))
	pkt, _ := buildRekeyInitPacket(t, &keys.DefaultKeyDeriver{})

	_, _, ok, err := handleServerRekeyInit(crypto, fsm, pkt)
	if err == nil {
		t.Fatal("expected error for wrong-size public key")
	}
	if ok {
		t.Fatal("expected ok=false for wrong-size public key")
	}
}

// mockRekeyController implements serverRekeyController with a controllable StartRekey error.
type mockRekeyController struct {
	ready    bool
	c2sKey   []byte
	s2cKey   []byte
	startErr error
}

func (m *mockRekeyController) ReadyForRekey() bool                    { return m.ready }
func (m *mockRekeyController) SendEpoch() uint16                      { return 0 }
func (m *mockRekeyController) StartRekey(_, _ []byte) (uint16, error) { return 0, m.startErr }
func (m *mockRekeyController) ActivateSendEpoch(uint16)               {}
func (m *mockRekeyController) ObservePeerEpoch(uint16)                {}
func (m *mockRekeyController) CurrentKeys() ([]byte, []byte) {
	return append([]byte(nil), m.c2sKey...), append([]byte(nil), m.s2cKey...)
}

func TestServerRekeyCoordinator_Handle_StartRekeyError(t *testing.T) {
	crypto := &keys.DefaultKeyDeriver{}
	controller := &mockRekeyController{
		ready:    true,
		c2sKey:   make([]byte, 32),
		s2cKey:   make([]byte, 32),
		startErr: errors.New("rekey-fail"),
	}
	pkt, _ := buildRekeyInitPacket(t, crypto)

	_, _, ok, err := handleServerRekeyInit(crypto, controller, pkt)
	if err == nil {
		t.Fatal("expected StartRekey error")
	}
	if ok {
		t.Fatal("expected ok=false")
	}
}

// framedMessages reads a framed conn, one frame per Read, as whole handshake
// messages.
type framedMessages struct{ net.Conn }

func (c framedMessages) ReadMessage() ([]byte, error) {
	buf := make([]byte, 8192)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}
