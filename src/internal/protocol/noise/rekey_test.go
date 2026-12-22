package noise

import (
	"bytes"
	"errors"
	"testing"

	noiselib "github.com/flynn/noise"
)

func TestHandshake_RekeyV2(t *testing.T) {
	keys := newTestServerKeys(t)
	clientKP, err := ikCipherSuite.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold),
		testPeer{PublicKey: clientKP.Public, Enabled: true, ClientID: 1})
	clientHS := completeLegacyRekeyV2Handshake(t, serverHS, clientKP, keys.x25519)

	prologue := []byte("current session")
	msg1, err := clientHS.StartRekeyV2(prologue)
	if err != nil {
		t.Fatal(err)
	}
	msg2, serverC2S, serverS2C, err := serverHS.RespondRekey(prologue, msg1, NoiseIK)
	if err != nil {
		t.Fatal(err)
	}
	clientC2S, clientS2C, err := clientHS.FinishRekeyV2(msg2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(clientC2S, serverC2S) || !bytes.Equal(clientS2C, serverS2C) {
		t.Fatal("rekey traffic keys do not match")
	}
	if bytes.Equal(clientC2S, clientHS.KeyClientToServer()) || bytes.Equal(clientS2C, clientHS.KeyServerToClient()) {
		t.Fatal("rekey reused initial traffic keys")
	}
}

func TestHandshake_RekeyV2RejectsWrongPrologue(t *testing.T) {
	keys := newTestServerKeys(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold),
		testPeer{PublicKey: clientKP.Public, Enabled: true, ClientID: 1})
	clientHS := completeLegacyRekeyV2Handshake(t, serverHS, clientKP, keys.x25519)

	msg1, err := clientHS.StartRekeyV2([]byte("client state"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := serverHS.RespondRekey([]byte("server state"), msg1, NoiseIK); err == nil {
		t.Fatal("expected mismatched prologue to reject rekey")
	}
}

// completeKEMSession runs the primary IKnoss+psk2 handshake in memory.
func completeKEMSession(t *testing.T) (client, server *Handshake) {
	t.Helper()
	keys := newTestServerKeys(t)
	kemClient := newTestKEMClient(t)
	server = newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold), kemClient.peer(1, true))
	client = kemClient.handshake(keys)

	// Run the client side step by step so the real server handles msg1.
	clientTr := &queueTransport{}
	msg1, state, err := initiate(kemClient.kp, keys.mlkem.Public, nil, nil, kemClient.psk, NoiseIKnossPSK)
	if err != nil {
		t.Fatal(err)
	}
	clientTr.reads = [][]byte{sealMsg1(msg1, keys.mlkem.Public, nil, NoiseIKnossPSK)}
	if _, err := server.ServerSideHandshake(clientTr); err != nil {
		t.Fatalf("server KEM handshake: %v", err)
	}
	_, material, err := finish(state, keys.mlkem.Public, clientTr.writes[0])
	if err != nil {
		t.Fatalf("client KEM finish: %v", err)
	}
	client.applySessionMaterial(material)
	return client, server
}

func TestHandshake_RekeyV3(t *testing.T) {
	clientHS, serverHS := completeKEMSession(t)

	prologue := []byte("current session")
	msg1, err := clientHS.StartRekeyV3(prologue)
	if err != nil {
		t.Fatal(err)
	}
	msg2, serverC2S, serverS2C, err := serverHS.RespondRekey(prologue, msg1, NoiseIKnossPSK)
	if err != nil {
		t.Fatal(err)
	}
	clientC2S, clientS2C, err := clientHS.FinishRekeyV3(msg2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(clientC2S, serverC2S) || !bytes.Equal(clientS2C, serverS2C) {
		t.Fatal("V3 rekey traffic keys do not match")
	}
	if bytes.Equal(clientC2S, clientHS.KeyClientToServer()) || bytes.Equal(clientS2C, clientHS.KeyServerToClient()) {
		t.Fatal("V3 rekey reused initial traffic keys")
	}

	// The handshake state is consumed: a duplicated msg2 is an error, not a panic.
	if _, _, err := clientHS.FinishRekeyV3(msg2); err == nil {
		t.Fatal("FinishRekeyV3 must fail without a rekey in progress")
	}
}

func TestHandshake_FinishRekeyV3WithoutStart(t *testing.T) {
	clientHS, _ := completeKEMSession(t)
	if _, _, err := clientHS.FinishRekeyV3([]byte("msg2")); err == nil {
		t.Fatal("FinishRekeyV3 must fail without a rekey in progress")
	}
}

func TestHandshake_RekeyV3RejectsWrongPrologueAndPattern(t *testing.T) {
	clientHS, serverHS := completeKEMSession(t)

	msg1, err := clientHS.StartRekeyV3([]byte("client state"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := serverHS.RespondRekey([]byte("server state"), msg1, NoiseIKnossPSK); err == nil {
		t.Fatal("expected mismatched prologue to reject rekey")
	}
	if _, _, _, err := serverHS.RespondRekey([]byte("client state"), msg1, NoiseIK); err == nil {
		t.Fatal("an IKnoss+psk2 rekey msg1 must not be accepted as IK")
	}
}

func TestHandshake_FailedRekeyV3ClearsPendingState(t *testing.T) {
	clientHS, _ := completeKEMSession(t)
	if _, err := clientHS.StartRekeyV3(nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := clientHS.FinishRekeyV3([]byte("garbage")); err == nil {
		t.Fatal("expected garbage msg2 to fail")
	}
	if clientHS.pendingRekey != nil {
		t.Fatal("failed FinishRekeyV3 must clear the pending handshake state")
	}
}

// legacyIKClient is the client side of a pre-ML-KEM session: Noise IK
// advertising Rekey V2, then Rekey V2 as a Noise IK rehandshake. New clients
// use IKnoss+psk2, so this stands in for old clients the server still supports.
type legacyIKClient struct {
	t            *testing.T
	kp           noiselib.DHKey
	serverPubKey []byte
	c2s, s2c     []byte
	pending      *noiselib.HandshakeState
}

func (c *legacyIKClient) newState(prologue []byte) *noiselib.HandshakeState {
	c.t.Helper()
	hs, err := noiselib.NewHandshakeState(noiselib.Config{
		CipherSuite:   ikCipherSuite,
		Pattern:       noiselib.HandshakeIK,
		Initiator:     true,
		StaticKeypair: c.kp,
		PeerStatic:    c.serverPubKey,
		Prologue:      prologue,
	})
	if err != nil {
		c.t.Fatalf("legacy client state: %v", err)
	}
	return hs
}

func (c *legacyIKClient) KeyClientToServer() []byte { return c.c2s }

func (c *legacyIKClient) KeyServerToClient() []byte { return c.s2c }

func (c *legacyIKClient) StartRekeyV2(prologue []byte) ([]byte, error) {
	c.pending = c.newState(prologue)
	msg1, _, _, err := c.pending.WriteMessage(nil, nil)
	return msg1, err
}

func (c *legacyIKClient) FinishRekeyV2(msg2 []byte) ([]byte, []byte, error) {
	_, cs1, cs2, err := c.pending.ReadMessage(nil, msg2)
	c.pending = nil
	if err != nil {
		return nil, nil, err
	}
	material := extractSessionMaterial(cs1, cs2, make([]byte, 32))
	return material.c2s, material.s2c, nil
}

// completeLegacyRekeyV2Handshake drives server through the handshake of a
// legacy IK client and checks that the server echoes the Rekey V2 selection.
// serverKP is the server's X25519 pair.
func completeLegacyRekeyV2Handshake(t *testing.T, server *Handshake, clientKP, serverKP noiselib.DHKey) *legacyIKClient {
	t.Helper()
	client := &legacyIKClient{t: t, kp: clientKP, serverPubKey: serverKP.Public}
	hs := client.newState(nil)
	msg1, _, _, err := hs.WriteMessage(nil, []byte{byte(CapabilityRekeyV2)})
	if err != nil {
		t.Fatalf("legacy client msg1: %v", err)
	}
	tr := &queueTransport{reads: [][]byte{sealMsg1(msg1, serverKP.Public, nil, NoiseIK)}}
	if _, err := server.ServerSideHandshake(tr); err != nil {
		t.Fatalf("server handshake with legacy client: %v", err)
	}
	if len(tr.writes) != 1 {
		t.Fatalf("expected one msg2, got %d writes", len(tr.writes))
	}
	selected, cs1, cs2, err := hs.ReadMessage(nil, tr.writes[0])
	if err != nil {
		t.Fatalf("legacy client msg2: %v", err)
	}
	if !bytes.Equal(selected, []byte{byte(CapabilityRekeyV2)}) {
		t.Fatalf("server did not select Rekey V2 for legacy client, got %v", selected)
	}
	material := extractSessionMaterial(cs1, cs2, hs.ChannelBinding())
	client.c2s, client.s2c = material.c2s, material.s2c
	return client
}

func TestHandshake_RespondRekeyRejectsDifferentClient(t *testing.T) {
	keys := newTestServerKeys(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	otherKP, _ := ikCipherSuite.GenerateKeypair(nil)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold),
		testPeer{PublicKey: clientKP.Public, Enabled: true, ClientID: 1},
		testPeer{PublicKey: otherKP.Public, Enabled: true, ClientID: 2},
	)
	completeLegacyRekeyV2Handshake(t, serverHS, clientKP, keys.x25519)

	prologue := []byte("current session")
	msg1, _, _, err := testIKInitiator(t, otherKP, keys.x25519.Public, prologue).WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := serverHS.RespondRekey(prologue, msg1, NoiseIK); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("rekey under another allowed client key must fail with ErrUnknownPeer, got %v", err)
	}
}

func TestHandshake_RespondRekeyRejectsDisabledClient(t *testing.T) {
	keys := newTestServerKeys(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	peers := testPeers{string(clientKP.Public): {PublicKey: clientKP.Public, Enabled: true, ClientID: 1}}
	serverHS := NewHandshakeServer(
		keys.mlkem.Public,
		keys.mlkem.Private,
		keys.x25519.Public,
		keys.x25519.Private,
		peers,
		mustCookieManager(t),
		NewLoadMonitor(DefaultLoadThreshold),
		passthroughWriter,
	)
	clientHS := completeLegacyRekeyV2Handshake(t, serverHS, clientKP, keys.x25519)
	peers[string(clientKP.Public)] = testPeer{PublicKey: clientKP.Public, Enabled: false, ClientID: 1}

	prologue := []byte("current session")
	msg1, err := clientHS.StartRekeyV2(prologue)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := serverHS.RespondRekey(prologue, msg1, NoiseIK); !errors.Is(err, ErrPeerDisabled) {
		t.Fatalf("rekey of a client disabled mid-session must fail with ErrPeerDisabled, got %v", err)
	}
}
