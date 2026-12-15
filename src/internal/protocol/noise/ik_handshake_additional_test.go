package noise

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"

	serverconfig "tungo/internal/config/server"

	"github.com/flynn/noise"
)

var ikCipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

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

// legacyIKClient is the client side of a pre-ML-KEM session: Noise IK
// advertising Rekey V2, then Rekey V2 as a Noise IK rehandshake. New clients
// use IKnoss+psk2, so this stands in for old clients the server still supports.
type legacyIKClient struct {
	t         *testing.T
	kp        noise.DHKey
	serverPub []byte
	c2s, s2c  []byte
	pending   *noise.HandshakeState
}

func (c *legacyIKClient) newState(prologue []byte) *noise.HandshakeState {
	c.t.Helper()
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   ikCipherSuite,
		Pattern:       noise.HandshakeIK,
		Initiator:     true,
		StaticKeypair: c.kp,
		PeerStatic:    c.serverPub,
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
func completeLegacyRekeyV2Handshake(t *testing.T, server *IKHandshake, clientKP, serverKP noise.DHKey) *legacyIKClient {
	t.Helper()
	client := &legacyIKClient{t: t, kp: clientKP, serverPub: serverKP.Public}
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

func (t *queueTransport) Close() error         { return nil }
func (t *queueTransport) RemoteAddr() net.Addr { return nil }

type queueRemoteTransport struct {
	queueTransport
	addr netip.AddrPort
}

func (t *queueRemoteTransport) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(t.addr)
}

// testResponderMsg2 plays a bare responder for an IKnoss+psk2 msg1 and
// returns the msg1 payload and msg2 carrying reply.
func testResponderMsg2(t *testing.T, serverKP noise.DHKey, psk, sealed, reply []byte) (payload, msg2 []byte, pattern HandshakePattern) {
	t.Helper()
	pattern = HandshakePattern(sealed[0])
	env, err := unsealMsg1(sealed, serverKP.Public, pattern)
	if err != nil {
		t.Fatalf("unexpected msg1 envelope error: %v", err)
	}
	hs, err := newHandshakeState(pattern, noise.Config{StaticKeypair: serverKP})
	if err != nil {
		t.Fatalf("failed to create responder state: %v", err)
	}
	payload, _, _, err = hs.ReadMessage(nil, env.msg1)
	if err != nil {
		t.Fatalf("failed to read msg1: %v", err)
	}
	if err := hs.SetPresharedKey(psk); err != nil {
		t.Fatalf("set psk: %v", err)
	}
	msg2, _, _, err = hs.WriteMessage(nil, reply)
	if err != nil {
		t.Fatalf("failed to write msg2: %v", err)
	}
	return payload, msg2, pattern
}

type cookieRetryTransport struct {
	net.Conn
	t                  *testing.T
	serverKP           noise.DHKey
	psk                []byte
	cookieManager      *CookieManager
	clientIP           netip.Addr
	nextRead           []byte
	writes             int
	cookieReplyOnRetry bool
	readErrOnRetry     bool
	badMsg2OnRetry     bool
}

func (t *cookieRetryTransport) Read(p []byte) (int, error) {
	if t.nextRead == nil {
		return 0, io.EOF
	}
	copy(p, t.nextRead)
	n := len(t.nextRead)
	t.nextRead = nil
	return n, nil
}

func (t *cookieRetryTransport) Write(p []byte) (int, error) {
	t.writes++
	pattern := HandshakePattern(p[0])
	env, err := unsealMsg1(p, t.serverKP.Public, pattern)
	if err != nil {
		t.t.Fatalf("unexpected msg1 envelope error in test transport: %v", err)
	}

	if t.writes == 1 || (t.writes == 2 && t.cookieReplyOnRetry) {
		reply, err := t.cookieManager.CreateCookieReply(t.clientIP, ExtractClientEphemeral(env.msg1), t.serverKP.Public, pattern)
		if err != nil {
			t.t.Fatalf("failed to create cookie reply: %v", err)
		}
		t.nextRead = reply
		return len(p), nil
	}
	if t.writes == 2 && t.readErrOnRetry {
		t.nextRead = nil
		return len(p), nil
	}
	if t.writes == 2 && t.badMsg2OnRetry {
		t.nextRead = []byte("bad-msg2")
		return len(p), nil
	}

	_, msg2, _ := testResponderMsg2(t.t, t.serverKP, t.psk, p, nil)
	t.nextRead = msg2
	return len(p), nil
}

func (t *cookieRetryTransport) Close() error { return nil }

// newClientMsg1WithVersion builds a sealed legacy IK msg1; serverPub is the
// server's X25519 key.
func newClientMsg1WithVersion(t *testing.T, clientPriv, clientPub, serverPub []byte) []byte {
	t.Helper()
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: ikCipherSuite,
		Pattern:     noise.HandshakeIK,
		Initiator:   true,
		StaticKeypair: noise.DHKey{
			Private: clientPriv,
			Public:  clientPub,
		},
		PeerStatic: serverPub,
	})
	if err != nil {
		t.Fatalf("failed to create client handshake state: %v", err)
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		t.Fatalf("failed to write msg1: %v", err)
	}
	return sealMsg1(msg1, serverPub, nil, NoiseIK)
}

func TestIKHandshake_Extra_GettersAndNilResult(t *testing.T) {
	var id [32]byte
	copy(id[:], bytes.Repeat([]byte{7}, 32))

	h := &IKHandshake{
		id:  id,
		c2s: []byte{1, 2, 3},
		s2c: []byte{4, 5, 6},
	}

	if h.ClientPubKey() != nil || h.AllowedIPs() != nil {
		t.Fatal("expected nil authentication result when handshake result not set")
	}
	if h.ID() != id {
		t.Fatal("unexpected handshake ID")
	}
	if !bytes.Equal(h.KeyClientToServer(), []byte{1, 2, 3}) {
		t.Fatal("unexpected client key")
	}
	if !bytes.Equal(h.KeyServerToClient(), []byte{4, 5, 6}) {
		t.Fatal("unexpected server key")
	}

	h.authenticatedClientPubKey = []byte{9}
	if got := h.ClientPubKey(); !bytes.Equal(got, []byte{9}) {
		t.Fatalf("unexpected authenticated client key: %v", got)
	}
}

func TestIKHandshake_Server_ReadError(t *testing.T) {
	h := newTestServer(t, newTestServerKeys(t), mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold))
	_, err := h.ServerSideHandshake(&queueTransport{readErr: io.ErrUnexpectedEOF})
	if err == nil || !strings.Contains(err.Error(), "noise: read msg1") {
		t.Fatalf("expected wrapped read msg1 error, got %v", err)
	}
}

func TestIKHandshake_Server_UnderLoadCookieRequiredBranches(t *testing.T) {
	keys := newTestServerKeys(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	cm, _ := NewCookieManager()
	peer := testPeer{PublicKey: clientKP.Public, Enabled: true, ClientID: 2}

	msg := newClientMsg1WithVersion(t, clientKP.Private, clientKP.Public, keys.x25519.Public)

	t.Run("no remote addr under load", func(t *testing.T) {
		lm := NewLoadMonitor(1)
		lm.handshakesPerSecond.Store(2)
		h := newTestServer(t, keys, cm, lm, peer)

		tr := &queueTransport{reads: [][]byte{msg}}
		_, err := h.ServerSideHandshake(tr)
		if err == nil || !strings.Contains(err.Error(), "unsupported remote address") {
			t.Fatalf("expected invalid remote address error, got %v", err)
		}
		if len(tr.writes) != 0 {
			t.Fatal("sent a cookie without a valid peer address")
		}
	})

	t.Run("cookie reply sent under load", func(t *testing.T) {
		lm := NewLoadMonitor(1)
		lm.handshakesPerSecond.Store(2)
		h := newTestServer(t, keys, cm, lm, peer)

		tr := &queueRemoteTransport{
			queueTransport: queueTransport{reads: [][]byte{msg}},
			addr:           netip.MustParseAddrPort("203.0.113.10:55000"),
		}

		_, err := h.ServerSideHandshake(tr)
		if !errors.Is(err, ErrCookieRequired) {
			t.Fatalf("expected ErrCookieRequired, got %v", err)
		}
		if len(tr.writes) != 1 {
			t.Fatalf("expected one cookie reply write, got %d", len(tr.writes))
		}
		if !IsCookieReply(tr.writes[0]) {
			t.Fatal("expected cookie reply payload")
		}
	})
}

// The client decrypts a cookie reply bound to the server key of its pattern:
// for IKnoss+psk2 that is the ML-KEM key, and the ephemeral comes from msg1.
func TestIKHandshake_Client_CookieRetryPaths(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	cm, _ := NewCookieManager()

	t.Run("retry success", func(t *testing.T) {
		h := client.handshake(keys)
		tr := &cookieRetryTransport{
			t:             t,
			serverKP:      keys.mlkem,
			psk:           client.psk,
			cookieManager: cm,
			clientIP:      netip.MustParseAddr("198.51.100.20"),
		}

		if err := h.ClientSideHandshake(tr); err != nil {
			t.Fatalf("unexpected client handshake error: %v", err)
		}
		if len(h.cookie) != CookieSize {
			t.Fatalf("expected cookie size %d after retry, got %d", CookieSize, len(h.cookie))
		}
		if len(h.c2s) != 32 || len(h.s2c) != 32 {
			t.Fatal("expected session keys after successful retry")
		}
	})

	t.Run("unexpected cookie on retry", func(t *testing.T) {
		h := client.handshake(keys)
		tr := &cookieRetryTransport{
			t:                  t,
			serverKP:           keys.mlkem,
			psk:                client.psk,
			cookieManager:      cm,
			clientIP:           netip.MustParseAddr("198.51.100.21"),
			cookieReplyOnRetry: true,
		}

		err := h.ClientSideHandshake(tr)
		if err == nil || !strings.Contains(err.Error(), "unexpected cookie reply on retry") {
			t.Fatalf("expected unexpected-cookie-reply error, got %v", err)
		}
	})
}

func TestIKHandshake_Client_CookieRetry_SecondAttemptReadError(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	cm, _ := NewCookieManager()

	h := client.handshake(keys)
	tr := &cookieRetryTransport{
		t:              t,
		serverKP:       keys.mlkem,
		psk:            client.psk,
		cookieManager:  cm,
		clientIP:       netip.MustParseAddr("198.51.100.31"),
		readErrOnRetry: true,
	}

	err := h.ClientSideHandshake(tr)
	if err == nil || !strings.Contains(err.Error(), "noise: read msg2") {
		t.Fatalf("expected retry read msg2 error, got %v", err)
	}
}

func TestIKHandshake_Client_CookieRetry_SecondAttemptBadMsg2(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	cm, _ := NewCookieManager()

	h := client.handshake(keys)
	tr := &cookieRetryTransport{
		t:              t,
		serverKP:       keys.mlkem,
		psk:            client.psk,
		cookieManager:  cm,
		clientIP:       netip.MustParseAddr("198.51.100.32"),
		badMsg2OnRetry: true,
	}

	err := h.ClientSideHandshake(tr)
	if err == nil || !strings.Contains(err.Error(), "noise: read msg2") {
		t.Fatalf("expected retry read msg2 parse error, got %v", err)
	}
}

func TestIKHandshake_Server_ErrorBranches(t *testing.T) {
	t.Run("under load cookie reply write error", func(t *testing.T) {
		keys := newTestServerKeys(t)
		clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
		cm, _ := NewCookieManager()
		lm := NewLoadMonitor(1)
		lm.handshakesPerSecond.Store(2)
		h := newTestServer(t, keys, cm, lm, testPeer{PublicKey: clientKP.Public, Enabled: true, ClientID: 2})

		msg := newClientMsg1WithVersion(t, clientKP.Private, clientKP.Public, keys.x25519.Public)
		tr := &queueRemoteTransport{
			queueTransport: queueTransport{
				reads:    [][]byte{msg},
				writeErr: io.ErrClosedPipe,
			},
			addr: netip.MustParseAddrPort("203.0.113.50:12345"),
		}

		_, err := h.ServerSideHandshake(tr)
		if err == nil || !strings.Contains(err.Error(), "send cookie reply") {
			t.Fatalf("expected send cookie reply error, got %v", err)
		}
	})

	t.Run("server invalid key fails during msg1 read", func(t *testing.T) {
		serverPub := []byte{1}
		serverPriv := []byte{2}
		noiseMsg := bytes.Repeat([]byte{3}, minMsg1Size)
		msg := sealMsg1(noiseMsg, serverPub, nil, NoiseIK)

		h := NewIKHandshakeServer(
			nil,
			nil,
			serverPub,
			serverPriv,
			newTestAllowedPeers(nil),
			mustCookieManager(t),
			NewLoadMonitor(DefaultLoadThreshold),
			passthroughWriter,
		)

		_, err := h.ServerSideHandshake(&queueTransport{reads: [][]byte{msg}})
		if err == nil || !strings.Contains(err.Error(), "read msg1") {
			t.Fatalf("expected read msg1 error, got %v", err)
		}
	})

	t.Run("server read msg1 crypto failure", func(t *testing.T) {
		keys := newTestServerKeys(t)
		for _, tc := range []struct {
			pattern   HandshakePattern
			serverPub []byte
		}{
			{NoiseIK, keys.x25519.Public},
			{NoiseIKnossPSK, keys.mlkem.Public},
		} {
			noiseMsg := bytes.Repeat([]byte{0xAA}, minMsg1Size)
			msg := sealMsg1(noiseMsg, tc.serverPub, nil, tc.pattern)
			h := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold))

			_, err := h.ServerSideHandshake(&queueTransport{reads: [][]byte{msg}})
			if err == nil || !strings.Contains(err.Error(), "read msg1") {
				t.Fatalf("pattern %d: expected read msg1 error, got %v", tc.pattern, err)
			}
		}
	})

	t.Run("send msg2 write error", func(t *testing.T) {
		keys := newTestServerKeys(t)
		clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
		msg := newClientMsg1WithVersion(t, clientKP.Private, clientKP.Public, keys.x25519.Public)
		h := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold),
			testPeer{PublicKey: clientKP.Public, Enabled: true, ClientID: 2})

		tr := &queueTransport{
			reads:    [][]byte{msg},
			writeErr: io.ErrClosedPipe,
		}
		_, err := h.ServerSideHandshake(tr)
		if err == nil || !strings.Contains(err.Error(), "send msg2") {
			t.Fatalf("expected send msg2 error, got %v", err)
		}
	})
}

func TestIKHandshake_Client_ErrorBranches(t *testing.T) {
	t.Run("invalid server key rejected before msg1", func(t *testing.T) {
		client := newTestKEMClient(t)
		h := NewIKHandshakeClient(client.kp.Public, client.kp.Private, client.psk, []byte{3})
		tr := &queueTransport{}
		err := h.ClientSideHandshake(tr)
		if err == nil || !strings.Contains(err.Error(), "handshake state") {
			t.Fatalf("expected handshake state error, got %v", err)
		}
		if len(tr.writes) != 0 {
			t.Fatal("no msg1 may be sent for an invalid server key")
		}
	})

	t.Run("missing psk", func(t *testing.T) {
		client := newTestKEMClient(t)
		h := NewIKHandshakeClient(client.kp.Public, client.kp.Private, nil, newTestServerKeys(t).mlkem.Public)
		err := h.ClientSideHandshake(&queueTransport{})
		if !errors.Is(err, ErrMissingPSK) {
			t.Fatalf("expected ErrMissingPSK, got %v", err)
		}
	})

	t.Run("send msg1 write error", func(t *testing.T) {
		h := newTestKEMClient(t).handshake(newTestServerKeys(t))

		err := h.ClientSideHandshake(&queueTransport{writeErr: io.ErrClosedPipe})
		if err == nil || !strings.Contains(err.Error(), "send msg1") {
			t.Fatalf("expected send msg1 error, got %v", err)
		}
	})

	t.Run("cookie decrypt failure", func(t *testing.T) {
		h := newTestKEMClient(t).handshake(newTestServerKeys(t))

		corruptedCookieReply := make([]byte, CookieReplySize)
		err := h.ClientSideHandshake(&queueTransport{reads: [][]byte{corruptedCookieReply}})
		if err == nil || !strings.Contains(err.Error(), "decrypt cookie") {
			t.Fatalf("expected decrypt cookie error, got %v", err)
		}
	})

	t.Run("read msg2 failure", func(t *testing.T) {
		h := newTestKEMClient(t).handshake(newTestServerKeys(t))

		err := h.ClientSideHandshake(&queueTransport{reads: [][]byte{[]byte("bad-msg2")}})
		if err == nil || !strings.Contains(err.Error(), "read msg2") {
			t.Fatalf("expected read msg2 error, got %v", err)
		}
	})
}

func TestIKHandshake_EnforceCookieIfNeeded_ValidMAC2(t *testing.T) {
	keys := newTestServerKeys(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	cm, _ := NewCookieManager()
	lm := NewLoadMonitor(1)
	lm.handshakesPerSecond.Store(2) // force UnderLoad

	msg1, _, _, err := testIKInitiator(t, clientKP, keys.x25519.Public, nil).WriteMessage(nil, nil)
	if err != nil {
		t.Fatalf("failed to write msg1: %v", err)
	}

	clientIP := netip.MustParseAddr("198.51.100.77")
	cookie := cm.ComputeCookieValue(clientIP)
	env, err := unsealMsg1(sealMsg1(msg1, keys.x25519.Public, cookie, NoiseIK), keys.x25519.Public, NoiseIK)
	if err != nil {
		t.Fatalf("unseal msg1: %v", err)
	}

	h := newTestServer(t, keys, cm, lm)
	tr := &queueRemoteTransport{addr: netip.MustParseAddrPort("198.51.100.77:12345")}
	if err := h.enforceCookieIfNeeded(tr, tr.RemoteAddr(), env.msg1, env.mac1, env.mac2, env.pattern); err != nil {
		t.Fatalf("expected nil for valid MAC2, got %v", err)
	}
}

// Under load each pattern's cookie reply is bound to that pattern's server key.
func TestIKHandshake_CookieReplyUsesPatternServerKey(t *testing.T) {
	keys := newTestServerKeys(t)
	cm := mustCookieManager(t)
	lm := NewLoadMonitor(1)
	lm.handshakesPerSecond.Store(2) // force UnderLoad
	h := newTestServer(t, keys, cm, lm)

	for _, tc := range []struct {
		pattern   HandshakePattern
		serverPub []byte
	}{
		{NoiseIK, keys.x25519.Public},
		{NoiseIKnossPSK, keys.mlkem.Public},
	} {
		msg1 := testNoiseMsg()
		env, err := unsealMsg1(sealMsg1(msg1, tc.serverPub, nil, tc.pattern), tc.serverPub, tc.pattern)
		if err != nil {
			t.Fatal(err)
		}
		tr := &queueRemoteTransport{addr: netip.MustParseAddrPort("198.51.100.78:12345")}
		if err := h.enforceCookieIfNeeded(tr, tr.RemoteAddr(), env.msg1, env.mac1, env.mac2, env.pattern); !errors.Is(err, ErrCookieRequired) {
			t.Fatalf("pattern %d: expected ErrCookieRequired, got %v", tc.pattern, err)
		}
		if _, err := DecryptCookieReply(tr.writes[0], ExtractClientEphemeral(env.msg1), tc.serverPub, tc.pattern); err != nil {
			t.Fatalf("pattern %d: cookie reply not bound to the pattern's server key: %v", tc.pattern, err)
		}
	}
}

func TestStaticKeyPair_SelectsByPattern(t *testing.T) {
	keys := newTestServerKeys(t)
	h := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold))

	pub, priv, err := h.staticKeyPair(NoiseIK)
	if err != nil || !bytes.Equal(pub, keys.x25519.Public) || !bytes.Equal(priv, keys.x25519.Private) {
		t.Fatalf("IK must use the X25519 pair, err=%v", err)
	}
	pub, priv, err = h.staticKeyPair(NoiseIKnossPSK)
	if err != nil || !bytes.Equal(pub, keys.mlkem.Public) || !bytes.Equal(priv, keys.mlkem.Private) {
		t.Fatalf("IKnoss+psk2 must use the ML-KEM pair, err=%v", err)
	}
	for _, pattern := range []HandshakePattern{0, 3, 255} {
		if _, _, err := h.staticKeyPair(pattern); !errors.Is(err, ErrUnsupportedHandshakePattern) {
			t.Fatalf("pattern %d: expected ErrUnsupportedHandshakePattern, got %v", pattern, err)
		}
	}
}

func testServerStatic(t *testing.T) noise.DHKey {
	t.Helper()
	kp, err := ikCipherSuite.GenerateKeypair(nil)
	if err != nil {
		t.Fatalf("generate server keypair: %v", err)
	}
	return kp
}

func testIKInitiator(t *testing.T, clientKP noise.DHKey, serverPub, prologue []byte) *noise.HandshakeState {
	t.Helper()
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   ikCipherSuite,
		Pattern:       noise.HandshakeIK,
		Initiator:     true,
		StaticKeypair: clientKP,
		PeerStatic:    serverPub,
		Prologue:      prologue,
	})
	if err != nil {
		t.Fatalf("initiator state: %v", err)
	}
	return hs
}

// testPatternKeys returns server and client static pairs and the PSK a
// pattern needs: X25519 without PSK for IK, ML-KEM-1024 with PSK otherwise.
func testPatternKeys(t *testing.T, pattern HandshakePattern) (server, client noise.DHKey, psk []byte) {
	t.Helper()
	if pattern == NoiseIK {
		client, _ := ikCipherSuite.GenerateKeypair(nil)
		return testServerStatic(t), client, nil
	}
	return newTestMLKEMKeypair(t), newTestMLKEMKeypair(t), newTestPSK(t)
}

func acceptPeer(clientID int, psk []byte) func(_, _ []byte) (serverconfig.AllowedPeer, []byte, error) {
	return func(_, _ []byte) (serverconfig.AllowedPeer, []byte, error) {
		return serverconfig.AllowedPeer{ClientID: clientID, PresharedKey: psk}, nil, nil
	}
}

func rejectValidatePeer(t *testing.T, msg string) func(_, _ []byte) (serverconfig.AllowedPeer, []byte, error) {
	return func(_, _ []byte) (serverconfig.AllowedPeer, []byte, error) {
		t.Fatal(msg)
		return serverconfig.AllowedPeer{}, nil, nil
	}
}

func TestNewHandshakeState_PSKRules(t *testing.T) {
	psk := make([]byte, 32)
	if _, err := newHandshakeState(NoiseIK, noise.Config{PresharedKey: psk}); !errors.Is(err, ErrUnexpectedPSK) {
		t.Fatalf("IK with a PSK: expected ErrUnexpectedPSK, got %v", err)
	}
	if _, err := newHandshakeState(NoiseIK, noise.Config{PresharedKeyPlacement: 2}); !errors.Is(err, ErrUnexpectedPSK) {
		t.Fatalf("IK with a PSK placement: expected ErrUnexpectedPSK, got %v", err)
	}
	if _, err := newHandshakeState(NoiseIKnossPSK, noise.Config{Initiator: true}); !errors.Is(err, ErrMissingPSK) {
		t.Fatalf("KEM initiator without PSK: expected ErrMissingPSK, got %v", err)
	}
	// The responder learns the PSK only after reading msg1.
	if _, err := newHandshakeState(NoiseIKnossPSK, noise.Config{StaticKeypair: newTestMLKEMKeypair(t)}); err != nil {
		t.Fatalf("KEM responder without PSK: %v", err)
	}
}

func TestRespond_UnsupportedPattern(t *testing.T) {
	_, err := respond(testServerStatic(t), nil, []byte("msg"), HandshakePattern(0),
		rejectValidatePeer(t, "validatePeer must not be called"))
	if !errors.Is(err, ErrUnsupportedHandshakePattern) {
		t.Fatalf("expected ErrUnsupportedHandshakePattern, got %v", err)
	}
}

func TestRespond_ReadMsg1Error(t *testing.T) {
	_, err := respond(testServerStatic(t), nil, []byte("msg"), NoiseIK,
		rejectValidatePeer(t, "validatePeer must not be called for an unreadable msg1"))
	if err == nil || !strings.Contains(err.Error(), "read msg1") {
		t.Fatalf("expected read msg1 error, got %v", err)
	}
}

func TestRespond_ValidatePeerErrorStopsHandshake(t *testing.T) {
	serverKP := testServerStatic(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	msg1, _, _, err := testIKInitiator(t, clientKP, serverKP.Public, nil).WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	outcome, err := respond(serverKP, nil, msg1, NoiseIK,
		func(_, _ []byte) (serverconfig.AllowedPeer, []byte, error) {
			return serverconfig.AllowedPeer{}, nil, ErrPeerDisabled
		})
	if !errors.Is(err, ErrPeerDisabled) {
		t.Fatalf("expected ErrPeerDisabled, got %v", err)
	}
	if outcome.msg2 != nil || outcome.material.c2s != nil {
		t.Fatal("rejected peer must not get msg2 or session material")
	}
}

func TestRespond_PassesPeerAndPayloadAndReturnsReply(t *testing.T) {
	serverKP := testServerStatic(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	prologue := []byte("prologue")
	initiator := testIKInitiator(t, clientKP, serverKP.Public, prologue)
	msg1, _, _, err := initiator.WriteMessage(nil, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}

	outcome, err := respond(serverKP, prologue, msg1, NoiseIK,
		func(peerStaticPub, payload []byte) (serverconfig.AllowedPeer, []byte, error) {
			if !bytes.Equal(peerStaticPub, clientKP.Public) {
				t.Fatal("validatePeer got wrong peer static key")
			}
			if !bytes.Equal(payload, []byte("hello")) {
				t.Fatalf("validatePeer got payload %q", payload)
			}
			return serverconfig.AllowedPeer{ClientID: 7}, []byte{byte(CapabilityRekeyV2)}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if outcome.clientID != 7 || !bytes.Equal(outcome.clientPubKey, clientKP.Public) {
		t.Fatalf("unexpected outcome identity: id=%d", outcome.clientID)
	}

	reply, cs1, cs2, err := initiator.ReadMessage(nil, outcome.msg2)
	if err != nil {
		t.Fatalf("initiator read msg2: %v", err)
	}
	if !bytes.Equal(reply, []byte{byte(CapabilityRekeyV2)}) {
		t.Fatalf("msg2 payload = %v, want reply", reply)
	}
	client := extractSessionMaterial(cs1, cs2, initiator.ChannelBinding())
	if !bytes.Equal(client.c2s, outcome.material.c2s) || !bytes.Equal(client.s2c, outcome.material.s2c) {
		t.Fatal("initiator and responder derived different keys")
	}
}

func TestRespond_PrologueMismatchFails(t *testing.T) {
	serverKP := testServerStatic(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	msg1, _, _, err := testIKInitiator(t, clientKP, serverKP.Public, []byte("client")).WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = respond(serverKP, []byte("server"), msg1, NoiseIK,
		rejectValidatePeer(t, "validatePeer must not be called on prologue mismatch"))
	if err == nil || !strings.Contains(err.Error(), "read msg1") {
		t.Fatalf("expected read msg1 error, got %v", err)
	}
}

// A KEM peer without a valid PSK must not get msg2.
func TestRespond_KEMPeerWithoutPSKFails(t *testing.T) {
	serverKP, clientKP, psk := testPatternKeys(t, NoiseIKnossPSK)
	msg1, _, err := initiate(clientKP, serverKP.Public, nil, nil, psk, NoiseIKnossPSK)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := respond(serverKP, nil, msg1, NoiseIKnossPSK, acceptPeer(1, nil))
	if err == nil || !strings.Contains(err.Error(), "set psk") {
		t.Fatalf("expected set psk error, got %v", err)
	}
	if outcome.msg2 != nil {
		t.Fatal("a peer without a PSK must not get msg2")
	}
}

type msg2OnlyTransport struct {
	net.Conn
	t          *testing.T
	serverKP   noise.DHKey
	psk        []byte
	nextRead   []byte
	advertised []byte
	selection  []byte
	pattern    HandshakePattern
}

func (t *msg2OnlyTransport) Read(p []byte) (int, error) {
	if t.nextRead == nil {
		return 0, io.EOF
	}
	copy(p, t.nextRead)
	n := len(t.nextRead)
	t.nextRead = nil
	return n, nil
}

func (t *msg2OnlyTransport) Write(p []byte) (int, error) {
	advertised, msg2, pattern := testResponderMsg2(t.t, t.serverKP, t.psk, p, t.selection)
	t.pattern = pattern
	t.advertised = append(t.advertised[:0], advertised...)
	t.nextRead = msg2
	return len(p), nil
}

func (t *msg2OnlyTransport) Close() error { return nil }

func TestIKHandshake_ClientUsesKEMWithEmptyPayload(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	h := client.handshake(keys)
	tr := &msg2OnlyTransport{t: t, serverKP: keys.mlkem, psk: client.psk}

	if err := h.ClientSideHandshake(tr); err != nil {
		t.Fatal(err)
	}
	if tr.pattern != NoiseIKnossPSK {
		t.Fatalf("client must initiate IKnoss+psk2, got pattern %d", tr.pattern)
	}
	if len(tr.advertised) != 0 {
		t.Fatalf("IKnoss+psk2 msg1 payload must be empty, got %v", tr.advertised)
	}
}

// The server echoes Rekey V2 only to legacy IK clients; a KEM client
// negotiates nothing and ignores the msg2 payload.
func TestIKHandshake_ClientIgnoresServerPayload(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	h := client.handshake(keys)
	tr := &msg2OnlyTransport{t: t, serverKP: keys.mlkem, psk: client.psk, selection: []byte{0xFF}}

	if err := h.ClientSideHandshake(tr); err != nil {
		t.Fatalf("unexpected client handshake error: %v", err)
	}
	if len(h.c2s) != 32 || len(h.s2c) != 32 {
		t.Fatal("expected session keys")
	}
}

// A server with both key pairs serves legacy IK peers (no PSK) and KEM peers
// side by side.
func TestIKHandshake_ServerServesLegacyAndKEMClients(t *testing.T) {
	keys := newTestServerKeys(t)
	legacyKP, _ := ikCipherSuite.GenerateKeypair(nil)
	kemClient := newTestKEMClient(t)
	peers := []testPeer{
		{PublicKey: legacyKP.Public, Enabled: true, ClientID: 1},
		kemClient.peer(2, true),
	}

	legacyServer := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold), peers...)
	tr := &queueTransport{reads: [][]byte{
		newClientMsg1WithVersion(t, legacyKP.Private, legacyKP.Public, keys.x25519.Public),
	}}
	clientID, err := legacyServer.ServerSideHandshake(tr)
	if err != nil {
		t.Fatalf("legacy IK client: %v", err)
	}
	if clientID != 1 || len(tr.writes) != 1 {
		t.Fatalf("legacy IK client: id=%d writes=%d", clientID, len(tr.writes))
	}

	kemServer := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold), peers...)
	serverErr, clientErr := runHandshake(t, kemServer, kemClient.handshake(keys))
	if serverErr != nil || clientErr != nil {
		t.Fatalf("KEM client: server=%v client=%v", serverErr, clientErr)
	}
}

func TestFinish_ServerStaticMismatch(t *testing.T) {
	serverKP, clientKP, psk := testPatternKeys(t, NoiseIKnossPSK)
	msg1, state, err := initiate(clientKP, serverKP.Public, nil, nil, psk, NoiseIKnossPSK)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := respond(serverKP, nil, msg1, NoiseIKnossPSK, acceptPeer(1, psk))
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := finish(state, bytes.Repeat([]byte{9}, 32), outcome.msg2); err == nil ||
		!strings.Contains(err.Error(), "server static key mismatch") {
		t.Fatalf("expected server static mismatch error, got %v", err)
	}
}

func TestInitiateRespondFinish_DeriveSameKeys(t *testing.T) {
	for _, pattern := range supportedPatterns {
		serverKP, clientKP, psk := testPatternKeys(t, pattern)
		prologue := []byte("session")
		msg1, state, err := initiate(clientKP, serverKP.Public, prologue, nil, psk, pattern)
		if err != nil {
			t.Fatalf("pattern %d: initiate: %v", pattern, err)
		}
		outcome, err := respond(serverKP, prologue, msg1, pattern, acceptPeer(1, psk))
		if err != nil {
			t.Fatalf("pattern %d: respond: %v", pattern, err)
		}
		_, material, err := finish(state, serverKP.Public, outcome.msg2)
		zeroizeLocalEphemeral(state)
		if err != nil {
			t.Fatalf("pattern %d: finish: %v", pattern, err)
		}
		if !bytes.Equal(material.c2s, outcome.material.c2s) || !bytes.Equal(material.s2c, outcome.material.s2c) {
			t.Fatalf("pattern %d: initiator and responder derived different keys", pattern)
		}
		if material.id != outcome.material.id {
			t.Fatalf("pattern %d: session id mismatch", pattern)
		}
	}
}

// A message of one pattern must not be accepted as the other.
func TestRespond_PatternMismatchFails(t *testing.T) {
	serverKP, clientKP, psk := testPatternKeys(t, NoiseIKnossPSK)
	msg1, _, err := initiate(clientKP, serverKP.Public, nil, nil, psk, NoiseIKnossPSK)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := respond(testServerStatic(t), nil, msg1, NoiseIK, acceptPeer(1, nil)); err == nil {
		t.Fatal("an IKnoss+psk2 msg1 must not be accepted as IK")
	}
}

func TestInitiate_WriteMsg1Error(t *testing.T) {
	invalidStatic := noise.DHKey{Private: []byte{2}, Public: []byte{1}}
	if _, _, err := initiate(invalidStatic, make([]byte, 32), nil, nil, nil, NoiseIK); err == nil ||
		!strings.Contains(err.Error(), "write msg1") {
		t.Fatalf("expected write msg1 error, got %v", err)
	}
}

func TestInitiate_UnsupportedPattern(t *testing.T) {
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	if _, _, err := initiate(clientKP, make([]byte, 32), nil, nil, nil, HandshakePattern(0)); !errors.Is(err, ErrUnsupportedHandshakePattern) {
		t.Fatalf("expected ErrUnsupportedHandshakePattern, got %v", err)
	}
}

func TestIKHandshake_RespondRekeyRejectsDifferentClient(t *testing.T) {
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

func TestIKHandshake_RespondRekeyRejectsDisabledClient(t *testing.T) {
	keys := newTestServerKeys(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	peers := testPeers{string(clientKP.Public): {PublicKey: clientKP.Public, Enabled: true, ClientID: 1}}
	serverHS := NewIKHandshakeServer(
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

// markingWriter prefixes every message with 0xEE, so a test sees which
// replies went through the server's fragment writer.
type markingWriter struct{ w io.Writer }

func (m markingWriter) Write(b []byte) (int, error) {
	if _, err := m.w.Write(append([]byte{0xEE}, b...)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func newMarkingServer(t *testing.T, keys testServerKeys, lm *LoadMonitor, peers ...testPeer) *IKHandshake {
	t.Helper()
	return NewIKHandshakeServer(
		keys.mlkem.Public,
		keys.mlkem.Private,
		keys.x25519.Public,
		keys.x25519.Private,
		newTestAllowedPeers(peers),
		mustCookieManager(t),
		lm,
		func(w io.Writer) io.Writer { return markingWriter{w} },
	)
}

// KEM clients reassemble fragments, so msg2 goes through the fragment writer;
// legacy IK clients do not, so their msg2 is written as it is.
func TestIKHandshake_FragmentWriterOnlyForKEMReplies(t *testing.T) {
	keys := newTestServerKeys(t)
	kemClient := newTestKEMClient(t)
	ikKP, _ := ikCipherSuite.GenerateKeypair(nil)
	peers := []testPeer{kemClient.peer(1, true), {PublicKey: ikKP.Public, Enabled: true, ClientID: 2}}

	msg1, _, err := initiate(kemClient.kp, keys.mlkem.Public, nil, nil, kemClient.psk, NoiseIKnossPSK)
	if err != nil {
		t.Fatal(err)
	}
	kemTr := &queueTransport{reads: [][]byte{sealMsg1(msg1, keys.mlkem.Public, nil, NoiseIKnossPSK)}}
	if _, err := newMarkingServer(t, keys, NewLoadMonitor(DefaultLoadThreshold), peers...).ServerSideHandshake(kemTr); err != nil {
		t.Fatalf("KEM handshake: %v", err)
	}
	if len(kemTr.writes) != 1 || kemTr.writes[0][0] != 0xEE {
		t.Fatal("KEM msg2 must go through the fragment writer")
	}

	ikTr := &queueTransport{reads: [][]byte{newClientMsg1WithVersion(t, ikKP.Private, ikKP.Public, keys.x25519.Public)}}
	if _, err := newMarkingServer(t, keys, NewLoadMonitor(DefaultLoadThreshold), peers...).ServerSideHandshake(ikTr); err != nil {
		t.Fatalf("IK handshake: %v", err)
	}
	if len(ikTr.writes) != 1 || ikTr.writes[0][0] == 0xEE {
		t.Fatal("legacy IK msg2 must not go through the fragment writer")
	}
}

// Under load the cookie reply to a KEM client goes through the fragment
// writer too, so the client can tell it from a fragment.
func TestIKHandshake_KEMCookieReplyGoesThroughFragmentWriter(t *testing.T) {
	keys := newTestServerKeys(t)
	kemClient := newTestKEMClient(t)
	lm := NewLoadMonitor(1)
	lm.handshakesPerSecond.Store(2) // force UnderLoad

	msg1, _, err := initiate(kemClient.kp, keys.mlkem.Public, nil, nil, kemClient.psk, NoiseIKnossPSK)
	if err != nil {
		t.Fatal(err)
	}
	tr := &queueRemoteTransport{
		queueTransport: queueTransport{reads: [][]byte{sealMsg1(msg1, keys.mlkem.Public, nil, NoiseIKnossPSK)}},
		addr:           netip.MustParseAddrPort("198.51.100.79:12345"),
	}
	if _, err := newMarkingServer(t, keys, lm, kemClient.peer(1, true)).ServerSideHandshake(tr); !errors.Is(err, ErrCookieRequired) {
		t.Fatalf("expected ErrCookieRequired, got %v", err)
	}
	if len(tr.writes) != 1 || tr.writes[0][0] != 0xEE || !IsCookieReply(tr.writes[0][1:]) {
		t.Fatal("KEM cookie reply must go through the fragment writer")
	}
}
