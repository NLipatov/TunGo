package noise

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/NLipatov/noise"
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

// legacyIKClient is the client side of a pre-IKhfs session on bare NLipatov/noise:
// Noise IK advertising Rekey V2, then Rekey V2 as a Noise IK rehandshake.
// New clients use IKhfs, so this stands in for old clients the server still supports.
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
// pre-IKhfs client and checks that the server echoes the Rekey V2 selection.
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

type cookieRetryTransport struct {
	net.Conn
	t                  *testing.T
	serverPub          []byte
	serverPriv         []byte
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
	env, err := unsealMsg1(p, t.serverPub)
	if err != nil {
		t.t.Fatalf("unexpected msg1 envelope error in test transport: %v", err)
	}
	clientEphemeral := ExtractClientEphemeral(env.msg1)

	if t.writes == 1 || (t.writes == 2 && t.cookieReplyOnRetry) {
		reply, err := t.cookieManager.CreateCookieReply(t.clientIP, clientEphemeral, t.serverPub, env.pattern)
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

	noisePattern, suite, err := toPatternSuite(env.pattern)
	if err != nil {
		t.t.Fatalf("unsupported pattern in test transport: %v", err)
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: suite,
		Pattern:     noisePattern,
		Initiator:   false,
		StaticKeypair: noise.DHKey{
			Private: t.serverPriv,
			Public:  t.serverPub,
		},
	})
	if err != nil {
		t.t.Fatalf("failed to create server handshake state: %v", err)
	}

	if _, _, _, err = hs.ReadMessage(nil, env.msg1); err != nil {
		t.t.Fatalf("server read msg1 failed in test transport: %v", err)
	}

	msg2, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		t.t.Fatalf("server write msg2 failed in test transport: %v", err)
	}

	t.nextRead = msg2
	return len(p), nil
}

func (t *cookieRetryTransport) Close() error { return nil }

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
	serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
	h := NewIKHandshakeServer(
		serverKP.Public,
		serverKP.Private,
		newTestAllowedPeers(nil),
		mustCookieManager(t),
		NewLoadMonitor(DefaultLoadThreshold),
		NewReplayGuard(),
	)
	_, err := h.ServerSideHandshake(&queueTransport{readErr: io.ErrUnexpectedEOF})
	if err == nil || !strings.Contains(err.Error(), "noise: read msg1") {
		t.Fatalf("expected wrapped read msg1 error, got %v", err)
	}
}

func TestIKHandshake_Server_UnderLoadCookieRequiredBranches(t *testing.T) {
	serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	cm, _ := NewCookieManager()

	allowedPeers := []testPeer{
		{PublicKey: clientKP.Public, Enabled: true, ClientID: 2},
	}

	msg := newClientMsg1WithVersion(t, clientKP.Private, clientKP.Public, serverKP.Public)

	t.Run("no remote addr under load", func(t *testing.T) {
		lm := NewLoadMonitor(1)
		lm.handshakesPerSecond.Store(2)

		h := NewIKHandshakeServer(
			serverKP.Public,
			serverKP.Private,
			newTestAllowedPeers(allowedPeers),
			cm,
			lm,
			NewReplayGuard(),
		)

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

		h := NewIKHandshakeServer(
			serverKP.Public,
			serverKP.Private,
			newTestAllowedPeers(allowedPeers),
			cm,
			lm,
			NewReplayGuard(),
		)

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

func TestIKHandshake_Client_CookieRetryPaths(t *testing.T) {
	serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	cm, _ := NewCookieManager()

	t.Run("retry success", func(t *testing.T) {
		h := NewIKHandshakeClient(clientKP.Public, clientKP.Private, serverKP.Public)
		tr := &cookieRetryTransport{
			t:             t,
			serverPub:     serverKP.Public,
			serverPriv:    serverKP.Private,
			cookieManager: cm,
			clientIP:      netip.MustParseAddr("198.51.100.20"),
		}

		err := h.ClientSideHandshake(tr)
		if err != nil {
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
		h := NewIKHandshakeClient(clientKP.Public, clientKP.Private, serverKP.Public)
		tr := &cookieRetryTransport{
			t:                  t,
			serverPub:          serverKP.Public,
			serverPriv:         serverKP.Private,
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
	serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	cm, _ := NewCookieManager()

	h := NewIKHandshakeClient(clientKP.Public, clientKP.Private, serverKP.Public)
	tr := &cookieRetryTransport{
		t:              t,
		serverPub:      serverKP.Public,
		serverPriv:     serverKP.Private,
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
	serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	cm, _ := NewCookieManager()

	h := NewIKHandshakeClient(clientKP.Public, clientKP.Private, serverKP.Public)
	tr := &cookieRetryTransport{
		t:              t,
		serverPub:      serverKP.Public,
		serverPriv:     serverKP.Private,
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
		serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
		clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
		cm, _ := NewCookieManager()
		lm := NewLoadMonitor(1)
		lm.handshakesPerSecond.Store(2)

		h := NewIKHandshakeServer(
			serverKP.Public,
			serverKP.Private,
			newTestAllowedPeers([]testPeer{
				{PublicKey: clientKP.Public, Enabled: true, ClientID: 2},
			}),
			cm,
			lm,
			NewReplayGuard(),
		)

		msg := newClientMsg1WithVersion(t, clientKP.Private, clientKP.Public, serverKP.Public)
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
			serverPub,
			serverPriv,
			newTestAllowedPeers(nil),
			mustCookieManager(t),
			NewLoadMonitor(DefaultLoadThreshold),
			NewReplayGuard(),
		)

		_, err := h.ServerSideHandshake(&queueTransport{reads: [][]byte{msg}})
		if err == nil || !strings.Contains(err.Error(), "read msg1") {
			t.Fatalf("expected read msg1 error, got %v", err)
		}
	})

	t.Run("server read msg1 crypto failure", func(t *testing.T) {
		serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
		noiseMsg := bytes.Repeat([]byte{0xAA}, minMsg1Size)
		msg := sealMsg1(noiseMsg, serverKP.Public, nil, NoiseIK)

		h := NewIKHandshakeServer(
			serverKP.Public,
			serverKP.Private,
			newTestAllowedPeers(nil),
			mustCookieManager(t),
			NewLoadMonitor(DefaultLoadThreshold),
			NewReplayGuard(),
		)

		_, err := h.ServerSideHandshake(&queueTransport{reads: [][]byte{msg}})
		if err == nil || !strings.Contains(err.Error(), "read msg1") {
			t.Fatalf("expected read msg1 error, got %v", err)
		}
	})

	t.Run("send msg2 write error", func(t *testing.T) {
		serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
		clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
		msg := newClientMsg1WithVersion(t, clientKP.Private, clientKP.Public, serverKP.Public)

		h := NewIKHandshakeServer(
			serverKP.Public,
			serverKP.Private,
			newTestAllowedPeers([]testPeer{
				{PublicKey: clientKP.Public, Enabled: true, ClientID: 2},
			}),
			mustCookieManager(t),
			NewLoadMonitor(DefaultLoadThreshold),
			NewReplayGuard(),
		)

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
	t.Run("invalid client key fails during msg1 write", func(t *testing.T) {
		h := NewIKHandshakeClient([]byte{1}, []byte{2}, []byte{3})
		err := h.ClientSideHandshake(&queueTransport{})
		if err == nil || !strings.Contains(err.Error(), "write msg1") {
			t.Fatalf("expected write msg1 error, got %v", err)
		}
	})

	t.Run("send msg1 write error", func(t *testing.T) {
		serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
		clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
		h := NewIKHandshakeClient(clientKP.Public, clientKP.Private, serverKP.Public)

		err := h.ClientSideHandshake(&queueTransport{writeErr: io.ErrClosedPipe})
		if err == nil || !strings.Contains(err.Error(), "send msg1") {
			t.Fatalf("expected send msg1 error, got %v", err)
		}
	})

	t.Run("cookie decrypt failure", func(t *testing.T) {
		serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
		clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
		h := NewIKHandshakeClient(clientKP.Public, clientKP.Private, serverKP.Public)

		corruptedCookieReply := make([]byte, CookieReplySize)
		err := h.ClientSideHandshake(&queueTransport{reads: [][]byte{corruptedCookieReply}})
		if err == nil || !strings.Contains(err.Error(), "decrypt cookie") {
			t.Fatalf("expected decrypt cookie error, got %v", err)
		}
	})

	t.Run("read msg2 failure", func(t *testing.T) {
		serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
		clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
		h := NewIKHandshakeClient(clientKP.Public, clientKP.Private, serverKP.Public)

		err := h.ClientSideHandshake(&queueTransport{reads: [][]byte{[]byte("bad-msg2")}})
		if err == nil || !strings.Contains(err.Error(), "read msg2") {
			t.Fatalf("expected read msg2 error, got %v", err)
		}
	})
}

func TestIKHandshake_EnforceCookieIfNeeded_ValidMAC2(t *testing.T) {
	serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	cm, _ := NewCookieManager()
	lm := NewLoadMonitor(1)
	lm.handshakesPerSecond.Store(2) // force UnderLoad

	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: ikCipherSuite,
		Pattern:     noise.HandshakeIK,
		Initiator:   true,
		StaticKeypair: noise.DHKey{
			Private: clientKP.Private,
			Public:  clientKP.Public,
		},
		PeerStatic: serverKP.Public,
	})
	if err != nil {
		t.Fatalf("failed to create initiator state: %v", err)
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		t.Fatalf("failed to write msg1: %v", err)
	}

	clientIP := netip.MustParseAddr("198.51.100.77")
	cookie := cm.ComputeCookieValue(clientIP)
	env, err := unsealMsg1(sealMsg1(msg1, serverKP.Public, cookie, NoiseIK), serverKP.Public)
	if err != nil {
		t.Fatalf("unseal msg1: %v", err)
	}

	h := &IKHandshake{
		serverPubKey:  serverKP.Public,
		cookieManager: cm,
		loadMonitor:   lm,
	}
	tr := &queueRemoteTransport{addr: netip.MustParseAddrPort("198.51.100.77:12345")}
	if err := h.enforceCookieIfNeeded(tr, env.msg1, env.mac1, env.mac2, env.pattern); err != nil {
		t.Fatalf("expected nil for valid MAC2, got %v", err)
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

func TestRespond_UnsupportedPattern(t *testing.T) {
	_, err := respond(testServerStatic(t), nil, []byte("msg"), HandshakePattern(0),
		func(_, _ []byte) (int, []byte, error) {
			t.Fatal("validatePeer must not be called")
			return 0, nil, nil
		})
	if !errors.Is(err, ErrUnsupportedHandshakePattern) {
		t.Fatalf("expected ErrUnsupportedHandshakePattern, got %v", err)
	}
}

func TestRespond_ReadMsg1Error(t *testing.T) {
	_, err := respond(testServerStatic(t), nil, []byte("msg"), NoiseIK,
		func(_, _ []byte) (int, []byte, error) {
			t.Fatal("validatePeer must not be called for an unreadable msg1")
			return 0, nil, nil
		})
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
		func(_, _ []byte) (int, []byte, error) {
			return 0, nil, ErrPeerDisabled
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
		func(peerStaticPub, payload []byte) (int, []byte, error) {
			if !bytes.Equal(peerStaticPub, clientKP.Public) {
				t.Fatal("validatePeer got wrong peer static key")
			}
			if !bytes.Equal(payload, []byte("hello")) {
				t.Fatalf("validatePeer got payload %q", payload)
			}
			return 7, []byte{byte(CapabilityRekeyV2)}, nil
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
		func(_, _ []byte) (int, []byte, error) {
			t.Fatal("validatePeer must not be called on prologue mismatch")
			return 0, nil, nil
		})
	if err == nil || !strings.Contains(err.Error(), "read msg1") {
		t.Fatalf("expected read msg1 error, got %v", err)
	}
}

type msg2OnlyTransport struct {
	net.Conn
	t          *testing.T
	serverPub  []byte
	serverPriv []byte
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
	env, err := unsealMsg1(p, t.serverPub)
	if err != nil {
		t.t.Fatalf("unexpected msg1 envelope error in msg2OnlyTransport: %v", err)
	}
	t.pattern = env.pattern
	noisePattern, suite, err := toPatternSuite(env.pattern)
	if err != nil {
		t.t.Fatalf("unsupported pattern in msg2OnlyTransport: %v", err)
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: suite,
		Pattern:     noisePattern,
		Initiator:   false,
		StaticKeypair: noise.DHKey{
			Private: t.serverPriv,
			Public:  t.serverPub,
		},
	})
	if err != nil {
		t.t.Fatalf("failed to create responder state: %v", err)
	}
	advertised, _, _, err := hs.ReadMessage(nil, env.msg1)
	if err != nil {
		t.t.Fatalf("failed to read msg1: %v", err)
	}
	t.advertised = append(t.advertised[:0], advertised...)
	msg2, _, _, err := hs.WriteMessage(nil, t.selection)
	if err != nil {
		t.t.Fatalf("failed to write msg2: %v", err)
	}
	t.nextRead = msg2
	return len(p), nil
}

func (t *msg2OnlyTransport) Close() error { return nil }

func TestIKHandshake_ClientUsesIKhfsWithoutLegacyRekey(t *testing.T) {
	serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	h := NewIKHandshakeClient(clientKP.Public, clientKP.Private, serverKP.Public)
	tr := &msg2OnlyTransport{t: t, serverPub: serverKP.Public, serverPriv: serverKP.Private}

	if err := h.ClientSideHandshake(tr); err != nil {
		t.Fatal(err)
	}
	if tr.pattern != NoiseIKhfs {
		t.Fatalf("client must initiate IKhfs, got pattern %d", tr.pattern)
	}
	// The IKhfs msg1 payload is only the replay-protection timestamp.
	if len(tr.advertised) != 8 {
		t.Fatalf("IKhfs msg1 payload must be an 8-byte timestamp, got %v", tr.advertised)
	}
	sent := time.UnixMilli(int64(binary.BigEndian.Uint64(tr.advertised)))
	if d := time.Since(sent); d < 0 || d > time.Minute {
		t.Fatalf("IKhfs msg1 timestamp %v is not the current time", sent)
	}
}

// The server echoes Rekey V2 only to legacy IK clients; an IKhfs client
// negotiates nothing and ignores the msg2 payload.
func TestIKHandshake_ClientIgnoresServerPayload(t *testing.T) {
	serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	h := NewIKHandshakeClient(clientKP.Public, clientKP.Private, serverKP.Public)
	tr := &msg2OnlyTransport{
		t:          t,
		serverPub:  serverKP.Public,
		serverPriv: serverKP.Private,
		selection:  []byte{0xFF},
	}

	if err := h.ClientSideHandshake(tr); err != nil {
		t.Fatalf("unexpected client handshake error: %v", err)
	}
	if len(h.c2s) != 32 || len(h.s2c) != 32 {
		t.Fatal("expected session keys")
	}
}

func TestIKHandshake_ServerFallsBackForLegacyClient(t *testing.T) {
	serverKP, _ := ikCipherSuite.GenerateKeypair(nil)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	h := NewIKHandshakeServer(
		serverKP.Public,
		serverKP.Private,
		newTestAllowedPeers([]testPeer{{
			PublicKey: clientKP.Public,
			Enabled:   true,
			ClientID:  1,
		}}),
		mustCookieManager(t),
		NewLoadMonitor(DefaultLoadThreshold),
		NewReplayGuard(),
	)
	tr := &queueTransport{reads: [][]byte{
		newClientMsg1WithVersion(t, clientKP.Private, clientKP.Public, serverKP.Public),
	}}

	if _, err := h.ServerSideHandshake(tr); err != nil {
		t.Fatal(err)
	}
	if len(tr.writes) != 1 {
		t.Fatalf("expected one msg2, got %d writes", len(tr.writes))
	}
}

func TestFinish_ServerStaticMismatch(t *testing.T) {
	serverKP := testServerStatic(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	msg1, state, err := initiate(clientKP, serverKP.Public, nil, nil, NoiseIKhfs)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroizeLocalEphemeral(state)
	outcome, err := respond(serverKP, nil, msg1, NoiseIKhfs,
		func(_, _ []byte) (int, []byte, error) { return 1, nil, nil })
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
		serverKP := testServerStatic(t)
		clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
		prologue := []byte("session")
		msg1, state, err := initiate(clientKP, serverKP.Public, prologue, nil, pattern)
		if err != nil {
			t.Fatalf("pattern %d: initiate: %v", pattern, err)
		}
		outcome, err := respond(serverKP, prologue, msg1, pattern,
			func(_, _ []byte) (int, []byte, error) { return 1, nil, nil })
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
	serverKP := testServerStatic(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	msg1, state, err := initiate(clientKP, serverKP.Public, nil, nil, NoiseIKhfs)
	if err != nil {
		t.Fatal(err)
	}
	defer zeroizeLocalEphemeral(state)

	if _, err := respond(serverKP, nil, msg1, NoiseIK,
		func(_, _ []byte) (int, []byte, error) { return 1, nil, nil }); err == nil {
		t.Fatal("an IKhfs msg1 must not be accepted as IK")
	}
}

func TestInitiate_WriteMsg1Error(t *testing.T) {
	invalidStatic := noise.DHKey{Private: []byte{2}, Public: []byte{1}}
	if _, _, err := initiate(invalidStatic, make([]byte, 32), nil, nil, NoiseIK); err == nil ||
		!strings.Contains(err.Error(), "write msg1") {
		t.Fatalf("expected write msg1 error, got %v", err)
	}
}

func TestInitiate_UnsupportedPattern(t *testing.T) {
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	if _, _, err := initiate(clientKP, make([]byte, 32), nil, nil, HandshakePattern(0)); !errors.Is(err, ErrUnsupportedHandshakePattern) {
		t.Fatalf("expected ErrUnsupportedHandshakePattern, got %v", err)
	}
}

func TestIKHandshake_RespondRekeyRejectsDifferentClient(t *testing.T) {
	serverKP := testServerStatic(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	otherKP, _ := ikCipherSuite.GenerateKeypair(nil)
	serverHS := NewIKHandshakeServer(
		serverKP.Public,
		serverKP.Private,
		newTestAllowedPeers([]testPeer{
			{PublicKey: clientKP.Public, Enabled: true, ClientID: 1},
			{PublicKey: otherKP.Public, Enabled: true, ClientID: 2},
		}),
		mustCookieManager(t),
		NewLoadMonitor(DefaultLoadThreshold),
		NewReplayGuard(),
	)
	completeLegacyRekeyV2Handshake(t, serverHS, clientKP, serverKP)

	prologue := []byte("current session")
	msg1, _, _, err := testIKInitiator(t, otherKP, serverKP.Public, prologue).WriteMessage(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := serverHS.RespondRekey(prologue, msg1, NoiseIK); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("rekey under another allowed client key must fail with ErrUnknownPeer, got %v", err)
	}
}

func TestIKHandshake_RespondRekeyRejectsDisabledClient(t *testing.T) {
	serverKP := testServerStatic(t)
	clientKP, _ := ikCipherSuite.GenerateKeypair(nil)
	peers := testPeers{string(clientKP.Public): {PublicKey: clientKP.Public, Enabled: true, ClientID: 1}}
	serverHS := NewIKHandshakeServer(
		serverKP.Public,
		serverKP.Private,
		peers,
		mustCookieManager(t),
		NewLoadMonitor(DefaultLoadThreshold),
		NewReplayGuard(),
	)
	clientHS := completeLegacyRekeyV2Handshake(t, serverHS, clientKP, serverKP)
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
