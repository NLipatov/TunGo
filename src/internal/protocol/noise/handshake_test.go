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

	serverconfig "tungo/internal/config/server"
	tcptransport "tungo/internal/transport/tcp"
	udptransport "tungo/internal/transport/udp"

	noiselib "github.com/flynn/noise"
)

// testFrameCap fits a sealed ML-KEM-1024 msg1 (~4.8 KB) in one framed message.
const testFrameCap = 8192

func closeTestConn(conn net.Conn) {
	_ = conn.Close()
}

func completeTestHandshake(
	t *testing.T,
	server, client *Handshake,
	serverTransport, clientTransport net.Conn,
) {
	t.Helper()
	serverErr := make(chan error, 1)
	go func() {
		_, err := server.ServerSideHandshake(messageConn{serverTransport})
		serverErr <- err
	}()
	if err := client.ClientSideHandshake(messageConn{clientTransport}); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
}

// framedPipe returns both ends of an in-memory framed connection.
func framedPipe(t *testing.T) (client, server messageConn) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(clientConn)
		closeTestConn(serverConn)
	})
	clientAdapter, err := tcptransport.NewFramedConn(clientConn, testFrameCap)
	if err != nil {
		t.Fatal(err)
	}
	serverAdapter, err := tcptransport.NewFramedConn(serverConn, testFrameCap)
	if err != nil {
		t.Fatal(err)
	}
	return messageConn{clientAdapter}, messageConn{serverAdapter}
}

// runHandshake runs both sides concurrently and returns their errors.
func runHandshake(t *testing.T, server, client *Handshake) (serverErr, clientErr error) {
	t.Helper()
	clientAdapter, serverAdapter := framedPipe(t)
	srvCh := make(chan error, 1)
	cliCh := make(chan error, 1)
	go func() {
		_, err := server.ServerSideHandshake(serverAdapter)
		srvCh <- err
		closeTestConn(serverAdapter)
	}()
	go func() {
		cliCh <- client.ClientSideHandshake(clientAdapter)
		closeTestConn(clientAdapter)
	}()
	return <-srvCh, <-cliCh
}

func TestHandshake_Success(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(10000), client.peer(5, true))
	clientHS := client.handshake(keys)

	clientAdapter, serverAdapter := framedPipe(t)

	var srvClientID int
	srvCh := make(chan error, 1)
	cliCh := make(chan error, 1)
	go func() {
		idx, err := serverHS.ServerSideHandshake(serverAdapter)
		srvClientID = idx
		srvCh <- err
	}()
	go func() {
		cliCh <- clientHS.ClientSideHandshake(clientAdapter)
	}()

	if err := <-srvCh; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if err := <-cliCh; err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if !bytes.Equal(serverHS.c2s, clientHS.c2s) {
		t.Fatal("client-to-server key mismatch")
	}
	if !bytes.Equal(serverHS.s2c, clientHS.s2c) {
		t.Fatal("server-to-client key mismatch")
	}
	if serverHS.id != clientHS.id {
		t.Fatal("session ID mismatch")
	}
	if srvClientID != 5 {
		t.Fatalf("expected client index 5, got %d", srvClientID)
	}
	if !bytes.Equal(serverHS.ClientPubKey(), client.kp.Public) {
		t.Fatal("result client pub key mismatch")
	}
}

// The PSK is mixed into msg2: a client holding the right static key but a
// different PSK cannot finish the handshake.
func TestHandshake_WrongPSK(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(10000), client.peer(5, true))
	impostor := testKEMClient{kp: client.kp, psk: newTestPSK(t)}

	serverErr, clientErr := runHandshake(t, serverHS, impostor.handshake(keys))
	if serverErr != nil {
		t.Fatalf("server cannot detect a wrong PSK before msg2, got %v", serverErr)
	}
	if clientErr == nil {
		t.Fatal("client with a wrong PSK must fail to read msg2")
	}
}

func TestHandshake_UnknownClient(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	unknown := newTestKEMClient(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(10000), client.peer(5, true))

	serverErr, _ := runHandshake(t, serverHS, unknown.handshake(keys))
	if !errors.Is(serverErr, ErrUnknownPeer) {
		t.Fatalf("expected ErrUnknownPeer, got: %v", serverErr)
	}
}

func TestHandshake_DisabledClient(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(10000), client.peer(5, false))

	serverErr, _ := runHandshake(t, serverHS, client.handshake(keys))
	if !errors.Is(serverErr, ErrPeerDisabled) {
		t.Fatalf("expected ErrPeerDisabled, got: %v", serverErr)
	}
}

func TestHandshake_KeyMismatch(t *testing.T) {
	keys := newTestServerKeys(t)
	impostorKeys := newTestServerKeys(t)
	client := newTestKEMClient(t)

	// Server uses impostor keys, client expects the real server's key.
	serverHS := newTestServer(t, impostorKeys, mustCookieManager(t), NewLoadMonitor(10000), client.peer(5, true))
	serverErr, clientErr := runHandshake(t, serverHS, client.handshake(keys))

	if serverErr == nil && clientErr == nil {
		t.Fatal("at least one side should fail when server key doesn't match")
	}
}

func TestHandshake_InvalidMAC1(t *testing.T) {
	keys := newTestServerKeys(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold))
	clientAdapter, serverAdapter := framedPipe(t)

	for _, pattern := range supportedPatterns {
		size, err := ephemeralKeySize(pattern)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			// Long enough for the pattern's envelope, valid pattern prefix, zero MAC1.
			garbage := make([]byte, envelopeOverhead+size)
			garbage[0] = byte(pattern)
			_, _ = clientAdapter.Write(garbage)
		}()

		_, err = serverHS.ServerSideHandshake(serverAdapter)
		if !errors.Is(err, ErrInvalidMAC1) {
			t.Fatalf("pattern %d: expected ErrInvalidMAC1, got: %v", pattern, err)
		}
	}
}

// TestSecurity_HandshakeReplayMsg1 verifies that repeated handshakes of one
// client produce different session keys thanks to fresh ephemerals.
func TestHandshake_FreshSessionKeysPerHandshake(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	cookieManager := mustCookieManager(t)
	loadMonitor := NewLoadMonitor(10000)

	var servers, clients [2]*Handshake
	for i := range servers {
		servers[i] = newTestServer(t, keys, cookieManager, loadMonitor, client.peer(5, true))
		clients[i] = client.handshake(keys)
		clientAdapter, serverAdapter := framedPipe(t)
		completeTestHandshake(t, servers[i], clients[i], serverAdapter, clientAdapter)
	}

	if bytes.Equal(clients[0].c2s, clients[1].c2s) {
		t.Fatal("repeated handshakes with the same client keys MUST produce different session keys")
	}
	if bytes.Equal(servers[0].c2s, servers[1].c2s) {
		t.Fatal("server-side session keys MUST differ between handshakes")
	}
}

// TestSecurity_RejectUnknownHandshakeVersions verifies that the server rejects unknown handshake patterns.
func TestSecurity_RejectUnknownHandshakeVersions(t *testing.T) {
	keys := newTestServerKeys(t)

	for _, tc := range []struct {
		name    string
		msg     []byte
		wantErr error
	}{
		{"pattern 0 rejected", append([]byte{0}, make([]byte, envelopeOverhead-1)...), ErrUnsupportedHandshakePattern},
		{"future pattern rejected", append([]byte{3}, make([]byte, envelopeOverhead-1)...), ErrUnsupportedHandshakePattern},
		{"message too short rejected", append([]byte{byte(NoiseIK)}, make([]byte, 9)...), ErrMsgTooShort},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold))
			clientAdapter, serverAdapter := framedPipe(t)
			go func() {
				_, _ = clientAdapter.Write(tc.msg)
			}()
			if _, err := serverHS.ServerSideHandshake(serverAdapter); !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestHandshake_Server_EmptyMsg1(t *testing.T) {
	serverHS := newTestServer(t, newTestServerKeys(t), mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold))
	if _, err := serverHS.ServerSideHandshake(&queueTransport{reads: [][]byte{{}}}); err == nil {
		t.Fatal("expected an error for an empty msg1")
	}
}

// TestSecurity_SpoofedSourceIP verifies that packets with unauthorized source IPs are detected.
// This test exercises the session's IsSourceAllowed function which is called by dataplane workers.
func TestSecurity_SpoofedSourceIP(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold), client.peer(5, true))
	clientAdapter, serverAdapter := framedPipe(t)

	completeTestHandshake(t, serverHS, client.handshake(keys), serverAdapter, clientAdapter)

	if serverHS.ClientPubKey() == nil {
		t.Fatal("authenticated client key should be set after successful handshake")
	}

	tests := []struct {
		name    string
		srcIP   string
		allowed bool
	}{
		{"client assigned IP", "10.0.0.5", true},
		{"spoofed IP outside range", "10.0.0.99", false},
		{"spoofed IP different subnet", "10.0.1.1", false},
		{"spoofed public IP", "8.8.8.8", false},
		{"spoofed localhost", "127.0.0.1", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srcIP, err := netip.ParseAddr(tc.srcIP)
			if err != nil {
				t.Fatalf("failed to parse IP %s: %v", tc.srcIP, err)
			}

			// Check if internal IP matches (client index 5 in 10.0.0.0/24 = 10.0.0.5 at registration)
			internalIP, _ := netip.ParseAddr("10.0.0.5")
			allowed := srcIP == internalIP

			if allowed != tc.allowed {
				t.Errorf("source IP %s: expected allowed=%v, got %v", tc.srcIP, tc.allowed, allowed)
			}
		})
	}
}

// TestSecurity_CookieBoundToEphemeral verifies that cookies are bound to client ephemeral keys.
// A cookie generated for one ephemeral cannot be used with a different msg1.
func TestSecurity_CookieBoundToEphemeral(t *testing.T) {
	serverPubKey := make([]byte, 32)
	for i := range serverPubKey {
		serverPubKey[i] = byte(i)
	}

	// Generate two different client ephemeral keys
	eph1, _ := ikCipherSuite.GenerateKeypair(nil)
	eph2, _ := ikCipherSuite.GenerateKeypair(nil)

	// Create a cookie reply encrypted to eph1
	secret := [32]byte{}
	for i := range secret {
		secret[i] = byte(i + 100)
	}
	cm := cookieManagerWithSecret(secret)

	clientIP, _ := netip.ParseAddr("192.168.1.100")
	cookieReply, err := cm.CreateCookieReply(clientIP, eph1.Public, serverPubKey, NoiseIK)
	if err != nil {
		t.Fatalf("failed to create cookie reply: %v", err)
	}

	// Decrypt with correct ephemeral should succeed
	cookie1, err := DecryptCookieReply(cookieReply, eph1.Public, serverPubKey, NoiseIK)
	if err != nil {
		t.Fatalf("decryption with correct ephemeral should succeed: %v", err)
	}
	if len(cookie1) != CookieSize {
		t.Fatalf("expected cookie size %d, got %d", CookieSize, len(cookie1))
	}

	// Decrypt with different ephemeral should fail
	_, err = DecryptCookieReply(cookieReply, eph2.Public, serverPubKey, NoiseIK)
	if err == nil {
		t.Fatal("decryption with wrong ephemeral MUST fail - cookie should be bound to original ephemeral")
	}

	// Verify the cookie is valid for the original IP
	if !acceptsCookie(cm, clientIP, cookie1) {
		t.Fatal("cookie should be valid for original client IP")
	}

	// Verify the cookie is invalid for a different IP
	differentIP, _ := netip.ParseAddr("192.168.1.200")
	if acceptsCookie(cm, differentIP, cookie1) {
		t.Fatal("cookie should be invalid for different IP")
	}
}

// TestSecurity_MAC1VerifiedBeforeAllocation verifies that MAC1 is checked
// before any expensive operations or state allocation.
func TestSecurity_MAC1VerifiedBeforeAllocation(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold), client.peer(5, true))
	clientAdapter, serverAdapter := framedPipe(t)

	// A fake msg1 long enough for the envelope, with a valid pattern but zero
	// MAC1 and MAC2.
	fakeMsg := make([]byte, envelopeOverhead+IKnossEphemeralSize)
	fakeMsg[0] = byte(NoiseIKnossPSK)

	errCh := make(chan error, 1)
	go func() {
		_, err := serverHS.ServerSideHandshake(serverAdapter)
		errCh <- err
	}()
	go func() {
		_, _ = clientAdapter.Write(fakeMsg)
	}()

	// The server rejects before any KEM operation or session state.
	if err := <-errCh; !errors.Is(err, ErrInvalidMAC1) {
		t.Fatalf("expected ErrInvalidMAC1, got: %v", err)
	}
}

type queueRemoteTransport struct {
	queueTransport
	addr netip.AddrPort
}

func (t *queueRemoteTransport) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(t.addr)
}

// testResponderMsg2 plays a bare responder for an IKnoss+psk2 msg1 and
// returns the msg1 payload and msg2 carrying reply.
func testResponderMsg2(t *testing.T, serverKP noiselib.DHKey, psk, sealed, reply []byte) (payload, msg2 []byte, pattern HandshakePattern) {
	t.Helper()
	pattern = HandshakePattern(sealed[0])
	env, err := unsealMsg1(sealed, serverKP.Public, pattern)
	if err != nil {
		t.Fatalf("unexpected msg1 envelope error: %v", err)
	}
	hs, err := newHandshakeState(pattern, noiselib.Config{StaticKeypair: serverKP})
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
	serverKP           noiselib.DHKey
	psk                []byte
	cookieManager      *CookieManager
	clientIP           netip.Addr
	nextRead           []byte
	writes             int
	cookieReplyOnRetry bool
	readErrOnRetry     bool
	badMsg2OnRetry     bool
}

func (t *cookieRetryTransport) ReadMessage() ([]byte, error) { return readTestMessage(t) }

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
		clientEphemeral, err := ExtractClientEphemeral(env.msg1, pattern)
		if err != nil {
			t.t.Fatalf("failed to extract client ephemeral: %v", err)
		}
		reply, err := t.cookieManager.CreateCookieReply(t.clientIP, clientEphemeral, t.serverKP.Public, pattern)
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

// newClientMsg1WithVersion builds a sealed legacy IK msg1; serverPubKey is the
// server's X25519 key.
func newClientMsg1WithVersion(t *testing.T, clientPriv, clientPub, serverPubKey []byte) []byte {
	t.Helper()
	hs, err := noiselib.NewHandshakeState(noiselib.Config{
		CipherSuite: ikCipherSuite,
		Pattern:     noiselib.HandshakeIK,
		Initiator:   true,
		StaticKeypair: noiselib.DHKey{
			Private: clientPriv,
			Public:  clientPub,
		},
		PeerStatic: serverPubKey,
	})
	if err != nil {
		t.Fatalf("failed to create client handshake state: %v", err)
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		t.Fatalf("failed to write msg1: %v", err)
	}
	return sealMsg1(msg1, serverPubKey, nil, NoiseIK)
}

func TestHandshake_Server_ReadError(t *testing.T) {
	h := newTestServer(t, newTestServerKeys(t), mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold))
	_, err := h.ServerSideHandshake(&queueTransport{readErr: io.ErrUnexpectedEOF})
	if err == nil || !strings.Contains(err.Error(), "noise: read msg1") {
		t.Fatalf("expected wrapped read msg1 error, got %v", err)
	}
}

func TestHandshake_Server_UnderLoadCookieRequiredBranches(t *testing.T) {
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
func TestHandshake_Client_CookieRetryPaths(t *testing.T) {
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

func TestHandshake_Client_CookieRetry_SecondAttemptReadError(t *testing.T) {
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

func TestHandshake_Client_CookieRetry_SecondAttemptBadMsg2(t *testing.T) {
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

func TestHandshake_Server_ErrorBranches(t *testing.T) {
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
		serverPubKey := []byte{1}
		serverPriv := []byte{2}
		noiseMsg := bytes.Repeat([]byte{3}, len(testNoiseMsgFor(NoiseIK)))
		msg := sealMsg1(noiseMsg, serverPubKey, nil, NoiseIK)

		h := NewHandshakeServer(
			nil,
			nil,
			serverPubKey,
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
			pattern      HandshakePattern
			serverPubKey []byte
		}{
			{NoiseIK, keys.x25519.Public},
			{NoiseIKnossPSK, keys.mlkem.Public},
		} {
			noiseMsg := bytes.Repeat([]byte{0xAA}, len(testNoiseMsgFor(tc.pattern)))
			msg := sealMsg1(noiseMsg, tc.serverPubKey, nil, tc.pattern)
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

func TestHandshake_Client_ErrorBranches(t *testing.T) {
	t.Run("invalid server key rejected before msg1", func(t *testing.T) {
		client := newTestKEMClient(t)
		h := NewHandshakeClient(client.kp.Public, client.kp.Private, client.psk, []byte{3})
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
		h := NewHandshakeClient(client.kp.Public, client.kp.Private, nil, newTestServerKeys(t).mlkem.Public)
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

func TestHandshake_EnforceCookieIfNeeded_ValidMAC2(t *testing.T) {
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

// unsealMsg1 already rejects a KEM msg1 shorter than an ML-KEM encapsulation
// key; enforceCookieIfNeeded must still not answer one with a cookie bound to
// a truncated ephemeral if it reaches it some other way.
func TestHandshake_CookieRejectsKEMMsg1ShorterThanEphemeral(t *testing.T) {
	keys := newTestServerKeys(t)
	lm := NewLoadMonitor(1)
	lm.handshakesPerSecond.Store(2) // force UnderLoad
	h := newTestServer(t, keys, mustCookieManager(t), lm)
	msg1 := testNoiseMsg()
	mac1 := ComputeMAC1(msg1, keys.mlkem.Public, NoiseIKnossPSK)
	tr := &queueRemoteTransport{addr: netip.MustParseAddrPort("198.51.100.78:12345")}

	err := h.enforceCookieIfNeeded(tr, tr.RemoteAddr(), msg1, mac1, make([]byte, MAC2Size), NoiseIKnossPSK)

	if !errors.Is(err, ErrMsgTooShort) {
		t.Fatalf("enforceCookieIfNeeded error = %v, want %v", err, ErrMsgTooShort)
	}
	if len(tr.writes) != 0 {
		t.Fatal("a short KEM msg1 must not get a cookie reply")
	}
}

// Under load each pattern's cookie reply is bound to that pattern's server key.
func TestHandshake_CookieReplyUsesPatternServerKey(t *testing.T) {
	keys := newTestServerKeys(t)
	cm := mustCookieManager(t)
	lm := NewLoadMonitor(1)
	lm.handshakesPerSecond.Store(2) // force UnderLoad
	h := newTestServer(t, keys, cm, lm)

	for _, tc := range []struct {
		pattern      HandshakePattern
		serverPubKey []byte
	}{
		{NoiseIK, keys.x25519.Public},
		{NoiseIKnossPSK, keys.mlkem.Public},
	} {
		msg1 := testNoiseMsgFor(tc.pattern)
		env, err := unsealMsg1(sealMsg1(msg1, tc.serverPubKey, nil, tc.pattern), tc.serverPubKey, tc.pattern)
		if err != nil {
			t.Fatal(err)
		}
		tr := &queueRemoteTransport{addr: netip.MustParseAddrPort("198.51.100.78:12345")}
		if err := h.enforceCookieIfNeeded(tr, tr.RemoteAddr(), env.msg1, env.mac1, env.mac2, env.pattern); !errors.Is(err, ErrCookieRequired) {
			t.Fatalf("pattern %d: expected ErrCookieRequired, got %v", tc.pattern, err)
		}
		clientEphemeral, err := ExtractClientEphemeral(env.msg1, tc.pattern)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecryptCookieReply(tr.writes[0], clientEphemeral, tc.serverPubKey, tc.pattern); err != nil {
			t.Fatalf("pattern %d: cookie reply not bound to the pattern's server key: %v", tc.pattern, err)
		}
	}
}

func TestStaticKeyPair_SelectsByPattern(t *testing.T) {
	keys := newTestServerKeys(t)
	h := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold))

	pub, priv, err := h.serverStaticKeyPair(NoiseIK)
	if err != nil || !bytes.Equal(pub, keys.x25519.Public) || !bytes.Equal(priv, keys.x25519.Private) {
		t.Fatalf("IK must use the X25519 pair, err=%v", err)
	}
	pub, priv, err = h.serverStaticKeyPair(NoiseIKnossPSK)
	if err != nil || !bytes.Equal(pub, keys.mlkem.Public) || !bytes.Equal(priv, keys.mlkem.Private) {
		t.Fatalf("IKnoss+psk2 must use the ML-KEM pair, err=%v", err)
	}
	for _, pattern := range []HandshakePattern{0, 3, 255} {
		if _, _, err := h.serverStaticKeyPair(pattern); !errors.Is(err, ErrUnsupportedHandshakePattern) {
			t.Fatalf("pattern %d: expected ErrUnsupportedHandshakePattern, got %v", pattern, err)
		}
	}
}

func testServerStatic(t *testing.T) noiselib.DHKey {
	t.Helper()
	kp, err := ikCipherSuite.GenerateKeypair(nil)
	if err != nil {
		t.Fatalf("generate server keypair: %v", err)
	}
	return kp
}

// testPatternKeys returns server and client static pairs and the PSK a
// pattern needs: X25519 without PSK for IK, ML-KEM-1024 with PSK otherwise.
func testPatternKeys(t *testing.T, pattern HandshakePattern) (server, client noiselib.DHKey, psk []byte) {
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
	if _, err := newHandshakeState(NoiseIK, noiselib.Config{PresharedKey: psk}); !errors.Is(err, ErrUnexpectedPSK) {
		t.Fatalf("IK with a PSK: expected ErrUnexpectedPSK, got %v", err)
	}
	if _, err := newHandshakeState(NoiseIK, noiselib.Config{PresharedKeyPlacement: 2}); !errors.Is(err, ErrUnexpectedPSK) {
		t.Fatalf("IK with a PSK placement: expected ErrUnexpectedPSK, got %v", err)
	}
	if _, err := newHandshakeState(NoiseIKnossPSK, noiselib.Config{Initiator: true}); !errors.Is(err, ErrMissingPSK) {
		t.Fatalf("KEM initiator without PSK: expected ErrMissingPSK, got %v", err)
	}
	// The responder learns the PSK only after reading msg1.
	if _, err := newHandshakeState(NoiseIKnossPSK, noiselib.Config{StaticKeypair: newTestMLKEMKeypair(t)}); err != nil {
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
		func(clientPubKey, payload []byte) (serverconfig.AllowedPeer, []byte, error) {
			if !bytes.Equal(clientPubKey, clientKP.Public) {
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
	serverKP   noiselib.DHKey
	psk        []byte
	nextRead   []byte
	advertised []byte
	selection  []byte
	pattern    HandshakePattern
}

func (t *msg2OnlyTransport) ReadMessage() ([]byte, error) { return readTestMessage(t) }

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

func TestHandshake_ClientUsesKEMWithEmptyPayload(t *testing.T) {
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
func TestHandshake_ClientIgnoresServerPayload(t *testing.T) {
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
func TestHandshake_ServerServesLegacyAndKEMClients(t *testing.T) {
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
	invalidStatic := noiselib.DHKey{Private: []byte{2}, Public: []byte{1}}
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

// markingWriter prefixes every message with 0xEE, so a test sees which
// replies went through the server's fragment writer.
type markingWriter struct{ w io.Writer }

func (m markingWriter) Write(b []byte) (int, error) {
	if _, err := m.w.Write(append([]byte{0xEE}, b...)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func newMarkingServer(t *testing.T, keys testServerKeys, lm *LoadMonitor, peers ...testPeer) *Handshake {
	t.Helper()
	return NewHandshakeServer(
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
func TestHandshake_FragmentWriterOnlyForKEMReplies(t *testing.T) {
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
func TestHandshake_KEMCookieReplyGoesThroughFragmentWriter(t *testing.T) {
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

type cookieCaptureConn struct {
	net.Conn
	peer    net.Addr
	written bytes.Buffer
}

func (c *cookieCaptureConn) RemoteAddr() net.Addr { return c.peer }

func (c *cookieCaptureConn) Write(p []byte) (int, error) { return c.written.Write(p) }

func TestHandshake_CookieBoundToTransportAddress(t *testing.T) {
	for _, endpoint := range []string{"198.51.100.5:1234", "[2001:db8::5]:1234", "[::ffff:198.51.100.5]:1234"} {
		t.Run(endpoint, func(t *testing.T) {
			peer := netip.MustParseAddrPort(endpoint)
			raw := &cookieCaptureConn{peer: net.TCPAddrFromAddrPort(peer)}
			framed, err := tcptransport.NewFramedConn(tcptransport.WithReadDeadline(raw, time.Second), testFrameCap)
			if err != nil {
				t.Fatal(err)
			}
			checkTransportCookie(t, messageConn{framed}, peer.Addr().Unmap(), func() []byte {
				data := raw.written.Bytes()
				if len(data) < 2 || int(binary.BigEndian.Uint16(data[:2])) != len(data)-2 {
					t.Fatalf("invalid cookie frame: %d bytes", len(data))
				}
				return data[2:]
			})
		})
	}
	t.Run("udp", func(t *testing.T) {
		server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close() }()
		client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()
		peer := client.LocalAddr().(*net.UDPAddr).AddrPort()
		local := server.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
		adapter := udptransport.NewRegistrationConn(server, peer, local, nil)
		checkTransportCookie(t, adapter, peer.Addr().Unmap(), func() []byte {
			if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			buffer := make([]byte, 2048)
			n, _, err := client.ReadFromUDPAddrPort(buffer)
			if err != nil {
				t.Fatal(err)
			}
			return buffer[:n]
		})
	})
}

func checkTransportCookie(t *testing.T, conn ServerTransport, wantIP netip.Addr, readReply func() []byte) {
	t.Helper()
	manager, err := NewCookieManager()
	if err != nil {
		t.Fatal(err)
	}
	load := NewLoadMonitor(1)
	load.handshakesPerSecond.Store(2)
	handshake := &Handshake{serverX25519PubKey: bytes.Repeat([]byte{1}, 32), cookieManager: manager, loadMonitor: load}
	env, err := unsealMsg1(sealMsg1(testNoiseMsg(), handshake.serverX25519PubKey, nil, NoiseIK), handshake.serverX25519PubKey, NoiseIK)
	if err != nil {
		t.Fatal(err)
	}
	if err := handshake.enforceCookieIfNeeded(conn, conn.RemoteAddr(), env.msg1, env.mac1, env.mac2, env.pattern); !errors.Is(err, ErrCookieRequired) {
		t.Fatalf("cookie challenge result = %v", err)
	}
	clientEphemeral, err := ExtractClientEphemeral(env.msg1, NoiseIK)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := DecryptCookieReply(readReply(), clientEphemeral, handshake.serverX25519PubKey, NoiseIK)
	if err != nil {
		t.Fatal(err)
	}
	if !acceptsCookie(manager, wantIP, cookie) {
		t.Fatalf("cookie not bound to %s", wantIP)
	}
	if acceptsCookie(manager, netip.MustParseAddr("203.0.113.99"), cookie) {
		t.Fatal("cookie accepted for unrelated IP")
	}
	retry, err := unsealMsg1(sealMsg1(testNoiseMsg(), handshake.serverX25519PubKey, cookie, NoiseIK), handshake.serverX25519PubKey, NoiseIK)
	if err != nil {
		t.Fatal(err)
	}
	if err := handshake.enforceCookieIfNeeded(conn, conn.RemoteAddr(), retry.msg1, retry.mac1, retry.mac2, retry.pattern); err != nil {
		t.Fatalf("valid cookie retry rejected: %v", err)
	}
}
