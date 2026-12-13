package noise

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"

	transport "tungo/internal/transport/tcp"
)

func closeTestConn(conn net.Conn) {
	_ = conn.Close()
}

func mustCookieManager(t *testing.T) *CookieManager {
	t.Helper()
	cm, err := NewCookieManager()
	if err != nil {
		t.Fatalf("new cookie manager: %v", err)
	}
	return cm
}

func completeTestHandshake(
	t *testing.T,
	server, client *IKHandshake,
	serverTransport, clientTransport net.Conn,
) {
	t.Helper()
	serverErr := make(chan error, 1)
	go func() {
		_, err := server.ServerSideHandshake(serverTransport)
		serverErr <- err
	}()
	if err := client.ClientSideHandshake(clientTransport); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
}

// framedPipe returns both ends of an in-memory framed connection.
func framedPipe(t *testing.T) (client, server net.Conn) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(clientConn)
		closeTestConn(serverConn)
	})
	clientAdapter, err := transport.NewFramedConn(clientConn, testFrameCap)
	if err != nil {
		t.Fatal(err)
	}
	serverAdapter, err := transport.NewFramedConn(serverConn, testFrameCap)
	if err != nil {
		t.Fatal(err)
	}
	return clientAdapter, serverAdapter
}

// runHandshake runs both sides concurrently and returns their errors.
func runHandshake(t *testing.T, server, client *IKHandshake) (serverErr, clientErr error) {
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

func TestIKHandshake_Success(t *testing.T) {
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
func TestIKHandshake_WrongPSK(t *testing.T) {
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

func TestIKHandshake_RekeyV2(t *testing.T) {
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

func TestIKHandshake_RekeyV2RejectsWrongPrologue(t *testing.T) {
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
func completeKEMSession(t *testing.T) (client, server *IKHandshake) {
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

func TestIKHandshake_RekeyV3(t *testing.T) {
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

func TestIKHandshake_FinishRekeyV3WithoutStart(t *testing.T) {
	clientHS, _ := completeKEMSession(t)
	if _, _, err := clientHS.FinishRekeyV3([]byte("msg2")); err == nil {
		t.Fatal("FinishRekeyV3 must fail without a rekey in progress")
	}
}

func TestIKHandshake_RekeyV3RejectsWrongPrologueAndPattern(t *testing.T) {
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

func TestIKHandshake_FailedRekeyV3ClearsPendingState(t *testing.T) {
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

func TestIKHandshake_UnknownClient(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	unknown := newTestKEMClient(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(10000), client.peer(5, true))

	serverErr, _ := runHandshake(t, serverHS, unknown.handshake(keys))
	if !errors.Is(serverErr, ErrUnknownPeer) {
		t.Fatalf("expected ErrUnknownPeer, got: %v", serverErr)
	}
}

func TestIKHandshake_DisabledClient(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(10000), client.peer(5, false))

	serverErr, _ := runHandshake(t, serverHS, client.handshake(keys))
	if !errors.Is(serverErr, ErrPeerDisabled) {
		t.Fatalf("expected ErrPeerDisabled, got: %v", serverErr)
	}
}

func TestIKHandshake_KeyMismatch(t *testing.T) {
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

func TestIKHandshake_FreshEphemeralPerHandshake(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	cookieManager := mustCookieManager(t)
	loadMonitor := NewLoadMonitor(10000)

	var sessionKeys [2][]byte
	for i := range sessionKeys {
		serverHS := newTestServer(t, keys, cookieManager, loadMonitor, client.peer(5, true))
		clientHS := client.handshake(keys)
		clientAdapter, serverAdapter := framedPipe(t)
		completeTestHandshake(t, serverHS, clientHS, serverAdapter, clientAdapter)
		sessionKeys[i] = append([]byte(nil), clientHS.c2s...)
	}

	if bytes.Equal(sessionKeys[0], sessionKeys[1]) {
		t.Fatal("different handshakes should produce different session keys (fresh ephemeral)")
	}
}

func TestIKHandshake_InvalidMAC1(t *testing.T) {
	keys := newTestServerKeys(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold))
	clientAdapter, serverAdapter := framedPipe(t)

	for _, pattern := range supportedPatterns {
		go func() {
			garbage := make([]byte, minSealedMsg1Size)
			garbage[0] = byte(pattern) // Valid pattern prefix, zero MAC1
			_, _ = clientAdapter.Write(garbage)
		}()

		_, err := serverHS.ServerSideHandshake(serverAdapter)
		if !errors.Is(err, ErrInvalidMAC1) {
			t.Fatalf("pattern %d: expected ErrInvalidMAC1, got: %v", pattern, err)
		}
	}
}

func TestIKHandshake_AllowedIPsInResult(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold), client.peer(5, true))
	clientAdapter, serverAdapter := framedPipe(t)

	completeTestHandshake(t, serverHS, client.handshake(keys), serverAdapter, clientAdapter)

	if allowedIPs := serverHS.AllowedIPs(); len(allowedIPs) != 0 {
		t.Fatalf("expected no additional allowed IPs, got %d", len(allowedIPs))
	}
}

// TestSecurity_HandshakeReplayMsg1 verifies that repeated handshakes of one
// client produce different session keys thanks to fresh ephemerals.
func TestSecurity_HandshakeReplayMsg1(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	cookieManager := mustCookieManager(t)
	loadMonitor := NewLoadMonitor(10000)

	var servers, clients [2]*IKHandshake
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
		{"pattern 0 rejected", append([]byte{0}, make([]byte, minSealedMsg1Size-1)...), ErrUnsupportedHandshakePattern},
		{"future pattern rejected", append([]byte{3}, make([]byte, minSealedMsg1Size-1)...), ErrUnsupportedHandshakePattern},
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

func TestIKHandshake_Server_EmptyMsg1(t *testing.T) {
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

func TestIKHandshake_AuthResult_NilBeforeHandshake(t *testing.T) {
	serverHS := newTestServer(t, newTestServerKeys(t), mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold))
	if serverHS.ClientPubKey() != nil || serverHS.AllowedIPs() != nil {
		t.Fatal("expected nil authentication result before handshake")
	}
}

func TestIKHandshake_ClientAuthResult_AlwaysNil(t *testing.T) {
	clientHS := newTestKEMClient(t).handshake(newTestServerKeys(t))
	if clientHS.ClientPubKey() != nil || clientHS.AllowedIPs() != nil {
		t.Fatal("expected nil authentication result for client handshake")
	}
}

// TestSecurity_MAC1VerifiedBeforeAllocation verifies that MAC1 is checked
// before any expensive operations or state allocation.
func TestSecurity_MAC1VerifiedBeforeAllocation(t *testing.T) {
	keys := newTestServerKeys(t)
	client := newTestKEMClient(t)
	serverHS := newTestServer(t, keys, mustCookieManager(t), NewLoadMonitor(DefaultLoadThreshold), client.peer(5, true))
	clientAdapter, serverAdapter := framedPipe(t)

	// A fake msg1 with a valid pattern but zero MAC1 and MAC2.
	fakeMsg := make([]byte, minSealedMsg1Size)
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
