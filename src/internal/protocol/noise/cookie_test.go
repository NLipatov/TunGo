package noise

import (
	"bytes"
	"net/netip"
	"testing"
)

func cookieManagerWithSecret(secret [32]byte) *CookieManager {
	return &CookieManager{secret: secret}
}

// acceptsCookie reports whether the server accepts a msg1 whose MAC2 is keyed
// with cookie. The cookie itself never travels to the server, only MAC2.
func acceptsCookie(cm *CookieManager, clientIP netip.Addr, cookie []byte) bool {
	msg1 := testNoiseMsg()
	mac1 := ComputeMAC1(msg1, testServerPubKey(1), NoiseIK)
	mac2 := ComputeMAC2(msg1, mac1, cookie, NoiseIK)
	return cm.VerifyMAC2ForClient(msg1, mac1, mac2, clientIP, NoiseIK)
}

func TestCookie_ValueComputation(t *testing.T) {
	var secret [32]byte
	secret[0] = 1
	cm := cookieManagerWithSecret(secret)

	clientIP := netip.MustParseAddr("192.168.1.100")
	cookie := cm.ComputeCookieValue(clientIP)

	if len(cookie) != CookieSize {
		t.Fatalf("cookie should be %d bytes, got %d", CookieSize, len(cookie))
	}

	// Deterministic within same time bucket
	cookie2 := cm.ComputeCookieValue(clientIP)
	if !bytes.Equal(cookie, cookie2) {
		t.Fatal("cookie should be deterministic within same time bucket")
	}

	// Different IP produces different cookie
	differentIP := netip.MustParseAddr("192.168.1.101")
	cookieDifferent := cm.ComputeCookieValue(differentIP)
	if bytes.Equal(cookie, cookieDifferent) {
		t.Fatal("different IPs should produce different cookies")
	}
}

func TestCookie_EncryptionDecryption(t *testing.T) {
	cm, err := NewCookieManager()
	if err != nil {
		t.Fatalf("failed to create cookie manager: %v", err)
	}

	clientIP := netip.MustParseAddr("10.0.0.5")
	clientEphemeral := make([]byte, IKEphemeralSize)
	for i := range clientEphemeral {
		clientEphemeral[i] = byte(i)
	}
	serverPubKey := make([]byte, 32)
	serverPubKey[0] = 1

	reply, err := cm.CreateCookieReply(clientIP, clientEphemeral, serverPubKey, NoiseIK)
	if err != nil {
		t.Fatalf("failed to create cookie reply: %v", err)
	}

	if len(reply) != CookieReplySize {
		t.Fatalf("cookie reply should be %d bytes, got %d", CookieReplySize, len(reply))
	}

	// Decrypt
	decrypted, err := DecryptCookieReply(reply, clientEphemeral, serverPubKey, NoiseIK)
	if err != nil {
		t.Fatalf("failed to decrypt cookie reply: %v", err)
	}

	// Should match computed cookie value
	expected := cm.ComputeCookieValue(clientIP)
	if !bytes.Equal(decrypted, expected) {
		t.Fatal("decrypted cookie should match computed value")
	}
}

func TestCookie_BoundToClientEphemeral(t *testing.T) {
	cm, err := NewCookieManager()
	if err != nil {
		t.Fatalf("failed to create cookie manager: %v", err)
	}

	clientIP := netip.MustParseAddr("10.0.0.5")
	serverPubKey := make([]byte, 32)

	ephemeral1 := make([]byte, IKEphemeralSize)
	ephemeral1[0] = 1

	ephemeral2 := make([]byte, IKEphemeralSize)
	ephemeral2[0] = 2

	reply, err := cm.CreateCookieReply(clientIP, ephemeral1, serverPubKey, NoiseIK)
	if err != nil {
		t.Fatalf("failed to create cookie reply: %v", err)
	}

	// Decrypting with wrong ephemeral should fail
	_, err = DecryptCookieReply(reply, ephemeral2, serverPubKey, NoiseIK)
	if err == nil {
		t.Fatal("decryption should fail with different ephemeral")
	}
}

func TestCookie_Expiry_CurrentBucket(t *testing.T) {
	var secret [32]byte
	secret[0] = 1
	cm := cookieManagerWithSecret(secret)

	clientIP := netip.MustParseAddr("10.0.0.5")
	cookie := cm.ComputeCookieValue(clientIP)

	if !acceptsCookie(cm, clientIP, cookie) {
		t.Fatal("cookie should be valid in current bucket")
	}
}

func TestCookie_Expiry_PreviousBucket(t *testing.T) {
	var secret [32]byte
	secret[0] = 1
	cm := cookieManagerWithSecret(secret)
	clientIP := netip.MustParseAddr("10.0.0.5")

	// The check reads the current bucket again; if the window rolls over in
	// between, the cookie is two buckets old and correctly rejected, so retry.
	for {
		bucket := currentCookieBucket()
		cookie := computeCookieValue(secret, clientIP, bucket-1)
		accepted := acceptsCookie(cm, clientIP, cookie)
		if currentCookieBucket() != bucket {
			continue
		}
		if !accepted {
			t.Fatal("cookie should be valid in previous bucket (transition period)")
		}
		return
	}
}

func TestCookie_Expiry_TooOld(t *testing.T) {
	var secret [32]byte
	secret[0] = 1
	cm := cookieManagerWithSecret(secret)
	clientIP := netip.MustParseAddr("10.0.0.5")

	cookie := computeCookieValue(secret, clientIP, currentCookieBucket()-2)
	if acceptsCookie(cm, clientIP, cookie) {
		t.Fatal("cookie should be invalid when too old")
	}
}

func TestCookieReply_KeySeparatedByPattern(t *testing.T) {
	cm, err := NewCookieManager()
	if err != nil {
		t.Fatal(err)
	}
	clientIP := netip.MustParseAddr("10.0.0.5")
	clientEphemeral := make([]byte, IKEphemeralSize)
	serverPubKey := testServerPubKey(1)

	reply, err := cm.CreateCookieReply(clientIP, clientEphemeral, serverPubKey, NoiseIK)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptCookieReply(reply, clientEphemeral, serverPubKey, NoiseIKnossPSK); err == nil {
		t.Fatal("an IK cookie reply must not decrypt as IKnoss+psk2")
	}
}

func TestCookie_SecretRotation(t *testing.T) {
	cm, err := NewCookieManager()
	if err != nil {
		t.Fatalf("failed to create cookie manager: %v", err)
	}

	clientIP := netip.MustParseAddr("10.0.0.5")
	cookie1 := cm.ComputeCookieValue(clientIP)

	// Rotate secret
	if err := cm.RotateSecret(); err != nil {
		t.Fatalf("failed to rotate secret: %v", err)
	}

	cookie2 := cm.ComputeCookieValue(clientIP)

	if bytes.Equal(cookie1, cookie2) {
		t.Fatal("cookies should differ after secret rotation")
	}

	// Old cookie should not validate with new secret
	if acceptsCookie(cm, clientIP, cookie1) {
		t.Fatal("old cookie should not validate after secret rotation")
	}
}

func TestCookie_ReplayWithDifferentEphemeral(t *testing.T) {
	cm, err := NewCookieManager()
	if err != nil {
		t.Fatalf("failed to create cookie manager: %v", err)
	}

	clientIP := netip.MustParseAddr("10.0.0.5")
	serverPubKey := make([]byte, 32)

	// Original ephemeral
	ephemeral1 := make([]byte, IKEphemeralSize)
	ephemeral1[0] = 1

	// Create cookie reply bound to original ephemeral
	reply, err := cm.CreateCookieReply(clientIP, ephemeral1, serverPubKey, NoiseIK)
	if err != nil {
		t.Fatalf("failed to create cookie reply: %v", err)
	}

	// Attacker tries to use cookie with their own ephemeral
	attackerEphemeral := make([]byte, IKEphemeralSize)
	attackerEphemeral[0] = 99

	_, err = DecryptCookieReply(reply, attackerEphemeral, serverPubKey, NoiseIK)
	if err == nil {
		t.Fatal("decryption should fail when ephemeral doesn't match")
	}
}

func TestIsCookieReply(t *testing.T) {
	// Correct size
	reply := make([]byte, CookieReplySize)
	if !IsCookieReply(reply) {
		t.Fatal("should identify cookie reply by size")
	}

	// Wrong size
	wrongSize := make([]byte, CookieReplySize+1)
	if IsCookieReply(wrongSize) {
		t.Fatal("should reject wrong size as cookie reply")
	}

	// Too short
	tooShort := make([]byte, CookieReplySize-1)
	if IsCookieReply(tooShort) {
		t.Fatal("should reject too short as cookie reply")
	}
}

func TestDecryptCookieReply_InvalidFormat(t *testing.T) {
	clientEphemeral := make([]byte, IKEphemeralSize)
	serverPubKey := make([]byte, 32)

	// Too short
	tooShort := make([]byte, CookieNonceSize)
	_, err := DecryptCookieReply(tooShort, clientEphemeral, serverPubKey, NoiseIK)
	if err == nil {
		t.Fatal("should fail for too short reply")
	}

	// Corrupted ciphertext
	corrupted := make([]byte, CookieReplySize)
	_, err = DecryptCookieReply(corrupted, clientEphemeral, serverPubKey, NoiseIK)
	if err == nil {
		t.Fatal("should fail for corrupted ciphertext")
	}
}

func TestDecryptCookieReply_ExactMinSize(t *testing.T) {
	clientEphemeral := make([]byte, IKEphemeralSize)
	serverPubKey := make([]byte, 32)

	// Exactly nonce size + overhead: too short for any plaintext content
	minInvalid := make([]byte, CookieNonceSize+16) // nonce + tag but no ciphertext content
	_, err := DecryptCookieReply(minInvalid, clientEphemeral, serverPubKey, NoiseIK)
	if err == nil {
		t.Fatal("should fail for minimum-size invalid reply")
	}
}

func TestCookie_WrongIP_Fails(t *testing.T) {
	var secret [32]byte
	secret[0] = 1
	cm := cookieManagerWithSecret(secret)

	clientIP := netip.MustParseAddr("10.0.0.1")
	wrongIP := netip.MustParseAddr("10.0.0.2")
	cookie := cm.ComputeCookieValue(clientIP)

	if acceptsCookie(cm, wrongIP, cookie) {
		t.Fatal("cookie should not validate for different IP")
	}
}

func TestCookie_GarbageCookie_Fails(t *testing.T) {
	var secret [32]byte
	secret[0] = 1
	cm := cookieManagerWithSecret(secret)

	clientIP := netip.MustParseAddr("10.0.0.1")
	garbage := make([]byte, CookieSize)
	garbage[0] = 0xff

	if acceptsCookie(cm, clientIP, garbage) {
		t.Fatal("garbage cookie should not validate")
	}
}

func TestCookie_IsCookieReply_Empty(t *testing.T) {
	if IsCookieReply(nil) {
		t.Fatal("nil should not be cookie reply")
	}
	if IsCookieReply([]byte{}) {
		t.Fatal("empty slice should not be cookie reply")
	}
}

func TestCookie_IPv6Client(t *testing.T) {
	cm, err := NewCookieManager()
	if err != nil {
		t.Fatalf("failed to create cookie manager: %v", err)
	}

	clientIP := netip.MustParseAddr("2001:db8::1")
	cookie := cm.ComputeCookieValue(clientIP)
	if len(cookie) != CookieSize {
		t.Fatalf("expected %d bytes, got %d", CookieSize, len(cookie))
	}
	if !acceptsCookie(cm, clientIP, cookie) {
		t.Fatal("cookie should validate for IPv6 client")
	}
}

func TestCookie_IPv6MappedIPv4(t *testing.T) {
	var secret [32]byte
	secret[0] = 1
	cm := cookieManagerWithSecret(secret)

	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	native := netip.MustParseAddr("192.0.2.1")

	cookieMapped := cm.ComputeCookieValue(mapped)
	cookieNative := cm.ComputeCookieValue(native)

	// As16() returns the same 16-byte representation for both,
	// so cookies should be identical.
	if !bytes.Equal(cookieMapped, cookieNative) {
		t.Fatal("IPv6-mapped-IPv4 and native IPv4 should produce the same cookie")
	}
}

func TestCookie_DifferentSecrets_ProduceDifferentCookies(t *testing.T) {
	var s1, s2 [32]byte
	s1[0] = 1
	s2[0] = 2
	cm1 := cookieManagerWithSecret(s1)
	cm2 := cookieManagerWithSecret(s2)

	ip := netip.MustParseAddr("10.0.0.1")
	c1 := cm1.ComputeCookieValue(ip)
	c2 := cm2.ComputeCookieValue(ip)

	if bytes.Equal(c1, c2) {
		t.Fatal("different secrets should produce different cookies")
	}
}

func TestCookie_CreateAndValidateRoundTrip(t *testing.T) {
	cm, err := NewCookieManager()
	if err != nil {
		t.Fatalf("failed to create cookie manager: %v", err)
	}

	clientIP := netip.MustParseAddr("10.0.0.5")
	eph := make([]byte, IKEphemeralSize)
	eph[0] = 42
	pub := make([]byte, 32)
	pub[0] = 7

	reply, err := cm.CreateCookieReply(clientIP, eph, pub, NoiseIK)
	if err != nil {
		t.Fatalf("create cookie reply: %v", err)
	}

	cookie, err := DecryptCookieReply(reply, eph, pub, NoiseIK)
	if err != nil {
		t.Fatalf("decrypt cookie reply: %v", err)
	}

	if !acceptsCookie(cm, clientIP, cookie) {
		t.Fatal("decrypted cookie should validate")
	}
}

func TestDecryptCookieReply_WrongServerPubKey(t *testing.T) {
	cm, err := NewCookieManager()
	if err != nil {
		t.Fatalf("failed to create cookie manager: %v", err)
	}

	clientIP := netip.MustParseAddr("10.0.0.5")
	eph := make([]byte, IKEphemeralSize)
	pub1 := make([]byte, 32)
	pub1[0] = 1
	pub2 := make([]byte, 32)
	pub2[0] = 2

	reply, err := cm.CreateCookieReply(clientIP, eph, pub1, NoiseIK)
	if err != nil {
		t.Fatalf("create cookie reply: %v", err)
	}

	if _, err := DecryptCookieReply(reply, eph, pub2, NoiseIK); err == nil {
		t.Fatal("decryption should fail with wrong server pubkey")
	}
}
