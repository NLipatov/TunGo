package noise

import (
	"bytes"
	"errors"
	"testing"
)

func testServerPubKey(b byte) []byte {
	key := make([]byte, 32)
	key[0] = b
	return key
}

func testNoiseMsg() []byte {
	return testNoiseMsgFor(NoiseIK)
}

// testNoiseMsgFor builds a msg1 long enough for the pattern's envelope: its
// ephemeral key followed by an encrypted static key's worth of bytes.
func testNoiseMsgFor(pattern HandshakePattern) []byte {
	size, err := ephemeralKeySize(pattern)
	if err != nil {
		panic(err)
	}
	return testNoiseMsgOfSize(size + IKEphemeralSize + 16)
}

func testNoiseMsgOfSize(size int) []byte {
	msg := make([]byte, size)
	for i := range msg {
		msg[i] = byte(i)
	}
	return msg
}

func TestMAC1_KeyDerivation_BoundToServerKey(t *testing.T) {
	key1 := deriveMAC1Key(testServerPubKey(1), NoiseIK)
	key2 := deriveMAC1Key(testServerPubKey(2), NoiseIK)
	if bytes.Equal(key1[:], key2[:]) {
		t.Fatal("different server keys should produce different MAC1 keys")
	}
	if bytes.Equal(key1[:], make([]byte, len(key1))) {
		t.Fatal("MAC1 key should not be all zeros")
	}
}

func TestMAC1_Computation(t *testing.T) {
	msg1 := []byte("test message")
	serverPubKey := testServerPubKey(0)

	mac1 := ComputeMAC1(msg1, serverPubKey, NoiseIK)
	if len(mac1) != MAC1Size {
		t.Fatalf("MAC1 should be %d bytes, got %d", MAC1Size, len(mac1))
	}
	if !bytes.Equal(mac1, ComputeMAC1(msg1, serverPubKey, NoiseIK)) {
		t.Fatal("MAC1 should be deterministic")
	}
	if bytes.Equal(mac1, ComputeMAC1([]byte("different message"), serverPubKey, NoiseIK)) {
		t.Fatal("different messages should produce different MACs")
	}
}

func TestVerifyMAC1(t *testing.T) {
	serverPubKey := testServerPubKey(1)
	msg1 := testNoiseMsg()
	mac1 := ComputeMAC1(msg1, serverPubKey, NoiseIK)

	if !VerifyMAC1(msg1, mac1, serverPubKey, NoiseIK) {
		t.Fatal("MAC1 verification should pass for a valid MAC")
	}

	corruptedMAC := append([]byte(nil), mac1...)
	corruptedMAC[0]++
	if VerifyMAC1(msg1, corruptedMAC, serverPubKey, NoiseIK) {
		t.Fatal("MAC1 verification should fail for a corrupted MAC")
	}

	corruptedMsg := append([]byte(nil), msg1...)
	corruptedMsg[0]++
	if VerifyMAC1(corruptedMsg, mac1, serverPubKey, NoiseIK) {
		t.Fatal("MAC1 verification should fail for a corrupted message")
	}

	if VerifyMAC1(msg1, mac1, testServerPubKey(2), NoiseIK) {
		t.Fatal("MAC1 verification should fail for another server key")
	}
}

func TestMAC2_KeyDerivation_BoundToCookie(t *testing.T) {
	cookie1 := make([]byte, CookieSize)
	cookie2 := make([]byte, CookieSize)
	cookie2[0] = 1

	key1 := deriveMAC2Key(cookie1, NoiseIK)
	key2 := deriveMAC2Key(cookie2, NoiseIK)
	if bytes.Equal(key1[:], key2[:]) {
		t.Fatal("different cookies should produce different MAC2 keys")
	}
}

func TestMAC2_Computation(t *testing.T) {
	msg1 := testNoiseMsg()
	mac1 := make([]byte, MAC1Size)
	cookie := make([]byte, CookieSize)
	cookie[0] = 1

	mac2 := ComputeMAC2(msg1, mac1, cookie, NoiseIK)
	if len(mac2) != MAC2Size {
		t.Fatalf("MAC2 should be %d bytes, got %d", MAC2Size, len(mac2))
	}
	if !bytes.Equal(mac2, ComputeMAC2(msg1, mac1, cookie, NoiseIK)) {
		t.Fatal("MAC2 should be deterministic")
	}

	otherMAC1 := append([]byte(nil), mac1...)
	otherMAC1[0]++
	if bytes.Equal(mac2, ComputeMAC2(msg1, otherMAC1, cookie, NoiseIK)) {
		t.Fatal("MAC2 must cover MAC1")
	}
}

func TestVerifyMAC2(t *testing.T) {
	msg1 := testNoiseMsg()
	mac1 := ComputeMAC1(msg1, testServerPubKey(1), NoiseIK)
	cookie := make([]byte, CookieSize)
	cookie[0] = 42
	mac2 := ComputeMAC2(msg1, mac1, cookie, NoiseIK)

	if !VerifyMAC2(msg1, mac1, mac2, cookie, NoiseIK) {
		t.Fatal("MAC2 verification should pass with the correct cookie")
	}

	wrongCookie := make([]byte, CookieSize)
	wrongCookie[0] = 99
	if VerifyMAC2(msg1, mac1, mac2, wrongCookie, NoiseIK) {
		t.Fatal("MAC2 verification should fail with a wrong cookie")
	}

	corruptedMAC2 := append([]byte(nil), mac2...)
	corruptedMAC2[0]++
	if VerifyMAC2(msg1, mac1, corruptedMAC2, cookie, NoiseIK) {
		t.Fatal("MAC2 verification should fail for a corrupted MAC2")
	}
}

// The ephemeral public key leads msg1: an X25519 key for IK, an ML-KEM-1024
// encapsulation key for IKnoss.
func TestExtractClientEphemeral(t *testing.T) {
	for _, tc := range []struct {
		pattern HandshakePattern
		size    int
	}{
		{NoiseIK, IKEphemeralSize},
		{NoiseIKnossPSK, IKnossEphemeralSize},
	} {
		msg1 := testNoiseMsgOfSize(tc.size + 64)
		clientEphemeral, err := ExtractClientEphemeral(msg1, tc.pattern)
		if err != nil {
			t.Fatalf("pattern %d: %v", tc.pattern, err)
		}
		if !bytes.Equal(clientEphemeral, msg1[:tc.size]) {
			t.Fatalf("pattern %d: ephemeral is not the first %d bytes of msg1", tc.pattern, tc.size)
		}

		// A msg1 shorter than the ephemeral is rejected, never padded.
		if _, err := ExtractClientEphemeral(msg1[:tc.size-1], tc.pattern); !errors.Is(err, ErrMsgTooShort) {
			t.Fatalf("pattern %d: short msg1 error = %v, want %v", tc.pattern, err, ErrMsgTooShort)
		}
	}

	if _, err := ExtractClientEphemeral(testNoiseMsg(), HandshakePattern(0xFF)); !errors.Is(err, ErrUnsupportedHandshakePattern) {
		t.Fatalf("unknown pattern error = %v, want %v", err, ErrUnsupportedHandshakePattern)
	}
}

func TestMACs_DomainSeparatedByPattern(t *testing.T) {
	msg1 := testNoiseMsg()
	serverPubKey := testServerPubKey(1)
	cookie := make([]byte, CookieSize)
	cookie[0] = 7

	ikMAC1 := ComputeMAC1(msg1, serverPubKey, NoiseIK)
	if bytes.Equal(ikMAC1, ComputeMAC1(msg1, serverPubKey, NoiseIKnossPSK)) {
		t.Fatal("MAC1 must differ between handshake patterns")
	}
	if VerifyMAC1(msg1, ikMAC1, serverPubKey, NoiseIKnossPSK) {
		t.Fatal("an IK MAC1 must not verify as IKnoss+psk2")
	}

	ikMAC2 := ComputeMAC2(msg1, ikMAC1, cookie, NoiseIK)
	if VerifyMAC2(msg1, ikMAC1, ikMAC2, cookie, NoiseIKnossPSK) {
		t.Fatal("an IK MAC2 must not verify as IKnoss+psk2")
	}
}
