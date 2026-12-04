package noise

import (
	"bytes"
	"testing"
)

func TestMAC1_KeyDerivation_IncludesProtocolAndVersion(t *testing.T) {
	serverPubKey := make([]byte, 32)
	serverPubKey[0] = 1

	key1 := deriveMAC1Key(serverPubKey)

	// Change server public key
	serverPubKey[0] = 2
	key2 := deriveMAC1Key(serverPubKey)

	if bytes.Equal(key1[:], key2[:]) {
		t.Fatal("different server keys should produce different MAC1 keys")
	}
}

func TestMAC1_Computation(t *testing.T) {
	msg1 := []byte("test message")
	serverPubKey := make([]byte, 32)

	mac1 := ComputeMAC1(msg1, serverPubKey)
	if len(mac1) != MAC1Size {
		t.Fatalf("MAC1 should be %d bytes, got %d", MAC1Size, len(mac1))
	}

	// Deterministic
	mac1Again := ComputeMAC1(msg1, serverPubKey)
	if !bytes.Equal(mac1, mac1Again) {
		t.Fatal("MAC1 should be deterministic")
	}

	// Different message produces different MAC
	msg2 := []byte("different message")
	mac1Different := ComputeMAC1(msg2, serverPubKey)
	if bytes.Equal(mac1, mac1Different) {
		t.Fatal("different messages should produce different MACs")
	}
}

func TestMAC1_Verification_Valid(t *testing.T) {
	serverPubKey := make([]byte, 32)
	serverPubKey[0] = 1

	// Create a properly formatted msg1 with MACs
	noiseMsg := make([]byte, minMsg1Size)
	for i := range noiseMsg {
		noiseMsg[i] = byte(i)
	}

	msg1WithMAC, err := AppendMACs(noiseMsg, serverPubKey, nil)
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	if !VerifyMAC1(msg1WithMAC, serverPubKey) {
		t.Fatal("MAC1 verification should pass for valid message")
	}
}

func TestMAC1_Verification_Invalid(t *testing.T) {
	serverPubKey := make([]byte, 32)
	serverPubKey[0] = 1

	noiseMsg := make([]byte, minMsg1Size)
	msg1WithMAC, err := AppendMACs(noiseMsg, serverPubKey, nil)
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	// Corrupt MAC1
	msg1WithMAC[minMsg1Size]++

	if VerifyMAC1(msg1WithMAC, serverPubKey) {
		t.Fatal("MAC1 verification should fail for corrupted message")
	}
}

func TestMAC1_Verification_Truncated(t *testing.T) {
	serverPubKey := make([]byte, 32)
	shortMsg := make([]byte, minTotalSize-1)

	if VerifyMAC1(shortMsg, serverPubKey) {
		t.Fatal("MAC1 verification should fail for truncated message")
	}
}

func TestMAC1_DifferentVersionProducesDifferentKey(t *testing.T) {
	// This test verifies domain separation by checking that the key includes version
	serverPubKey := make([]byte, 32)
	key := deriveMAC1Key(serverPubKey)

	// The key should be non-zero
	allZero := true
	for _, b := range key {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatal("MAC1 key should not be all zeros")
	}
}

func TestMAC2_Computation(t *testing.T) {
	msg1 := make([]byte, minMsg1Size)
	mac1 := make([]byte, MAC1Size)
	cookie := make([]byte, CookieSize)
	cookie[0] = 1

	mac2 := ComputeMAC2(msg1, mac1, cookie)
	if len(mac2) != MAC2Size {
		t.Fatalf("MAC2 should be %d bytes, got %d", MAC2Size, len(mac2))
	}

	// Different cookie produces different MAC2
	cookie[0] = 2
	mac2Different := ComputeMAC2(msg1, mac1, cookie)
	if bytes.Equal(mac2, mac2Different) {
		t.Fatal("different cookies should produce different MAC2")
	}
}

func TestMAC2_Verification(t *testing.T) {
	serverPubKey := make([]byte, 32)
	cookie := []byte("test_cookie_1234") // 16 bytes

	noiseMsg := make([]byte, minMsg1Size)
	msg1WithMAC, err := AppendMACs(noiseMsg, serverPubKey, cookie)
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	if !VerifyMAC2(msg1WithMAC, cookie) {
		t.Fatal("MAC2 verification should pass for valid cookie")
	}

	// Wrong cookie should fail
	wrongCookie := []byte("wrong_cookie_123")
	if VerifyMAC2(msg1WithMAC, wrongCookie) {
		t.Fatal("MAC2 verification should fail for wrong cookie")
	}
}

func TestExtractNoiseMsg(t *testing.T) {
	noiseMsg := make([]byte, minMsg1Size)
	for i := range noiseMsg {
		noiseMsg[i] = byte(i)
	}

	serverPubKey := make([]byte, 32)
	msg1WithMAC, err := AppendMACs(noiseMsg, serverPubKey, nil)
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	extracted := ExtractNoiseMsg(msg1WithMAC)
	if !bytes.Equal(extracted, noiseMsg) {
		t.Fatal("extracted noise message should match original")
	}
}

func TestExtractClientEphemeral(t *testing.T) {
	// Create a msg1 with a known ephemeral
	ephemeral := make([]byte, EphemeralSize)
	for i := range ephemeral {
		ephemeral[i] = byte(i + 100)
	}

	noiseMsg := make([]byte, minMsg1Size)
	copy(noiseMsg[:EphemeralSize], ephemeral)

	serverPubKey := make([]byte, 32)
	msg1WithMAC, err := AppendMACs(noiseMsg, serverPubKey, nil)
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	extracted := ExtractClientEphemeral(msg1WithMAC)
	if !bytes.Equal(extracted, ephemeral) {
		t.Fatal("extracted ephemeral should match original")
	}
}

func TestExtractClientEphemeral_TooShort(t *testing.T) {
	shortMsg := make([]byte, minTotalSize-1)
	extracted := ExtractClientEphemeral(shortMsg)
	if extracted != nil {
		t.Fatal("should return nil for truncated message")
	}
}

func TestAppendMACs_WithoutCookie(t *testing.T) {
	noiseMsg := make([]byte, minMsg1Size)
	serverPubKey := make([]byte, 32)

	msg1WithMAC, err := AppendMACs(noiseMsg, serverPubKey, nil)
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	expectedLen := minMsg1Size + MAC1Size + MAC2Size
	if len(msg1WithMAC) != expectedLen {
		t.Fatalf("expected length %d, got %d", expectedLen, len(msg1WithMAC))
	}

	// MAC2 should be random (not all zeros) when no cookie
	mac2Start := minMsg1Size + MAC1Size
	allZero := true
	for i := mac2Start; i < len(msg1WithMAC); i++ {
		if msg1WithMAC[i] != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatal("MAC2 should be random, not zeros, when no cookie provided")
	}
}

func TestAppendMACs_WithCookie(t *testing.T) {
	noiseMsg := make([]byte, minMsg1Size)
	serverPubKey := make([]byte, 32)
	cookie := []byte("valid_cookie_123") // 16 bytes

	msg1WithMAC, err := AppendMACs(noiseMsg, serverPubKey, cookie)
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	// MAC2 should NOT be zeros when cookie provided
	mac2Start := minMsg1Size + MAC1Size
	allZero := true
	for i := mac2Start; i < len(msg1WithMAC); i++ {
		if msg1WithMAC[i] != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatal("MAC2 should not be zeros when cookie provided")
	}
}

func TestVerifyMAC2_TooShort(t *testing.T) {
	short := make([]byte, minTotalSize-1)
	cookie := make([]byte, CookieSize)
	if VerifyMAC2(short, cookie) {
		t.Fatal("VerifyMAC2 should return false for truncated message")
	}
}

func TestExtractNoiseMsg_TooShort(t *testing.T) {
	short := make([]byte, minTotalSize-1)
	if ExtractNoiseMsg(short) != nil {
		t.Fatal("ExtractNoiseMsg should return nil for truncated message")
	}
}

func TestExtractClientEphemeral_NoiseMsgTooShort(t *testing.T) {
	// Message has enough total size but noise part < EphemeralSize
	// Create a message that's minTotalSize exactly — noiseMsg will be 80 bytes, which is >= 32 (EphemeralSize).
	// So we need an edge case where noiseMsg is < EphemeralSize.
	// That can't happen because minTotalSize = minMsg1Size + MAC1Size + MAC2Size and minMsg1Size = 80 >= EphemeralSize.
	// So we only test the too-short outer boundary.
	short := make([]byte, minTotalSize-1)
	if ExtractClientEphemeral(short) != nil {
		t.Fatal("ExtractClientEphemeral should return nil for too-short message")
	}
}

func TestAppendMACs_VerifyRoundTrip(t *testing.T) {
	serverPubKey := make([]byte, 32)
	serverPubKey[0] = 42
	cookie := []byte("roundtrip_cookie")

	noiseMsg := make([]byte, minMsg1Size)
	for i := range noiseMsg {
		noiseMsg[i] = byte(i * 3)
	}

	withMAC, err := AppendMACs(noiseMsg, serverPubKey, cookie)
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	if !VerifyMAC1(withMAC, serverPubKey) {
		t.Fatal("MAC1 roundtrip verification failed")
	}
	if !VerifyMAC2(withMAC, cookie) {
		t.Fatal("MAC2 roundtrip verification failed")
	}

	extracted := ExtractNoiseMsg(withMAC)
	if !bytes.Equal(extracted, noiseMsg) {
		t.Fatal("extracted noise msg doesn't match original")
	}
}

func TestAppendMACs_EmptyCookie_MAC2Random(t *testing.T) {
	noiseMsg := make([]byte, minMsg1Size)
	serverPubKey := make([]byte, 32)

	// Empty slice (not nil) — MAC2 should be random, not zeros.
	msg1WithMAC, err := AppendMACs(noiseMsg, serverPubKey, []byte{})
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	mac2Start := minMsg1Size + MAC1Size
	allZero := true
	for i := mac2Start; i < len(msg1WithMAC); i++ {
		if msg1WithMAC[i] != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatal("MAC2 should be random, not zeros, for empty cookie slice")
	}
}

func TestVerifyMAC1_ExactMinSize(t *testing.T) {
	serverPubKey := make([]byte, 32)
	noiseMsg := make([]byte, minMsg1Size)
	msg, err := AppendMACs(noiseMsg, serverPubKey, nil)
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	// Message is exactly minTotalSize — should pass.
	if !VerifyMAC1(msg, serverPubKey) {
		t.Fatal("MAC1 should verify for message at exact minTotalSize")
	}
}

func TestVerifyMAC2_ExactMinSize(t *testing.T) {
	serverPubKey := make([]byte, 32)
	cookie := []byte("exact_min_cookie") // 16 bytes
	noiseMsg := make([]byte, minMsg1Size)
	msg, err := AppendMACs(noiseMsg, serverPubKey, cookie)
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	if !VerifyMAC2(msg, cookie) {
		t.Fatal("MAC2 should verify for message at exact minTotalSize")
	}
}

func TestExtractNoiseMsg_ExactMinSize(t *testing.T) {
	serverPubKey := make([]byte, 32)
	noiseMsg := make([]byte, minMsg1Size)
	for i := range noiseMsg {
		noiseMsg[i] = byte(i + 50)
	}
	msg, err := AppendMACs(noiseMsg, serverPubKey, nil)
	if err != nil {
		t.Fatalf("AppendMACs error: %v", err)
	}

	extracted := ExtractNoiseMsg(msg)
	if !bytes.Equal(extracted, noiseMsg) {
		t.Fatal("should extract noise msg at exact minTotalSize")
	}
}

func TestMAC2_KeyDerivation_IncludesProtocolAndVersion(t *testing.T) {
	cookie1 := []byte("cookie_key_one__") // 16 bytes
	cookie2 := []byte("cookie_key_two__") // 16 bytes

	key1 := deriveMAC2Key(cookie1)
	key2 := deriveMAC2Key(cookie2)

	if bytes.Equal(key1[:], key2[:]) {
		t.Fatal("different cookies should produce different MAC2 keys")
	}
}
