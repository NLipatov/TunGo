package noise

import (
	"bytes"
	"testing"
)

var supportedPatterns = []HandshakePattern{NoiseIK, NoiseIKhfs}

func TestSealMsg1_Layout(t *testing.T) {
	serverPub := testServerPubKey(1)
	cookie := make([]byte, CookieSize)
	cookie[0] = 9

	for _, pattern := range supportedPatterns {
		msg1 := testNoiseMsg()
		sealed := sealMsg1(msg1, serverPub, cookie, pattern)

		if len(sealed) != patternSize+len(msg1)+MAC1Size+MAC2Size {
			t.Fatalf("pattern %d: sealed length %d", pattern, len(sealed))
		}
		if sealed[0] != byte(pattern) {
			t.Fatalf("pattern byte %d, want %d", sealed[0], pattern)
		}
		body := sealed[patternSize:]
		if !bytes.Equal(body[:len(msg1)], msg1) {
			t.Fatalf("pattern %d: msg1 must follow the pattern byte unchanged", pattern)
		}
		mac1 := body[len(msg1) : len(msg1)+MAC1Size]
		if !bytes.Equal(mac1, ComputeMAC1(msg1, serverPub, pattern)) {
			t.Fatalf("pattern %d: MAC1 must follow msg1", pattern)
		}
		mac2 := body[len(msg1)+MAC1Size:]
		if !bytes.Equal(mac2, ComputeMAC2(msg1, mac1, cookie, pattern)) {
			t.Fatalf("pattern %d: MAC2 must be the cookie MAC over msg1 and MAC1", pattern)
		}
	}
}

// Without a cookie MAC2 is random: a MAC computed from an empty cookie would
// be recomputable by any observer and fingerprint the protocol.
func TestSealMsg1_WithoutCookie_MAC2Random(t *testing.T) {
	serverPub := testServerPubKey(1)
	msg1 := testNoiseMsg()
	mac1 := ComputeMAC1(msg1, serverPub, NoiseIKhfs)

	first := sealMsg1(msg1, serverPub, nil, NoiseIKhfs)
	second := sealMsg1(msg1, serverPub, nil, NoiseIKhfs)
	firstMAC2 := first[len(first)-MAC2Size:]
	secondMAC2 := second[len(second)-MAC2Size:]

	if bytes.Equal(firstMAC2, make([]byte, MAC2Size)) {
		t.Fatal("MAC2 without a cookie must not be zero")
	}
	if bytes.Equal(firstMAC2, secondMAC2) {
		t.Fatal("MAC2 without a cookie must be random per message")
	}
	if bytes.Equal(firstMAC2, ComputeMAC2(msg1, mac1, nil, NoiseIKhfs)) {
		t.Fatal("MAC2 without a cookie must not be computed from an empty cookie")
	}
}

func TestUnsealMsg1_RoundTrip(t *testing.T) {
	serverPub := testServerPubKey(1)
	cookie := make([]byte, CookieSize)
	cookie[0] = 9

	for _, pattern := range supportedPatterns {
		msg1 := testNoiseMsg()
		env, err := unsealMsg1(sealMsg1(msg1, serverPub, cookie, pattern), serverPub)
		if err != nil {
			t.Fatalf("pattern %d: unexpected error: %v", pattern, err)
		}
		if env.pattern != pattern {
			t.Fatalf("pattern %d, want %d", env.pattern, pattern)
		}
		if !bytes.Equal(env.msg1, msg1) {
			t.Fatalf("pattern %d: msg1 changed in the round trip", pattern)
		}
		if !VerifyMAC2(env.msg1, env.mac1, env.mac2, cookie, env.pattern) {
			t.Fatalf("pattern %d: MAC2 from the envelope must verify with the cookie", pattern)
		}
	}
}

func TestUnsealMsg1_InvalidMAC1(t *testing.T) {
	serverPub := testServerPubKey(1)
	msg1 := testNoiseMsg()

	t.Run("wrong server key", func(t *testing.T) {
		sealed := sealMsg1(msg1, serverPub, nil, NoiseIK)
		if _, err := unsealMsg1(sealed, testServerPubKey(2)); err != ErrInvalidMAC1 {
			t.Fatalf("expected ErrInvalidMAC1, got %v", err)
		}
	})
	t.Run("corrupted msg1", func(t *testing.T) {
		sealed := sealMsg1(msg1, serverPub, nil, NoiseIK)
		sealed[patternSize]++
		if _, err := unsealMsg1(sealed, serverPub); err != ErrInvalidMAC1 {
			t.Fatalf("expected ErrInvalidMAC1, got %v", err)
		}
	})
	t.Run("pattern byte swapped", func(t *testing.T) {
		// The pattern is bound into the MAC1 key, so relabeling breaks MAC1.
		sealed := sealMsg1(msg1, serverPub, nil, NoiseIK)
		sealed[0] = byte(NoiseIKhfs)
		if _, err := unsealMsg1(sealed, serverPub); err != ErrInvalidMAC1 {
			t.Fatalf("expected ErrInvalidMAC1, got %v", err)
		}
	})
}

func TestUnsealMsg1_UnsupportedPattern(t *testing.T) {
	for _, pattern := range []byte{0, 3, 99, 255} {
		msg := make([]byte, minSealedMsg1Size)
		msg[0] = pattern

		if _, err := unsealMsg1(msg, testServerPubKey(1)); err != ErrUnsupportedHandshakePattern {
			t.Fatalf("pattern %d: expected ErrUnsupportedHandshakePattern, got %v", pattern, err)
		}
	}
}

func TestUnsealMsg1_TooShort(t *testing.T) {
	msg := make([]byte, minSealedMsg1Size-1)
	msg[0] = byte(NoiseIK)

	if _, err := unsealMsg1(msg, testServerPubKey(1)); err != ErrMsgTooShort {
		t.Fatalf("expected ErrMsgTooShort, got %v", err)
	}
}
