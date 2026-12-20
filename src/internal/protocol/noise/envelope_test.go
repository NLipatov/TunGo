package noise

import (
	"bytes"
	"errors"
	"testing"
)

var supportedPatterns = []HandshakePattern{NoiseIK, NoiseIKnossPSK}

func TestSealMsg1_Layout(t *testing.T) {
	serverPubKey := testServerPubKey(1)
	cookie := make([]byte, CookieSize)
	cookie[0] = 9

	for _, pattern := range supportedPatterns {
		msg1 := testNoiseMsgFor(pattern)
		sealed := sealMsg1(msg1, serverPubKey, cookie, pattern)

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
		if !bytes.Equal(mac1, ComputeMAC1(msg1, serverPubKey, pattern)) {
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
	serverPubKey := testServerPubKey(1)
	msg1 := testNoiseMsg()
	mac1 := ComputeMAC1(msg1, serverPubKey, NoiseIKnossPSK)

	first := sealMsg1(msg1, serverPubKey, nil, NoiseIKnossPSK)
	second := sealMsg1(msg1, serverPubKey, nil, NoiseIKnossPSK)
	firstMAC2 := first[len(first)-MAC2Size:]
	secondMAC2 := second[len(second)-MAC2Size:]

	if bytes.Equal(firstMAC2, make([]byte, MAC2Size)) {
		t.Fatal("MAC2 without a cookie must not be zero")
	}
	if bytes.Equal(firstMAC2, secondMAC2) {
		t.Fatal("MAC2 without a cookie must be random per message")
	}
	if bytes.Equal(firstMAC2, ComputeMAC2(msg1, mac1, nil, NoiseIKnossPSK)) {
		t.Fatal("MAC2 without a cookie must not be computed from an empty cookie")
	}
}

func TestUnsealMsg1_RoundTrip(t *testing.T) {
	serverPubKey := testServerPubKey(1)
	cookie := make([]byte, CookieSize)
	cookie[0] = 9

	for _, pattern := range supportedPatterns {
		msg1 := testNoiseMsgFor(pattern)
		env, err := unsealMsg1(sealMsg1(msg1, serverPubKey, cookie, pattern), serverPubKey, pattern)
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
	serverPubKey := testServerPubKey(1)
	msg1 := testNoiseMsg()

	t.Run("wrong server key", func(t *testing.T) {
		sealed := sealMsg1(msg1, serverPubKey, nil, NoiseIK)
		if _, err := unsealMsg1(sealed, testServerPubKey(2), NoiseIK); err != ErrInvalidMAC1 {
			t.Fatalf("expected ErrInvalidMAC1, got %v", err)
		}
	})
	t.Run("corrupted msg1", func(t *testing.T) {
		sealed := sealMsg1(msg1, serverPubKey, nil, NoiseIK)
		sealed[patternSize]++
		if _, err := unsealMsg1(sealed, serverPubKey, NoiseIK); err != ErrInvalidMAC1 {
			t.Fatalf("expected ErrInvalidMAC1, got %v", err)
		}
	})
	t.Run("pattern relabeled", func(t *testing.T) {
		// The pattern is bound into the MAC1 key, so relabeling breaks MAC1.
		sealed := sealMsg1(testNoiseMsgFor(NoiseIKnossPSK), serverPubKey, nil, NoiseIK)
		sealed[0] = byte(NoiseIKnossPSK)
		if _, err := unsealMsg1(sealed, serverPubKey, NoiseIKnossPSK); err != ErrInvalidMAC1 {
			t.Fatalf("expected ErrInvalidMAC1, got %v", err)
		}
	})
}

// The envelope must hold at least the pattern's ephemeral key: a shorter one
// is rejected before MAC1, a long enough one reaches the MAC1 check.
func TestUnsealMsg1_MinimumSizeFollowsPattern(t *testing.T) {
	serverPubKey := testServerPubKey(1)
	for _, pattern := range supportedPatterns {
		size, err := ephemeralKeySize(pattern)
		if err != nil {
			t.Fatal(err)
		}
		minimum := make([]byte, envelopeOverhead+size)
		minimum[0] = byte(pattern)

		if _, err := unsealMsg1(minimum[:len(minimum)-1], serverPubKey, pattern); !errors.Is(err, ErrMsgTooShort) {
			t.Fatalf("pattern %d: one byte short: error = %v, want %v", pattern, err, ErrMsgTooShort)
		}
		if _, err := unsealMsg1(minimum, serverPubKey, pattern); !errors.Is(err, ErrInvalidMAC1) {
			t.Fatalf("pattern %d: minimum size: error = %v, want %v", pattern, err, ErrInvalidMAC1)
		}
	}
}

func TestUnsealMsg1_UnknownPattern(t *testing.T) {
	sealed := sealMsg1(testNoiseMsg(), testServerPubKey(1), nil, NoiseIK)
	if _, err := unsealMsg1(sealed, testServerPubKey(1), HandshakePattern(0xFF)); !errors.Is(err, ErrUnsupportedHandshakePattern) {
		t.Fatalf("error = %v, want %v", err, ErrUnsupportedHandshakePattern)
	}
}
