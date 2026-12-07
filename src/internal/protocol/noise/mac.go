package noise

import (
	"crypto/hmac"
	"tungo/internal/protocol/securemem"

	"golang.org/x/crypto/blake2s"
)

const (
	// ProtocolID is the protocol identifier for domain separation.
	ProtocolID = "TunGo"

	// MAC1Label is the label for MAC1 key derivation.
	MAC1Label = "mac1"

	// MAC2Label is the label for MAC2 key derivation.
	MAC2Label = "mac2"

	// CookieLabel is the label for cookie encryption key derivation.
	CookieLabel = "cookie"

	// MAC1Size is the size of MAC1 in bytes.
	MAC1Size = 16

	// MAC2Size is the size of MAC2 in bytes.
	MAC2Size = 16

	// EphemeralSize is the size of the ephemeral public key.
	EphemeralSize = 32
)

// deriveMAC1Key derives the MAC1 key using BLAKE2s with full domain separation:
// key = BLAKE2s(label || protocol_id || version || server_pubkey)
func deriveMAC1Key(serverPubKey []byte, pattern HandshakePattern) [32]byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte(MAC1Label))
	h.Write([]byte(ProtocolID))
	h.Write([]byte{byte(pattern)})
	h.Write(serverPubKey)
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key
}

// ComputeMAC1 computes MAC1 over the Noise msg1 using keyed BLAKE2s-128.
// Uses BLAKE2s's built-in keyed MAC mode for efficiency and FIPS compatibility.
func ComputeMAC1(msg1, serverPubKey []byte, pattern HandshakePattern) []byte {
	key := deriveMAC1Key(serverPubKey, pattern)
	defer securemem.ZeroBytes(key[:])

	// BLAKE2s-128 with key
	h, _ := blake2s.New128(key[:])
	h.Write(msg1)
	return h.Sum(nil) // 16 bytes
}

func VerifyMAC1(msg1, mac1, serverPubKey []byte, pattern HandshakePattern) bool {
	expected := ComputeMAC1(msg1, serverPubKey, pattern)
	return hmac.Equal(mac1, expected)
}

// deriveMAC2Key derives the MAC2 key from the cookie value:
// key = BLAKE2s(mac2_label || protocol_id || version || cookie_value)
func deriveMAC2Key(cookie []byte, pattern HandshakePattern) [32]byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte(MAC2Label))
	h.Write([]byte(ProtocolID))
	h.Write([]byte{byte(pattern)})
	h.Write(cookie)
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key
}

// ComputeMAC2 computes MAC2 over msg1 and MAC1 using the cookie.
// Uses BLAKE2s's built-in keyed MAC mode for efficiency and FIPS compatibility.
func ComputeMAC2(msg1, mac1, cookie []byte, pattern HandshakePattern) []byte {
	key := deriveMAC2Key(cookie, pattern)
	defer securemem.ZeroBytes(key[:])

	// BLAKE2s-128 with key
	h, _ := blake2s.New128(key[:])
	h.Write(msg1)
	h.Write(mac1)
	return h.Sum(nil) // 16 bytes
}

// VerifyMAC2 verifies MAC2 and the expected cookie.
func VerifyMAC2(msg1, mac1, mac2, cookie []byte, pattern HandshakePattern) bool {
	expected := ComputeMAC2(msg1, mac1, cookie, pattern)
	return hmac.Equal(mac2, expected)
}

// ExtractClientEphemeral extracts the client's ephemeral public key from msg1.
// The ephemeral is the first 32 bytes of the Noise IK msg1 (always plaintext).
func ExtractClientEphemeral(msg1 []byte) []byte {
	key := make([]byte, EphemeralSize)
	copy(key, msg1)
	return key
}
