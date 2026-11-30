package udp

import (
	"encoding/binary"
	"errors"
	"testing"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/internal/core"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestCrypto_StageEpoch_AllowsSafetyLimitEpoch(t *testing.T) {
	crypto := makeCrypto(t)
	crypto.epochCounter = core.MaxEpoch - 1
	crypto.PromoteSendEpoch(core.MaxEpoch - 1)
	key := make([]byte, chacha20poly1305.KeySize)

	epoch, err := crypto.StageEpoch(key, key)
	if err != nil {
		t.Fatalf("Rekey failed at safety limit: %v", err)
	}
	if epoch != core.MaxEpoch {
		t.Fatalf("expected epoch %d, got %d", core.MaxEpoch, epoch)
	}
}

func TestCrypto_StageEpoch_RejectsEpochPastSafetyLimit(t *testing.T) {
	crypto := makeCrypto(t)
	crypto.epochCounter = core.MaxEpoch
	crypto.PromoteSendEpoch(core.MaxEpoch)
	key := make([]byte, chacha20poly1305.KeySize)

	_, err := crypto.StageEpoch(key, key)
	if !errors.Is(err, chacha20.ErrEpochExhausted) {
		t.Fatalf("expected ErrEpochExhausted, got %v", err)
	}
	if crypto.epochCounter != core.MaxEpoch {
		t.Fatalf("epoch counter changed after rejection: %d", crypto.epochCounter)
	}
}

func makeCrypto(t *testing.T) *Crypto {
	t.Helper()
	key := make([]byte, chacha20poly1305.KeySize)
	sendCipher, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	recvCipher, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return NewCrypto([32]byte{}, sendCipher, recvCipher, false)
}

func makeCryptoPair(t *testing.T) (client, server *Crypto) {
	t.Helper()
	key := make([]byte, chacha20poly1305.KeySize)
	// Client: sendCipher=C2S key, recvCipher=S2C key.
	// Server: sendCipher=S2C key, recvCipher=C2S key.
	// For simplicity use same key for both; direction AAD differs.
	c2sCipher1, _ := chacha20poly1305.New(key)
	s2cCipher1, _ := chacha20poly1305.New(key)
	c2sCipher2, _ := chacha20poly1305.New(key)
	s2cCipher2, _ := chacha20poly1305.New(key)
	client = NewCrypto([32]byte{}, c2sCipher1, s2cCipher1, false)
	server = NewCrypto([32]byte{}, s2cCipher2, c2sCipher2, true)
	return client, server
}

func TestCrypto_EncryptDecrypt_RoundTrip(t *testing.T) {
	client, server := makeCryptoPair(t)
	payload := []byte("hello world")

	// Client encrypts → server decrypts.
	buf := make(
		[]byte,
		RouteIDLength+chacha20poly1305.NonceSize+len(payload),
		RouteIDLength+chacha20poly1305.NonceSize+len(payload)+chacha20poly1305.Overhead,
	)
	copy(buf[RouteIDLength+chacha20poly1305.NonceSize:], payload)

	encrypted, err := client.Encrypt(buf)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	if want := RouteIDLength + chacha20poly1305.NonceSize + len(payload) + chacha20poly1305.Overhead; len(encrypted) != want {
		t.Fatalf("encrypted length = %d, want UDP layout length %d", len(encrypted), want)
	}
	if routeID := binary.BigEndian.Uint64(encrypted[:RouteIDLength]); routeID != client.RouteID() {
		t.Fatalf("route id = %#x, want %#x", routeID, client.RouteID())
	}
	if counter := binary.BigEndian.Uint64(encrypted[NonceOffset : NonceOffset+8]); counter != 1 {
		t.Fatalf("nonce counter = %d, want 1", counter)
	}

	decrypted, _, err := server.Decrypt(encrypted)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	if string(decrypted) != string(payload) {
		t.Fatalf("expected %q, got %q", payload, decrypted)
	}
}

func TestCrypto_StageEpoch_UsesCanonicalDirections(t *testing.T) {
	client, server := makeCryptoPair(t)
	c2s := randKey()
	s2c := randKey()

	clientEpoch, err := client.StageEpoch(c2s, s2c)
	if err != nil {
		t.Fatalf("client StageEpoch: %v", err)
	}
	serverEpoch, err := server.StageEpoch(c2s, s2c)
	if err != nil {
		t.Fatalf("server StageEpoch: %v", err)
	}
	client.PromoteSendEpoch(clientEpoch)
	server.PromoteSendEpoch(serverEpoch)

	roundTrip := func(sender, receiver *Crypto, wantEpoch uint16, payload []byte) {
		t.Helper()
		buf := make(
			[]byte,
			RouteIDLength+chacha20poly1305.NonceSize+len(payload),
			RouteIDLength+chacha20poly1305.NonceSize+len(payload)+chacha20poly1305.Overhead,
		)
		copy(buf[RouteIDLength+chacha20poly1305.NonceSize:], payload)
		encrypted, err := sender.Encrypt(buf)
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		decrypted, epoch, err := receiver.Decrypt(encrypted)
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if epoch != wantEpoch {
			t.Fatalf("decrypted epoch %d, want %d", epoch, wantEpoch)
		}
		if string(decrypted) != string(payload) {
			t.Fatalf("decrypted %q, want %q", decrypted, payload)
		}
	}

	roundTrip(client, server, clientEpoch, []byte("c2s"))
	roundTrip(server, client, serverEpoch, []byte("s2c"))
}

func TestCrypto_Decrypt_TooShort(t *testing.T) {
	c := makeCrypto(t)
	_, _, err := c.Decrypt(make([]byte, MinPacketSize-1))
	if err == nil {
		t.Fatal("expected error for short ciphertext")
	}
}

func TestCrypto_Decrypt_UnknownEpoch(t *testing.T) {
	c := makeCrypto(t)

	// Craft a packet with matching route-id and unknown epoch.
	buf := make([]byte, MinPacketSize)
	binary.BigEndian.PutUint64(buf[:RouteIDLength], c.RouteID())
	binary.BigEndian.PutUint16(buf[EpochOffset:EpochOffset+2], 99)

	_, _, err := c.Decrypt(buf)
	if !errors.Is(err, ErrUnknownEpoch) {
		t.Fatalf("expected ErrUnknownEpoch, got %v", err)
	}
}

func TestCrypto_Encrypt_SendEpochSessionMissing(t *testing.T) {
	// Epoch 0 stays in the ring; Encrypt must not fall back to it.
	c := makeCrypto(t)
	c.PromoteSendEpoch(99)

	buf := make(
		[]byte,
		RouteIDLength+chacha20poly1305.NonceSize+10,
		RouteIDLength+chacha20poly1305.NonceSize+10+chacha20poly1305.Overhead,
	)
	_, err := c.Encrypt(buf)
	if err == nil {
		t.Fatal("expected error when the send epoch session is missing")
	}
}

func TestCrypto_StageEpoch_StagesNewEpoch(t *testing.T) {
	c := makeCrypto(t)
	key := make([]byte, chacha20poly1305.KeySize)

	epoch, err := c.StageEpoch(key, key)
	if err != nil {
		t.Fatalf("Rekey failed: %v", err)
	}
	if epoch != 1 {
		t.Fatalf("expected epoch=1, got %d", epoch)
	}
	if _, ok := c.sessions.Get(0); !ok {
		t.Fatal("expected the previous epoch to stay resolvable")
	}

	s, ok := c.sessions.Get(epoch)
	if !ok {
		t.Fatal("expected new epoch to be resolvable")
	}
	if s.Epoch() != epoch {
		t.Fatalf("expected session epoch=%d, got %d", epoch, s.Epoch())
	}
}

// The session ring maps epoch e to slot e % ringCapacity and relies on epochs
// being consecutive: only then does Insert evict exactly epoch e-ringCapacity,
// and only then does the send-epoch guard in StageEpoch match slot occupancy.
func TestCrypto_StageEpoch_AllocatesConsecutiveEpochs(t *testing.T) {
	c := makeCrypto(t)
	key := make([]byte, chacha20poly1305.KeySize)

	var prev uint16
	// Run past several ring wraps so every slot gets reused.
	for i := 0; i < 3*ringCapacity; i++ {
		epoch, err := c.StageEpoch(key, key)
		if err != nil {
			t.Fatalf("StageEpoch %d: %v", i, err)
		}
		if epoch != prev+1 {
			t.Fatalf("StageEpoch %d allocated epoch %d, want %d", i, epoch, prev+1)
		}
		c.PromoteSendEpoch(epoch)
		prev = epoch
	}
}

func TestCrypto_StageEpoch_RefusesWhenSendEpochWouldBeEvicted(t *testing.T) {
	c := makeCrypto(t)
	key := make([]byte, chacha20poly1305.KeySize)

	// Stage epochs 1..3 without promoting; send epoch stays 0.
	for i := 1; i < ringCapacity; i++ {
		if _, err := c.StageEpoch(key, key); err != nil {
			t.Fatalf("Rekey %d failed: %v", i, err)
		}
	}

	// Epoch 4 shares the slot of send epoch 0.
	if _, err := c.StageEpoch(key, key); err == nil {
		t.Fatal("expected error when send epoch would be evicted")
	}
	if _, ok := c.sessions.Get(0); !ok {
		t.Fatal("expected send epoch 0 to stay resolvable after refusal")
	}
	if c.epochCounter != ringCapacity-1 {
		t.Fatalf("epoch counter changed after refusal: %d", c.epochCounter)
	}

	// Once the send epoch moves forward, the slot may be reused.
	c.PromoteSendEpoch(ringCapacity - 1)
	if _, err := c.StageEpoch(key, key); err != nil {
		t.Fatalf("expected rekey to succeed after promotion: %v", err)
	}
}

func TestCrypto_PromoteSendEpoch(t *testing.T) {
	c := makeCrypto(t)
	c.PromoteSendEpoch(42)
	if c.currentSendEpoch() != 42 {
		t.Fatalf("expected sendEpoch=42, got %d", c.currentSendEpoch())
	}
}

func TestCrypto_StageEpoch_BadKey(t *testing.T) {
	c := makeCrypto(t)
	_, err := c.StageEpoch([]byte("short"), []byte("short"))
	if err == nil {
		t.Fatal("expected error for invalid key length")
	}
}

func TestCrypto_StageEpoch_BadS2CKey(t *testing.T) {
	c := makeCrypto(t)
	_, err := c.StageEpoch(make([]byte, chacha20poly1305.KeySize), []byte("short"))
	if err == nil {
		t.Fatal("expected rekey S2C key error")
	}
}

func TestCrypto_RetirePreviousEpoch_DefersToRingEviction(t *testing.T) {
	c := makeCrypto(t)
	if !c.RetirePreviousEpoch() {
		t.Fatal("expected retirement notification to be accepted")
	}
	if _, ok := c.sessions.Get(0); !ok {
		t.Fatal("expected UDP ring to retain the old session")
	}
}

func TestCrypto_Zeroize(t *testing.T) {
	c := makeCrypto(t)
	for i := range c.sessionId {
		c.sessionId[i] = byte(i + 1)
	}

	c.Zeroize()

	if _, ok := c.sessions.Get(0); ok {
		t.Fatal("expected ring sessions to be cleared")
	}
	if c.sessionId != [32]byte{} {
		t.Fatal("expected sessionId to be zeroized")
	}
}

func TestCrypto_Decrypt_UnknownRouteID(t *testing.T) {
	var sessionID [32]byte
	copy(sessionID[:8], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	key := make([]byte, chacha20poly1305.KeySize)
	sendCipher, _ := chacha20poly1305.New(key)
	recvCipher, _ := chacha20poly1305.New(key)
	c := NewCrypto(sessionID, sendCipher, recvCipher, false)

	packet := make([]byte, MinPacketSize)
	binary.BigEndian.PutUint64(packet[:RouteIDLength], 0x9988776655443322)

	_, _, err := c.Decrypt(packet)
	if !errors.Is(err, ErrUnknownRouteID) {
		t.Fatalf("expected ErrUnknownRouteID, got %v", err)
	}
}

func TestCrypto_RouteID(t *testing.T) {
	var sessionID [32]byte
	copy(sessionID[:8], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11})
	key := make([]byte, chacha20poly1305.KeySize)
	sendCipher, _ := chacha20poly1305.New(key)
	recvCipher, _ := chacha20poly1305.New(key)
	c := NewCrypto(sessionID, sendCipher, recvCipher, false)

	if got := c.RouteID(); got != RouteIDFromSessionID(sessionID) {
		t.Fatalf("unexpected route id: got %x", got)
	}
}
