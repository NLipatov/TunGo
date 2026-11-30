package udp

import (
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// testSession returns a session with a non-zero session ID so tests can
// observe Zeroize.
func testSession(epoch uint16) *Session {
	key := make([]byte, chacha20poly1305.KeySize)
	key[0] = byte(epoch)
	aead, _ := chacha20poly1305.New(key)
	return newSessionWithCiphers([32]byte{1}, aead, aead, false, epoch)
}

func isZeroized(s *Session) bool {
	return s.SessionId == [32]byte{}
}

func TestSessionRing_GetsInitialSession(t *testing.T) {
	initial := testSession(0)
	r := newSessionRing(initial)

	s, ok := r.Get(0)
	if !ok || s != initial {
		t.Fatalf("Get(0) = %p, %v; want initial session", s, ok)
	}
}

func TestSessionRing_GetFindsInserted(t *testing.T) {
	r := newSessionRing(testSession(0))
	r.Insert(testSession(1))
	r.Insert(testSession(2))

	for _, e := range []uint16{0, 1, 2} {
		s, ok := r.Get(e)
		if !ok {
			t.Fatalf("expected Get(%d) to succeed", e)
		}
		if s.Epoch() != e {
			t.Fatalf("expected Epoch()=%d, got %d", e, s.Epoch())
		}
	}
}

func TestSessionRing_GetRejectsEmptySlot(t *testing.T) {
	r := newSessionRing(testSession(0))

	if _, ok := r.Get(3); ok {
		t.Fatal("expected Get of an empty slot to fail")
	}
}

func TestSessionRing_GetRejectsEpochSharingSlot(t *testing.T) {
	// Epoch 4 maps to the slot that holds epoch 0.
	r := newSessionRing(testSession(0))

	if _, ok := r.Get(ringCapacity); ok {
		t.Fatalf("expected Get(%d) to fail while its slot holds epoch 0", ringCapacity)
	}
}

func TestSessionRing_InsertEvictsEpochSharingSlot(t *testing.T) {
	evicted := testSession(0)
	r := newSessionRing(evicted)
	for e := uint16(1); e <= ringCapacity; e++ {
		r.Insert(testSession(e))
	}

	if _, ok := r.Get(0); ok {
		t.Fatal("expected epoch 0 to be evicted by epoch 4")
	}
	if !isZeroized(evicted) {
		t.Fatal("expected evicted session to be zeroized")
	}
	for e := uint16(1); e <= ringCapacity; e++ {
		if _, ok := r.Get(e); !ok {
			t.Fatalf("expected epoch %d to remain resolvable", e)
		}
	}
}

func TestSessionRing_ZeroizeAll(t *testing.T) {
	// Leave one slot empty: ZeroizeAll must skip it.
	sessions := []*Session{testSession(0), testSession(1), testSession(2)}
	r := newSessionRing(sessions[0])
	r.Insert(sessions[1])
	r.Insert(sessions[2])

	r.ZeroizeAll()

	for _, s := range sessions {
		if !isZeroized(s) {
			t.Fatalf("expected session of epoch %d to be zeroized", s.Epoch())
		}
		if _, ok := r.Get(s.Epoch()); ok {
			t.Fatalf("expected epoch %d to be unresolvable after ZeroizeAll", s.Epoch())
		}
	}
}
