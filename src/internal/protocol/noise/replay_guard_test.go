package noise

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func TestReplayGuard_AcceptsIncreasingTimestamps(t *testing.T) {
	guard := NewReplayGuard()
	client := []byte("client-a")

	for _, ts := range []uint64{1, 2, 100, 101} {
		if err := guard.Accept(client, ts); err != nil {
			t.Fatalf("timestamp %d: unexpected error: %v", ts, err)
		}
	}
}

func TestReplayGuard_RejectsEqualAndOlderTimestamps(t *testing.T) {
	guard := NewReplayGuard()
	client := []byte("client-a")
	if err := guard.Accept(client, 100); err != nil {
		t.Fatal(err)
	}

	for _, ts := range []uint64{100, 99, 1} {
		if err := guard.Accept(client, ts); !errors.Is(err, ErrStaleTimestamp) {
			t.Fatalf("timestamp %d: expected ErrStaleTimestamp, got %v", ts, err)
		}
	}
}

// A rejected timestamp must not lower the record: after 100 and a stale 50,
// 60 is still older than the newest accepted timestamp.
func TestReplayGuard_RejectedTimestampKeepsRecord(t *testing.T) {
	guard := NewReplayGuard()
	client := []byte("client-a")
	if err := guard.Accept(client, 100); err != nil {
		t.Fatal(err)
	}
	if err := guard.Accept(client, 50); !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("expected ErrStaleTimestamp, got %v", err)
	}
	if err := guard.Accept(client, 60); !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("expected ErrStaleTimestamp after a rejected timestamp, got %v", err)
	}
	if err := guard.Accept(client, 101); err != nil {
		t.Fatalf("newer timestamp: unexpected error: %v", err)
	}
}

func TestReplayGuard_ClientsAreIndependent(t *testing.T) {
	guard := NewReplayGuard()
	if err := guard.Accept([]byte("client-a"), 100); err != nil {
		t.Fatal(err)
	}
	// Another client's clock is unrelated, so an older value is fine for it.
	if err := guard.Accept([]byte("client-b"), 1); err != nil {
		t.Fatalf("independent client: unexpected error: %v", err)
	}
}

func TestReplayGuard_KeyIsCopied(t *testing.T) {
	guard := NewReplayGuard()
	client := []byte("client-a")
	if err := guard.Accept(client, 100); err != nil {
		t.Fatal(err)
	}
	client[0] = 'X' // the caller reuses its buffer

	if err := guard.Accept([]byte("client-a"), 100); !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("record must survive mutation of the caller's key buffer, got %v", err)
	}
}

// Concurrent replays of one msg1 race on the same timestamp: exactly one wins.
func TestReplayGuard_ConcurrentReplayAcceptedOnce(t *testing.T) {
	guard := NewReplayGuard()
	client := []byte("client-a")

	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if guard.Accept(client, 42) == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()

	if got := accepted.Load(); got != 1 {
		t.Fatalf("accepted %d times, want exactly once", got)
	}
}
