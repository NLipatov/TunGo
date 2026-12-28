package keepalive

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tungo/internal/config/settings"
	"tungo/internal/protocol/servicepacket"
)

// testOffset stands in for the transport framing prefix that precedes the
// service header.
const testOffset = 2

// recordingSender records sent packets. onSend, when set, runs after each
// send, outside the lock, so a test can answer a ping.
type recordingSender struct {
	mu      sync.Mutex
	packets [][]byte
	err     error
	onSend  func()
}

func (s *recordingSender) Send(packet []byte) error {
	s.mu.Lock()
	s.packets = append(s.packets, append([]byte(nil), packet...))
	err, onSend := s.err, s.onSend
	s.mu.Unlock()
	if onSend != nil {
		onSend()
	}
	return err
}

func (s *recordingSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.packets)
}

func (s *recordingSender) last() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.packets[len(s.packets)-1]
}

func newTestKeepalive(ctx context.Context, sender sender, probes <-chan struct{}) *Keepalive {
	return New(ctx, sender, make([]byte, testOffset+servicepacket.HeaderLen), testOffset, probes)
}

// startWatch runs Watch in the background; the returned channel yields its result.
func startWatch(k *Keepalive) <-chan error {
	done := make(chan error, 1)
	go func() { done <- k.Watch() }()
	return done
}

func assertRunning(t *testing.T, done <-chan error) {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-done:
		t.Fatalf("Watch() returned %v, want it to keep running", err)
	default:
	}
}

func assertPing(t *testing.T, packet []byte) {
	t.Helper()
	kind, _, ok := servicepacket.Parse(packet[testOffset:])
	if !ok || kind != servicepacket.Ping {
		t.Fatalf("sent packet %x, want a Ping service packet after %d framing bytes", packet, testOffset)
	}
}

func TestWatchPingsWhenIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sender := &recordingSender{}
		done := startWatch(newTestKeepalive(ctx, sender, nil))

		time.Sleep(settings.PingInterval + livenessCheckInterval)
		assertRunning(t, done)
		if sender.count() == 0 {
			t.Fatal("no ping sent after an idle PingInterval")
		}
		assertPing(t, sender.last())
	})
}

func TestWatchDoesNotPingWhileActive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sender := &recordingSender{}
		k := newTestKeepalive(ctx, sender, nil)
		done := startWatch(k)

		for range 4 * int(settings.PingInterval/time.Second) {
			time.Sleep(time.Second)
			k.MarkActive()
		}
		assertRunning(t, done)
		if n := sender.count(); n != 0 {
			t.Fatalf("sent %d pings while packets kept arriving, want none", n)
		}
	})
}

func TestWatchFailsAfterPingRestartTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		done := startWatch(newTestKeepalive(t.Context(), &recordingSender{}, nil))

		err := <-done
		if err == nil || !strings.Contains(err.Error(), "server unreachable") {
			t.Fatalf("Watch() error = %v, want server unreachable", err)
		}
		if elapsed := time.Since(start); elapsed > settings.PingRestartTimeout+livenessCheckInterval {
			t.Fatalf("Watch() detected the dead server after %s, want within %s",
				elapsed, settings.PingRestartTimeout+livenessCheckInterval)
		}
	})
}

func TestWatchReturnsOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		done := startWatch(newTestKeepalive(ctx, &recordingSender{}, nil))
		synctest.Wait()

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("Watch() error = %v, want context.Canceled", err)
		}
	})
}

// A resume probe on a live tunnel must not end the session: before probes,
// every resume forced a reconnect.
func TestProbeAnsweredKeepsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		probes := make(chan struct{}, 1)
		sender := &recordingSender{}
		k := newTestKeepalive(ctx, sender, probes)
		const rtt = 300 * time.Millisecond
		sender.onSend = func() { time.AfterFunc(rtt, k.MarkActive) }
		done := startWatch(k)

		probes <- struct{}{}
		synctest.Wait()
		if sender.count() != 1 {
			t.Fatalf("sent %d packets right after the probe, want an immediate ping", sender.count())
		}
		assertPing(t, sender.last())

		time.Sleep(probeTimeout + livenessCheckInterval)
		assertRunning(t, done)
	})
}

func TestProbeUnansweredFailsWithinWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probes := make(chan struct{}, 1)
		done := startWatch(newTestKeepalive(t.Context(), &recordingSender{}, probes))
		// The resume happens some time after the last received packet.
		time.Sleep(100 * time.Millisecond)

		probedAt := time.Now()
		probes <- struct{}{}
		err := <-done
		if !errors.Is(err, ErrProbeTimeout) {
			t.Fatalf("Watch() error = %v, want ErrProbeTimeout", err)
		}
		if elapsed := time.Since(probedAt); elapsed != probeTimeout {
			t.Fatalf("probe failed %s after the resume, want %s", elapsed, probeTimeout)
		}
	})
}

// Packets that arrived before the probe say nothing about the tunnel after
// resume.
func TestProbeIgnoresActivityBeforeProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probes := make(chan struct{}, 1)
		k := newTestKeepalive(t.Context(), &recordingSender{}, probes)
		done := startWatch(k)

		time.Sleep(500 * time.Millisecond)
		k.MarkActive()
		time.Sleep(100 * time.Millisecond)
		probes <- struct{}{}

		if err := <-done; !errors.Is(err, ErrProbeTimeout) {
			t.Fatalf("Watch() error = %v, want ErrProbeTimeout", err)
		}
	})
}

// Right after resume the network may not be ready yet; a failed probe ping
// must leave the verdict to the probe window.
func TestProbePingSendErrorDefersToWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		probes := make(chan struct{}, 1)
		sender := &recordingSender{err: errors.New("network is unreachable")}
		k := newTestKeepalive(ctx, sender, probes)
		done := startWatch(k)

		probes <- struct{}{}
		assertRunning(t, done)

		time.Sleep(probeTimeout / 2)
		k.MarkActive()
		time.Sleep(probeTimeout)
		assertRunning(t, done)
	})
}

// A sender may drop a ping instead of waiting for the connection, so a failed
// ping is retried on the next liveness tick, not a PingInterval later.
func TestWatchRetriesDroppedPing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		sender := &recordingSender{err: errors.New("send queue full")}
		done := startWatch(newTestKeepalive(ctx, sender, nil))

		time.Sleep(settings.PingInterval + livenessCheckInterval)
		synctest.Wait()
		dropped := sender.count()
		if dropped == 0 {
			t.Fatal("no ping attempted after an idle PingInterval")
		}
		time.Sleep(livenessCheckInterval)
		synctest.Wait()
		if got := sender.count(); got != dropped+1 {
			t.Fatalf("ping attempts after one more tick = %d, want %d: a dropped ping must be retried", got, dropped+1)
		}

		sender.mu.Lock()
		sender.err = nil
		sender.mu.Unlock()
		time.Sleep(livenessCheckInterval)
		synctest.Wait()
		sent := sender.count()
		time.Sleep(settings.PingInterval - livenessCheckInterval)
		assertRunning(t, done)
		if got := sender.count(); got != sent {
			t.Fatalf("pings within PingInterval of a sent ping = %d, want none", got-sent)
		}
	})
}
