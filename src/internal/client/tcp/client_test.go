package tcp

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"tungo/internal/client/keepalive"
	"tungo/internal/config/settings"
)

// silentConn is a transport whose peer never answers.
type silentConn struct {
	ctx context.Context
}

func (c *silentConn) Read([]byte) (int, error) {
	<-c.ctx.Done()
	return 0, c.ctx.Err()
}

func (c *silentConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *silentConn) Close() error                { return nil }

func newSilentTestClient(ctx context.Context, probes <-chan struct{}) *Client {
	tun := struct {
		io.Reader
		io.Writer
	}{&blockingReader{ctx: ctx}, io.Discard}
	return New(
		ctx,
		&silentConn{ctx: ctx},
		tun,
		&TransportHandlerMockCrypto{},
		testTransportRekey{},
		nil,
		settings.DefaultEthernetMTU,
		probes,
	)
}

// New must wire the resume probes into keepalive: an unanswered probe ends
// the session within the probe window instead of after PingRestartTimeout.
func TestClientRun_UnansweredProbeEndsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		probes := make(chan struct{}, 1)
		client := newSilentTestClient(t.Context(), probes)
		done := make(chan error, 1)
		go func() { done <- client.Run() }()
		time.Sleep(100 * time.Millisecond)

		probedAt := time.Now()
		probes <- struct{}{}
		if err := <-done; !errors.Is(err, keepalive.ErrProbeTimeout) {
			t.Fatalf("Run() error = %v, want keepalive.ErrProbeTimeout", err)
		}
		if elapsed := time.Since(probedAt); elapsed >= settings.PingRestartTimeout {
			t.Fatalf("unanswered probe ended the session after %s, want before PingRestartTimeout", elapsed)
		}
	})
}

// Run may return on cancellation before any worker reports; every worker
// must still be able to report and exit.
func TestClientRun_CancellationLeavesNoBlockedWorkers(t *testing.T) {
	for range 50 {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			client := newSilentTestClient(ctx, nil)
			done := make(chan error, 1)
			go func() { done <- client.Run() }()
			synctest.Wait()

			cancel()
			<-done //nolint:errcheck
			// synctest.Test fails if a worker stays blocked on reporting.
		})
	}
}
