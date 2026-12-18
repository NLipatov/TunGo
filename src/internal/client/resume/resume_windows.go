//go:build windows

package resume

import (
	"context"
	"time"
	"tungo/internal/client/stopwatch"
)

const (
	interval = time.Second
	maxGap   = 2 * time.Second
)

func Watch(ctx context.Context) <-chan Measurement {
	out := make(chan Measurement, 1)
	ticker := time.NewTicker(interval)
	sw := stopwatch.New()
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				elapsed := sw.Elapsed()
				gap := elapsed - interval
				if gap > maxGap {
					out <- Measurement{
						MonotonicElapsed: elapsed,
						ExpectedTick:     interval,
						Gap:              gap,
					}
					return
				}
				sw.Reset()
			}
		}
	}()
	return out
}
