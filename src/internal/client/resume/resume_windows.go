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

func Watch(ctx context.Context) <-chan struct{} {
	out := make(chan struct{}, 1)
	ticker := time.NewTicker(interval)
	sw := stopwatch.New()
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				gap := sw.Elapsed() - interval
				if gap > maxGap {
					select {
					case out <- struct{}{}:
					default:
					}
				}
				sw.Reset()
			}
		}
	}()
	return out
}
