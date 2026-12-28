package keepalive

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
	"tungo/internal/client/stopwatch"
	"tungo/internal/config/settings"
	"tungo/internal/protocol/servicepacket"
)

var (
	ErrProbeTimeout = errors.New("keepalive: probe timed out")
)

const (
	livenessCheckInterval = time.Second
	// probeTimeout bounds the wait for any server packet after a resume ping:
	// radio wake-up takes up to ~1.9s on 5G NSA, leaving ~600ms for the response.
	probeTimeout = 2500 * time.Millisecond
)

type sender interface {
	Send(plaintext []byte) error
}

type Keepalive struct {
	ctx            context.Context
	sender         sender
	activitySW     *stopwatch.Stopwatch
	lastPingSentAt time.Time
	pingBuf        []byte
	offset         int
	probes         <-chan struct{}
}

func New(
	ctx context.Context,
	sender sender,
	pingBuf []byte,
	offset int,
	probes <-chan struct{},
) *Keepalive {
	return &Keepalive{
		ctx:        ctx,
		sender:     sender,
		activitySW: stopwatch.New(),
		pingBuf:    pingBuf,
		offset:     offset,
		probes:     probes,
	}
}

func (k *Keepalive) MarkActive() {
	k.activitySW.Reset()
}

func (k *Keepalive) Watch() error {
	t := time.NewTicker(livenessCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-k.ctx.Done():
			return k.ctx.Err()
		case <-t.C:
			if err := k.checkLiveness(); err != nil {
				return err
			}
		case <-k.probes:
			if err := k.sendPing(); err != nil {
				slog.Warn("keepalive: send ping", "err", err)
			}
			timeout := time.NewTimer(probeTimeout)
			select {
			case <-k.ctx.Done():
				return k.ctx.Err()
			case <-timeout.C:
				idle := k.activitySW.Elapsed()
				if idle > probeTimeout {
					return ErrProbeTimeout
				}
				slog.Debug("keepalive: probe ok")
			}
		}
	}
}

func (k *Keepalive) checkLiveness() error {
	idleFor := k.activitySW.Elapsed()
	if idleFor > settings.PingRestartTimeout {
		return fmt.Errorf(
			"keepalive: server unreachable (no data for %s)",
			settings.PingRestartTimeout,
		)
	}
	if idleFor > settings.PingInterval &&
		time.Since(k.lastPingSentAt) > settings.PingInterval {
		if err := k.sendPing(); err != nil {
			slog.Warn("keepalive: send ping", "err", err)
		}
	}
	return nil
}

func (k *Keepalive) sendPing() error {
	n, err := servicepacket.Put(k.pingBuf[k.offset:], servicepacket.Ping, nil)
	if err != nil {
		return err
	}
	// Send never blocks: a full queue drops the ping, and the next liveness tick sends another.
	// Waiting here would stop Watch from noticing a dead connection.
	if err := k.sender.Send(k.pingBuf[:k.offset+n]); err != nil {
		return err
	}
	k.lastPingSentAt = time.Now()
	return nil
}
