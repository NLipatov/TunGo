package app

import (
	"context"
	"errors"
	"time"

	"tungo/internal/client"
	clientconfig "tungo/internal/config/client"
	"tungo/internal/trafficstats"
)

// RunNetwork is shared by privileged desktop workers and the Android service.
func RunNetwork(ctx context.Context, config clientconfig.Configuration, update func(Snapshot), factory client.TunFactory) error {
	stopLogs := captureCoreLogs(ctx)
	defer stopLogs()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c, err := client.New(clientconfig.NewStaticConfigurations(config))
	if err != nil {
		return err
	}
	if factory != nil {
		c.SetTunFactory(factory)
	}
	collector := trafficstats.NewCollector(time.Second, 0.35)
	trafficstats.SetGlobal(collector)
	defer trafficstats.SetGlobal(nil)
	go collector.Start(ctx)
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	started, waiting := time.Now(), time.Now()
	wasReady, hadConnection := false, false
	var failure error
	for {
		select {
		case err := <-done:
			if failure != nil {
				return failure
			}
			if errors.Is(err, client.ErrCleanupFailed) {
				return operationError("cleanup", "Не удалось полностью восстановить сеть.")
			}
			var safe *VpnError
			if errors.As(err, &safe) {
				return safe
			}
			if err != nil {
				return operationError("connection", "Сетевой процесс завершился с ошибкой.")
			}
			return nil
		case <-t.C:
			ready := c.Ready()
			if wasReady && !ready {
				waiting = time.Now()
			}
			wasReady = ready
			hadConnection = hadConnection || ready
			state := "connecting"
			if ready {
				state = "connected"
			} else if hadConnection {
				state = "reconnecting"
			}
			if !ready && ctx.Err() == nil && time.Since(waiting) > 45*time.Second {
				failure = operationError("connection_timeout", "VPN не подключился за 45 секунд. Причина сбоя — в журнале.")
				cancel()
			}
			stats := collector.Snapshot()
			addresses := []string{}
			if ready {
				active, _ := config.ActiveSettings()
				if active.IPv4.IsValid() {
					addresses = append(addresses, active.IPv4.String())
				}
				if active.IPv6.IsValid() {
					addresses = append(addresses, active.IPv6.String())
				}
			}
			update(Snapshot{State: state, Addresses: addresses, Stats: Stats{stats.RXBytesTotal, stats.TXBytesTotal, stats.RXRate, stats.TXRate, time.Since(started).Seconds()}})
		}
	}
}
