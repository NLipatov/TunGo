package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"tungo/internal/client"
	clientconfig "tungo/internal/config/client"
)

func TestNetworkSessionReturnsPlatformFailureWithoutWaitingForServerTimeout(t *testing.T) {
	configuration, err := parseProfile(fixtureJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"permission", "tun_configuration", "tun_setup"} {
		t.Run(code, func(t *testing.T) {
			failure := &VpnError{Code: code, Message: "Безопасная ошибка Android"}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			var attempts int
			err := RunNetwork(ctx, configuration, func(Snapshot) {}, func(*clientconfig.Configuration) (client.TunManager, error) {
				attempts++
				return nil, errors.Join(client.ErrTunSetupFailed, failure)
			})
			var got *VpnError
			if !errors.As(err, &got) || got.Code != failure.Code || got.Message != failure.Message {
				t.Fatalf("platform failure was replaced: got %v, want %v", err, failure)
			}
			if attempts != 1 || ctx.Err() != nil {
				t.Fatalf("platform failure was retried: attempts=%d, context=%v", attempts, ctx.Err())
			}
		})
	}
}
