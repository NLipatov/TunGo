package app

import (
	"context"
	"errors"
	"testing"
	"time"

	clientconfig "tungo/internal/config/client"
)

type statePlatformSession struct {
	run    sessionFunc
	events chan string
}

func (s statePlatformSession) Run(ctx context.Context, cfg clientconfig.Configuration, update func(Snapshot)) error {
	return s.run(ctx, cfg, update)
}
func (s statePlatformSession) SetState(state string)    { s.events <- state }
func (s statePlatformSession) SupportsAppRouting() bool { return true }
func (s statePlatformSession) SetActive(active bool) {
	if active {
		s.events <- "active"
	} else {
		s.events <- "inactive"
	}
}

func expectPlatformEvent(t *testing.T, events <-chan string, expected string) {
	t.Helper()
	select {
	case actual := <-events:
		if actual != expected {
			t.Fatalf("platform event = %q, want %q", actual, expected)
		}
	case <-time.After(time.Second):
		t.Fatalf("platform never received %q", expected)
	}
}

func TestPlatformReceivesConfirmedStatesAndWaitsForCleanup(t *testing.T) {
	for _, failure := range []error{nil, errors.New("fixture failure")} {
		t.Run(map[bool]string{true: "success", false: "failure"}[failure == nil], func(t *testing.T) {
			events := make(chan string, 32)
			cleanup := make(chan struct{})
			stopped := make(chan struct{})
			platform := statePlatformSession{events: events, run: func(ctx context.Context, _ clientconfig.Configuration, update func(Snapshot)) error {
				update(Snapshot{State: "connected"})
				update(Snapshot{State: "connected", Stats: Stats{RXBytes: 42}})
				update(Snapshot{State: "reconnecting"})
				update(Snapshot{State: "connected"})
				<-ctx.Done()
				// A stale network event after cancellation cannot restore the
				// connected notification while cleanup is still pending.
				update(Snapshot{State: "connected"})
				close(stopped)
				<-cleanup
				return failure
			}}
			service, _ := routingService(t, platform)
			t.Cleanup(func() { close(cleanup) })
			profile, err := service.ImportProfile("Platform fixture", fixtureJSON(t))
			if err != nil {
				t.Fatal(err)
			}
			if err := service.Connect(profile.ID); err != nil {
				t.Fatal(err)
			}
			for _, event := range []string{"connecting", "active", "connected", "reconnecting", "connected"} {
				expectPlatformEvent(t, events, event)
			}
			service.Disconnect()
			service.Disconnect()
			expectPlatformEvent(t, events, "disconnecting")
			select {
			case <-stopped:
			case <-time.After(time.Second):
				t.Fatal("cancellation did not reach the network session")
			}
			select {
			case event := <-events:
				t.Fatalf("platform changed before cleanup: %q", event)
			default:
			}
			cleanup <- struct{}{}
			service.Close()
			final := "disconnected"
			if failure != nil {
				final = "error"
			}
			expectPlatformEvent(t, events, final)
			expectPlatformEvent(t, events, "inactive")
			select {
			case event := <-events:
				t.Fatalf("duplicate platform transition: %q", event)
			default:
			}
		})
	}
}

func TestPlatformFollowsRoutingReplacementWithoutReleasingForeground(t *testing.T) {
	events := make(chan string, 32)
	platform := statePlatformSession{events: events, run: func(ctx context.Context, _ clientconfig.Configuration, update func(Snapshot)) error {
		update(Snapshot{State: "connected"})
		<-ctx.Done()
		return nil
	}}
	service, _ := routingService(t, platform)
	profile, err := service.ImportProfile("Routing platform fixture", fixtureJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Connect(profile.ID); err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"connecting", "active", "connected"} {
		expectPlatformEvent(t, events, event)
	}
	routing := service.View().Routing.Settings
	routing.RUPreset = false
	if err := service.SaveRouting(routing, false); err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"disconnecting", "disconnected", "connecting", "active", "connected"} {
		expectPlatformEvent(t, events, event)
	}
	service.Close()
	for _, event := range []string{"disconnecting", "disconnected", "inactive"} {
		expectPlatformEvent(t, events, event)
	}
}

func TestPlatformDoesNotReportConnectedWhenNetworkStartFails(t *testing.T) {
	events := make(chan string, 8)
	platform := statePlatformSession{events: events, run: func(context.Context, clientconfig.Configuration, func(Snapshot)) error {
		return errors.New("fixture connection failed")
	}}
	service, _ := routingService(t, platform)
	profile, err := service.ImportProfile("Failed platform fixture", fixtureJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Connect(profile.ID); err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"connecting", "active", "error", "inactive"} {
		expectPlatformEvent(t, events, event)
	}
	service.Close()
	if service.View().Snapshot.State != "error" {
		t.Fatal("platform failure differs from the authoritative backend snapshot")
	}
}
