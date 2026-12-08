package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	clientconfig "tungo/internal/config/client"
)

type routingSession struct{ run sessionFunc }

type routingPlatformSession struct {
	routingSession
	active chan bool
}

func (r routingPlatformSession) SetActive(active bool) { r.active <- active }

func (routingSession) SupportsAppRouting() bool { return true }
func (r routingSession) Run(ctx context.Context, cfg clientconfig.Configuration, update func(Snapshot)) error {
	return r.run(ctx, cfg, update)
}

func routingService(t *testing.T, session Session) (*Service, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := NewService(store, session, func() {})
	t.Cleanup(s.Close)
	return s, dir
}

func TestRoutingPresetAndPersonalChoicesPersistAcrossRestart(t *testing.T) {
	s, dir := routingService(t, routingSession{})
	initial := s.View().Routing
	if !initial.Supported || !initial.Settings.RUPreset || len(initial.Preset) != 36 {
		t.Fatal("new settings must enable the bundled Russian preset by default")
	}
	settings := initial.Settings
	settings.RUPreset = true
	settings.BypassPackages = []string{"com.example.personal", "com.example.personal"}
	settings.VPNPackages = []string{"ru.sberbankmobile"}
	if err := s.SaveRouting(settings, false); err != nil {
		t.Fatal(err)
	}
	actual := s.View().Routing.Settings
	excluded := actual.ExcludedPackages()
	if slices.Contains(excluded, "ru.sberbankmobile") || !slices.Contains(excluded, "com.example.personal") || !slices.Contains(excluded, "ru.rostel") || len(actual.BypassPackages) != 1 {
		t.Fatal("personal decisions did not override the exact preset")
	}
	actual.RUPreset = false
	if err := s.SaveRouting(actual, false); err != nil {
		t.Fatal(err)
	}
	loaded, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	restored := NewService(loaded, routingSession{}, func() {}).View().Routing.Settings
	if !reflect.DeepEqual(restored.ExcludedPackages(), []string{"com.example.personal"}) || !slices.Contains(restored.VPNPackages, "ru.sberbankmobile") {
		t.Fatal("preset toggle/restart erased personal rules")
	}
	info, err := os.Stat(filepath.Join(dir, "routing.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("routing choices must stay private")
	}
	logs, _ := json.Marshal(s.View().Logs)
	if strings.Contains(string(logs), "com.example.personal") || strings.Contains(string(logs), "ru.sberbankmobile") {
		t.Fatal("routing choices leaked into diagnostics")
	}
}

func TestRoutingRejectsStaleAndInvalidEditsWithoutChangingSavedChoices(t *testing.T) {
	s, dir := routingService(t, routingSession{})
	r := s.View().Routing.Settings
	r.BypassPackages = []string{"com.example.direct"}
	if err := s.SaveRouting(r, false); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "routing.json"))
	if err := s.SaveRouting(r, false); err == nil {
		t.Fatal("stale edit accepted")
	}
	for _, invalid := range []string{"ru.*", "com.example\nsecret-marker", "", "https://example.invalid/private"} {
		r = s.View().Routing.Settings
		r.BypassPackages = []string{invalid}
		err := s.SaveRouting(r, false)
		if err == nil || strings.Contains(err.Error(), "secret-marker") || strings.Contains(err.Error(), "example.invalid") {
			t.Fatal("unsafe package rejection", err)
		}
	}
	after, _ := os.ReadFile(filepath.Join(dir, "routing.json"))
	if string(before) != string(after) {
		t.Fatal("rejected edit changed persistent settings")
	}
}

func TestRoutingAutomaticallyAppliesLatestSelectionOnlyAfterOldTunnelCleanup(t *testing.T) {
	started := make(chan RoutingSettings, 3)
	cleanup := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(cleanup) })
	session := routingSession{run: func(ctx context.Context, _ clientconfig.Configuration, update func(Snapshot)) error {
		selection := SessionRouting(ctx)
		update(Snapshot{State: "connected"})
		started <- selection
		<-ctx.Done()
		<-cleanup
		return nil
	}}
	platform := routingPlatformSession{session, make(chan bool, 4)}
	s, _ := routingService(t, platform)
	// Ensure cleanup is released before the registered service shutdown on failures.
	t.Cleanup(func() { once.Do(func() { close(cleanup) }) })
	profile, err := s.ImportProfile("Routing fixture", fixtureJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Connect(profile.ID); err != nil {
		t.Fatal(err)
	}
	var first RoutingSettings
	select {
	case first = <-started:
	case <-time.After(time.Second):
		t.Fatal("session did not start")
	}
	r := s.View().Routing.Settings
	r.BypassPackages = []string{"com.example.direct"}
	if err := s.SaveRouting(r, false); err != nil {
		t.Fatal(err)
	}
	view := s.View()
	if !view.Routing.Pending || view.Routing.AppliedRevision != first.Revision || view.Snapshot.State != "disconnecting" {
		t.Fatal("saving must start cleanup without falsely confirming the new routes")
	}
	// More choices made while cleanup is running must enter the same replacement,
	// not a queue of redundant tunnels or an obsolete copy of the user's selection.
	r = view.Routing.Settings
	r.BypassPackages = []string{"com.example.direct", "com.example.latest"}
	if err := s.SaveRouting(r, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
		t.Fatal("replacement tunnel started before cleanup")
	case <-time.After(20 * time.Millisecond):
	}
	once.Do(func() { close(cleanup) })
	select {
	case next := <-started:
		view = s.View()
		if !slices.Contains(next.ExcludedPackages(), "com.example.latest") || next.Revision != r.Revision+1 || view.Routing.Pending || view.Routing.AppliedRevision != next.Revision || view.Snapshot.ProfileID != profile.ID {
			t.Fatal("new tunnel did not confirm the new selection")
		}
		if slices.Contains(first.ExcludedPackages(), "com.example.direct") {
			t.Fatal("editing settings mutated the first session's immutable selection")
		}
		for i := 0; i < 2; i++ {
			select {
			case active := <-platform.active:
				if !active {
					t.Fatal("platform service lost foreground ownership during routing restart")
				}
			default:
				t.Fatal("platform did not receive foreground activation")
			}
		}
	case <-time.After(time.Second):
		t.Fatal("replacement tunnel did not start")
	}
	s.Close()
	select {
	case active := <-platform.active:
		if active {
			t.Fatal("final disconnect did not release platform foreground ownership")
		}
	default:
		t.Fatal("platform did not receive final cleanup")
	}
}

func TestCorruptRoutingPreservesProfilesUntilExplicitReset(t *testing.T) {
	s, dir := routingService(t, routingSession{})
	profile, err := s.ImportProfile("Preserved", fixtureJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "routing.json")
	raw := []byte("broken fixture")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal("routing corruption must not hide profiles", err)
	}
	restored := NewService(store, routingSession{}, func() {})
	view := restored.View()
	if view.Routing.Error == "" || len(view.Profiles) != 1 || view.Profiles[0].ID != profile.ID {
		t.Fatal("corrupt routing hid profiles or lost its error")
	}
	if err := restored.SaveRouting(view.Routing.Settings, false); err == nil {
		t.Fatal("corrupt file overwritten without reset")
	}
	if err := restored.Connect(profile.ID); err == nil {
		t.Fatal("connected with ambiguous routing")
	}
	before, _ := os.ReadFile(path)
	if string(before) != string(raw) {
		t.Fatal("corrupt file changed before explicit reset")
	}
	if err := restored.SaveRouting(view.Routing.Settings, true); err != nil || restored.View().Routing.Error != "" {
		t.Fatal("explicit reset did not recover", err)
	}
}

func TestDesktopCannotEnableAndroidApplicationRouting(t *testing.T) {
	s, _ := routingService(t, sessionFunc(nil))
	r := s.View().Routing
	if r.Supported || len(r.Preset) != 0 || s.SaveRouting(r.Settings, false) == nil {
		t.Fatal("desktop advertised Android-only routing")
	}
}

func TestRoutingStorageFailureDoesNotPublishUnsavedSettings(t *testing.T) {
	s, dir := routingService(t, routingSession{})
	// A directory at the target path forces an atomic replacement failure even
	// when the test is run by a user who can bypass file write permissions.
	if err := os.Mkdir(filepath.Join(dir, "routing.json"), 0700); err != nil {
		t.Fatal(err)
	}
	before := s.View().Routing.Settings
	next := before
	next.RUPreset = true
	if err := s.SaveRouting(next, false); err == nil {
		t.Fatal("filesystem failure reported success")
	}
	if !reflect.DeepEqual(s.View().Routing.Settings, before) {
		t.Fatal("unsaved settings entered the confirmed view")
	}
}

func TestRoutingAutomaticRestartDoesNotReplaceTunnelAfterCleanupFailure(t *testing.T) {
	started := make(chan struct{}, 2)
	session := routingSession{run: func(ctx context.Context, _ clientconfig.Configuration, update func(Snapshot)) error {
		started <- struct{}{}
		update(Snapshot{State: "connected"})
		<-ctx.Done()
		return operationError("cleanup", "Не удалось полностью восстановить сеть.")
	}}
	s, _ := routingService(t, session)
	profile, err := s.ImportProfile("Cleanup fixture", fixtureJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Connect(profile.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("session did not start")
	}
	r := s.View().Routing.Settings
	r.RUPreset = false
	if err := s.SaveRouting(r, false); err != nil {
		t.Fatal(err)
	}
	waitRoutingState(t, s, "error")
	if failure := s.View().Snapshot.Error; failure == nil || failure.Code != "cleanup" {
		t.Fatal("failed cleanup was not reported")
	}
	if s.Connect(profile.ID) == nil {
		t.Fatal("unconfirmed cleanup allowed a replacement tunnel")
	}
	select {
	case <-started:
		t.Fatal("second tunnel started after failed cleanup")
	default:
	}
}

func TestRoutingUserDisconnectCancelsAutomaticRestart(t *testing.T) {
	started := make(chan struct{}, 2)
	cleanup := make(chan struct{})
	var once sync.Once
	session := routingSession{run: func(ctx context.Context, _ clientconfig.Configuration, update func(Snapshot)) error {
		update(Snapshot{State: "connected"})
		started <- struct{}{}
		<-ctx.Done()
		<-cleanup
		return nil
	}}
	s, _ := routingService(t, session)
	t.Cleanup(func() { once.Do(func() { close(cleanup) }) })
	profile, err := s.ImportProfile("Cancel restart fixture", fixtureJSON(t))
	if err != nil || s.Connect(profile.ID) != nil {
		t.Fatal("could not start fixture", err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("session did not start")
	}
	r := s.View().Routing.Settings
	r.RUPreset = false
	if err := s.SaveRouting(r, false); err != nil {
		t.Fatal(err)
	}
	s.Disconnect()
	once.Do(func() { close(cleanup) })
	waitRoutingState(t, s, "disconnected")
	select {
	case <-started:
		t.Fatal("automatic restart overrode an explicit user disconnect")
	default:
	}
}

func TestRoutingEquivalentSelectionDoesNotRestartVPN(t *testing.T) {
	started := make(chan struct{})
	stopped := make(chan struct{}, 1)
	session := routingSession{run: func(ctx context.Context, _ clientconfig.Configuration, update func(Snapshot)) error {
		update(Snapshot{State: "connected"})
		close(started)
		<-ctx.Done()
		stopped <- struct{}{}
		return nil
	}}
	s, _ := routingService(t, session)
	profile, err := s.ImportProfile("Equivalent routes fixture", fixtureJSON(t))
	if err != nil || s.Connect(profile.ID) != nil {
		t.Fatal("could not start fixture", err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("session did not start")
	}
	r := s.View().Routing.Settings
	r.BypassPackages = []string{"ru.sberbankmobile"}
	if err := s.SaveRouting(r, false); err != nil {
		t.Fatal(err)
	}
	view := s.View()
	if view.Routing.Pending || view.Snapshot.State != "connected" {
		t.Fatal("an app already covered by the preset unnecessarily restarted VPN")
	}
	select {
	case <-stopped:
		t.Fatal("equivalent routes stopped the session")
	default:
	}
}

func waitRoutingState(t *testing.T, s *Service, state string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if s.View().Snapshot.State == state {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("session did not reach %s", state)
}
