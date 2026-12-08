//go:build !android

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"tungo/internal/app"
	"tungo/internal/localapi"
)

// Routing fixtures require --test-profile, which disables real Connect/ApplyRouting.
type routingFixture struct{ app.Session }

func (routingFixture) SupportsAppRouting() bool { return true }

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "TunGo backend:", err)
		os.Exit(1)
	}
}
func run() error {
	flags := flag.NewFlagSet("tungo-backend", flag.ContinueOnError)
	runtimeRoot := flags.String("runtime", "", "")
	profiles := flags.String("profiles", "", "")
	worker := flags.String("worker", "", "")
	test := flags.Bool("test-profile", false, "")
	testRouting := flags.Bool("test-app-routing", false, "")
	if err := flags.Parse(os.Args[1:]); err != nil {
		return err
	}
	if *runtimeRoot == "" || !filepath.IsAbs(*runtimeRoot) {
		return fmt.Errorf("absolute runtime path required")
	}
	if *test != (*profiles != "") {
		return fmt.Errorf("test mode requires an isolated profiles directory")
	}
	if *testRouting && !*test {
		return fmt.Errorf("test app routing requires an isolated test profile")
	}
	if err := os.MkdirAll(*runtimeRoot, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(*runtimeRoot)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("invalid runtime directory")
	}
	if err = os.Chmod(*runtimeRoot, 0700); err != nil {
		return err
	}
	unlock, err := localapi.Lock(*runtimeRoot)
	if err != nil {
		return err
	}
	defer unlock()
	root := *profiles
	if root == "" {
		base, e := os.UserConfigDir()
		if e != nil {
			return e
		}
		root = filepath.Join(base, "TunGo", "profiles")
	}
	store, err := app.OpenStore(root)
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	var session app.Session = app.DesktopSession{WorkerExecutable: *worker}
	if *testRouting {
		session = routingFixture{session}
	}
	s := localapi.New(store, session, *test)
	defer s.Close()
	endpoint := localapi.Endpoint(*runtimeRoot)
	l, err := localapi.Listen(endpoint)
	if err != nil {
		return err
	}
	defer l.Close()
	manifest := filepath.Join(*runtimeRoot, "runtime.json")
	b, _ := json.Marshal(map[string]any{"api_version": localapi.Version, "endpoint": endpoint})
	tmp, err := os.CreateTemp(*runtimeRoot, "runtime-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	_ = os.Remove(manifest)
	if err = os.Rename(tmp.Name(), manifest); err != nil {
		return err
	}
	defer os.Remove(manifest)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return s.Serve(ctx, l)
}
