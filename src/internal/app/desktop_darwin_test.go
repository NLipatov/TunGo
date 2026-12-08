//go:build darwin

package app

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestUnixPeerUsesKernelCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err == nil {
			defer conn.Close()
			var uid uint32
			uid, err = peerUID(conn)
			if uid != uint32(os.Getuid()) {
				t.Errorf("unexpected peer uid %d", uid)
			}
		}
		done <- err
	}()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	uid, err := peerUID(conn)
	if err != nil || uid != uint32(os.Getuid()) {
		t.Fatal("kernel credentials not verified", uid, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestWorkerRefusesUnprivilegedInvocation(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("test requires normal user")
	}
	if err := RunWorker("/nonexistent", os.Getuid()); err == nil {
		t.Fatal("unprivileged worker accepted")
	}
}

func TestShellQuoteDoesNotInterpolateBundlePath(t *testing.T) {
	if got := shellQuote("/a b/o'c;$(echo bad)"); got != "'/a b/o'\"'\"'c;$(echo bad)'" {
		t.Fatalf("unsafe quoting: %q", got)
	}
}
