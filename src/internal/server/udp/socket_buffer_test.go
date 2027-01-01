//go:build linux || darwin

package udp

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"tungo/internal/config/settings"
	"tungo/internal/server/session"
)

// All clients share the socket, so its default buffers are too small. The
// system may limit the size, so only growth is guaranteed.
func TestNew_EnlargesSocketBuffers(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	options := map[string]int{"receive": unix.SO_RCVBUF, "send": unix.SO_SNDBUF}
	before := map[string]int{}
	for name, option := range options {
		before[name] = socketOption(t, conn, option)
	}

	if _, err := New(
		t.Context(), &testTun{}, conn, session.NewRepository(), &blockingResponder{},
		netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU,
	); err != nil {
		t.Fatal(err)
	}

	for name, option := range options {
		if before[name] >= socketBufferSize {
			t.Logf("the default %s buffer is already %d bytes", name, before[name])
			continue
		}
		if after := socketOption(t, conn, option); after <= before[name] {
			t.Errorf("%s buffer = %d bytes, want more than the default %d", name, after, before[name])
		}
	}
}

func socketOption(t *testing.T, conn *net.UDPConn, option int) int {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var value int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		value, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, option)
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr != nil {
		t.Fatal(sockErr)
	}
	return value
}
