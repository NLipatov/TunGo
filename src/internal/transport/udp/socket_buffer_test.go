//go:build linux || darwin

package udp

import (
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// With the default receive buffer bursts from the server are lost. The system
// may limit the size, so only growth is guaranteed.
func TestNewClientConn_EnlargesReceiveBuffer(t *testing.T) {
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	before := receiveBufferSize(t, conn)
	if before >= socketBufferSize {
		t.Skipf("the default receive buffer is already %d bytes", before)
	}

	NewClientConn(conn, time.Second, testMTU)

	if after := receiveBufferSize(t, conn); after <= before {
		t.Fatalf("receive buffer = %d bytes, want more than the default %d", after, before)
	}
}

func receiveBufferSize(t *testing.T, conn *net.UDPConn) int {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var size int
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		size, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr != nil {
		t.Fatal(sockErr)
	}
	return size
}
