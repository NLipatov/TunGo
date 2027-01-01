package udp

import (
	"encoding/binary"
	"net"

	"golang.org/x/sys/unix"
)

// EnableGRO lets one read return several datagrams of the same sender.
// It reports whether the kernel supports it.
func EnableGRO(conn *net.UDPConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var optErr error
	err = raw.Control(func(fd uintptr) {
		optErr = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1)
	})
	return optErr == nil && err == nil
}

// SegmentSize returns the size of the datagrams joined by GRO,
// or 0 if the kernel joined nothing.
func SegmentSize(oob []byte) int {
	for len(oob) > 0 {
		header, data, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return 0
		}
		if header.Level == unix.SOL_UDP && header.Type == unix.UDP_GRO && len(data) >= 4 {
			return int(binary.NativeEndian.Uint32(data))
		}
		oob = rest
	}
	return 0
}
