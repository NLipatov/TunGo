//go:build !linux

package udp

import "net"

// EnableGRO is a stub on non-linux platforms.
func EnableGRO(conn *net.UDPConn) bool { return false }

// SegmentSize returns the size of the datagrams joined by GRO,
// or 0 if the kernel joined nothing.
func SegmentSize(oob []byte) int { return 0 }
