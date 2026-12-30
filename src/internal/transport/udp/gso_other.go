//go:build !linux

package udp

import "net"

func supportsGSO(*net.UDPConn) bool { return false }
func newSegmentOOB([]byte) []byte   { return nil }
func putSegmentSize([]byte, int)    {}
func isGSORejected(error) bool      { return false }
