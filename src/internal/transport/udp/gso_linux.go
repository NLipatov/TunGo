package udp

import (
	"encoding/binary"
	"errors"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

const segmentSizeLen = 2 // Linux kernel reads UDP_SEGMENT as uint16 (2 bytes)

func supportsGSO(conn *net.UDPConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var optIntErr error
	err = raw.Control(func(fd uintptr) {
		_, optIntErr = unix.GetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_SEGMENT)
	})
	return err == nil && optIntErr == nil
}

func newSegmentOOB(oob []byte) []byte {
	result := make([]byte, len(oob)+unix.CmsgSpace(segmentSizeLen))
	copy(result, oob)
	header := (*unix.Cmsghdr)(unsafe.Pointer(&result[len(oob)]))
	header.Level = unix.SOL_UDP
	header.Type = unix.UDP_SEGMENT
	header.SetLen(unix.CmsgLen(segmentSizeLen))
	return result
}

func putSegmentSize(oob []byte, size int) {
	message := oob[len(oob)-unix.CmsgSpace(segmentSizeLen):]
	binary.NativeEndian.PutUint16(message[unix.CmsgLen(0):], uint16(size))
}

func isGSORejected(err error) bool {
	return errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EMSGSIZE)
}
