package servicepacket

import (
	"io"
)

// v1 service packet wire:
// byte 0: Prefix
// byte 1: Version (1)
// byte 2: Header type
// byte 3+: body
const (
	Prefix    byte = 0xFF
	VersionV1 byte = 1
	HeaderLen int  = 3
)

type HeaderType uint8

const (
	Unknown HeaderType = iota
	_                  // was SessionReset; keep subsequent wire values stable
	RekeyInit
	RekeyAck
	Ping
	Pong
	EpochExhausted // server → client: cannot rekey, please reconnect
	RekeyInitV2
	RekeyAckV2
	RekeyInitV3
	RekeyAckV3
	Fragment
)

// Parse detects service_packet packets in-place without allocations.
// Returns (type, ok). Never returns an error on the fast path.
func Parse(packet []byte) (kind HeaderType, body []byte, ok bool) {
	if len(packet) < HeaderLen {
		return Unknown, nil, false
	}
	if packet[0] == Prefix && packet[1] == VersionV1 {
		return HeaderType(packet[2]), packet[HeaderLen:], true
	}
	return Unknown, nil, false
}

// encode writes a v1 service packet header into the first three bytes of dst.
func encode(t HeaderType, dst []byte) error {
	if len(dst) < HeaderLen {
		return io.ErrShortBuffer
	}
	dst[0] = Prefix
	dst[1] = VersionV1
	dst[2] = byte(t)
	return nil
}

func Put(dst []byte, t HeaderType, body []byte) (int, error) {
	if len(dst) < HeaderLen+len(body) {
		return 0, io.ErrShortBuffer
	}
	if err := encode(t, dst); err != nil {
		return 0, err
	}
	n := copy(dst[HeaderLen:], body)
	return HeaderLen + n, nil
}
