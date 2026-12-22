package udp

import (
	"encoding/binary"
	"tungo/internal/protocol/chacha20"
)

func RouteIDFromSessionID(sessionID [32]byte) uint64 {
	return binary.BigEndian.Uint64(sessionID[:chacha20.UDPRouteIDSize])
}

func ReadRouteID(packet []byte) (uint64, bool) {
	if len(packet) < chacha20.UDPRouteIDSize {
		return 0, false
	}
	return binary.BigEndian.Uint64(packet[:chacha20.UDPRouteIDSize]), true
}
