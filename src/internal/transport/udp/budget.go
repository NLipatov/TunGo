package udp

import (
	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
)

// SafeDatagramSize is the largest UDP payload that crosses any IPv6
// path unfragmented: the IPv6 minimum MTU minus the IPv6 (40) and UDP (8)
// headers. Handshake messages are split to fit it.
const SafeDatagramSize = settings.MinimumIPv6MTU - 40 - 8 // 1232

func FragmentBudget(mtu int) int {
	return min(SafeDatagramSize, mtu+chacha20.UDPOverhead)
}

// largest encrypted data datagram for the MTU
func FrameBudget(mtu int) int {
	return mtu + chacha20.UDPOverhead
}

func ServicePacketBudget(mtu int) int {
	return FragmentBudget(mtu) - chacha20.UDPOverhead - servicepacket.HeaderLen
}
