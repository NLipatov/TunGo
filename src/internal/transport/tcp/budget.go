package tcp

import (
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
)

func FrameBudget(mtu int) int {
	return mtu + chacha20.TCPOverhead
}

func ServicePacketBudget(mtu int) int {
	return mtu - servicepacket.HeaderLen
}
