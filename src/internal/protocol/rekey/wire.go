package rekey

import "tungo/internal/protocol/servicepacket"

const (
	v1PublicKeyLen = 32
	v1PacketLen    = servicepacket.HeaderLen + v1PublicKeyLen
)
