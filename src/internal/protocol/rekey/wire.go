package rekey

const (
	serviceHeaderLen = 3
	v1PublicKeyLen   = 32
	v1PacketLen      = serviceHeaderLen + v1PublicKeyLen
)
