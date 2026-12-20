package noise

// HandshakePattern is the first byte of the handshake initiation (msg1).
type HandshakePattern byte

const (
	NoiseIK        HandshakePattern = 1
	NoiseIKnossPSK HandshakePattern = 2
)
