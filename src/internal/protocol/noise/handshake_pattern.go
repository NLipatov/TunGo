package noise

// HandshakePattern is the first byte of the handshake initiation (msg1).
// It selects the Noise pattern and the msg1 wire format.
// 0: reserved (rejected).
// 1: Noise IK.
// 2: Noise IKhfs (hybrid post-quantum ML-KEM-768).
// 3+: reserved for future use.
type HandshakePattern byte

const (
	NoiseIK        HandshakePattern = 1
	NoiseIKnossPSK HandshakePattern = 2
)
