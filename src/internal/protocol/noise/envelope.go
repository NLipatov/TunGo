package noise

const (
	// versionSize is the size of the handshake version prefix.
	versionSize = 1

	// minMsg1Size is the minimum size of Noise IK msg1.
	// ephemeral (32) + encrypted_static (32+16) = 80 bytes minimum
	minMsg1Size = 80

	// minTotalSize is the minimum total size including MACs (without version prefix).
	minTotalSize = minMsg1Size + MAC1Size + MAC2Size

	// minTotalSizeWithVersion is the minimum total size including version prefix and MACs.
	// Wire format: [version (1)] [noise_msg1 (≥80)] [MAC1 (16)] [MAC2 (16)]
	minTotalSizeWithVersion = versionSize + minTotalSize
)

// wrapClientMsg prepends the handshake version byte to msg1WithMAC.
// Wire format: [version (1)] [noise_msg1] [MAC1 (16)] [MAC2 (16)]
func wrapClientMsg(msg []byte) []byte {
	result := make([]byte, versionSize+len(msg))
	result[0] = byte(NoiseIK)
	copy(result[versionSize:], msg)
	return result
}

// unwrapClientMsg validates the minimum msg1 size and the handshake version byte,
// and returns msg1WithMAC without the version byte.
// Wire format: [version (1)] [noise_msg1 (≥80)] [MAC1 (16)] [MAC2 (16)]
// This MUST be called BEFORE MAC1 verification.
func unwrapClientMsg(raw []byte) ([]byte, error) {
	if len(raw) < minTotalSizeWithVersion {
		return nil, ErrMsgTooShort
	}
	switch HandshakePattern(raw[0]) {
	case NoiseIK:
	default:
		return nil, ErrUnknownHandshakeVersion
	}
	return raw[versionSize:], nil
}
