package noise

import (
	"crypto/rand"
)

const (
	// patternSize is the size of the handshake pattern prefix.
	patternSize = 1

	// minMsg1Size is the minimum size of Noise msg1.
	// ephemeral (32) + encrypted_static (32+16) = 80 bytes minimum
	minMsg1Size = 80

	// minTotalSize is the minimum total size including MACs (without pattern).
	minTotalSize = minMsg1Size + MAC1Size + MAC2Size

	// minSealedMsg1Size is the minimum total size including pattern and MACs.
	// Wire format: [pattern (1)] [noise_msg1 (≥80)] [MAC1 (16)] [MAC2 (16)]
	minSealedMsg1Size = patternSize + minTotalSize
)

type msg1Envelope struct {
	pattern HandshakePattern
	msg1    []byte
	mac1    []byte
	mac2    []byte
}

func sealMsg1(msg1, serverPub, cookie []byte, pattern HandshakePattern) []byte {
	payload := make([]byte, patternSize+len(msg1)+MAC1Size+MAC2Size)
	payload[0] = byte(pattern)
	copy(payload[patternSize:], msg1)
	mac1 := ComputeMAC1(msg1, serverPub, pattern)
	copy(payload[patternSize+len(msg1):], mac1)
	mac2 := payload[patternSize+len(msg1)+MAC1Size:]
	if len(cookie) == 0 {
		_, _ = rand.Read(mac2)
	} else {
		copy(mac2, ComputeMAC2(msg1, mac1, cookie, pattern))
	}
	return payload
}

func unsealMsg1(sealedMsg1, serverPub []byte) (msg1Envelope, error) {
	if len(sealedMsg1) < minSealedMsg1Size {
		return msg1Envelope{}, ErrMsgTooShort
	}
	pattern := HandshakePattern(sealedMsg1[0])
	switch pattern {
	case NoiseIK, NoiseIKhfs:
	default:
		return msg1Envelope{}, ErrUnsupportedHandshakePattern
	}
	// cut off the pattern header
	sealedMsg1 = sealedMsg1[patternSize:]
	msg1Len := len(sealedMsg1) - MAC1Size - MAC2Size
	msg1 := sealedMsg1[:msg1Len]
	mac1 := sealedMsg1[msg1Len : msg1Len+MAC1Size]
	if !VerifyMAC1(msg1, mac1, serverPub, pattern) {
		return msg1Envelope{}, ErrInvalidMAC1
	}
	mac2 := sealedMsg1[msg1Len+MAC1Size : msg1Len+MAC1Size+MAC2Size]
	return msg1Envelope{
		pattern: pattern,
		msg1:    msg1,
		mac1:    mac1,
		mac2:    mac2,
	}, nil
}
