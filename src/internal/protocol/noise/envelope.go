package noise

import (
	"crypto/mlkem"
	"crypto/rand"

	"golang.org/x/crypto/curve25519"
)

// msg1 wire format: [pattern (1)] [noise_msg1] [MAC1 (16)] [MAC2 (16)]
const (
	// patternSize is the size of the handshake pattern prefix.
	patternSize = 1

	// IKEphemeralSize is the size of the IK ephemeral public key.
	IKEphemeralSize = curve25519.PointSize

	// IKnossEphemeralSize is the size of the IKnoss ephemeral encapsulation key.
	IKnossEphemeralSize = mlkem.EncapsulationKeySize1024

	envelopeOverhead = patternSize + MAC1Size + MAC2Size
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

func unsealMsg1(sealedMsg1, serverPublicKey []byte, pattern HandshakePattern) (msg1Envelope, error) {
	keySize, err := ephemeralKeySize(pattern)
	if err != nil {
		return msg1Envelope{}, err
	}
	if len(sealedMsg1) < envelopeOverhead+keySize {
		return msg1Envelope{}, ErrMsgTooShort
	}
	// cut off the pattern header
	sealedMsg1 = sealedMsg1[patternSize:]
	msg1Len := len(sealedMsg1) - MAC1Size - MAC2Size
	msg1 := sealedMsg1[:msg1Len]
	mac1 := sealedMsg1[msg1Len : msg1Len+MAC1Size]
	if !VerifyMAC1(msg1, mac1, serverPublicKey, pattern) {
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

func ephemeralKeySize(pattern HandshakePattern) (int, error) {
	switch pattern {
	case NoiseIK:
		return IKEphemeralSize, nil
	case NoiseIKnossPSK:
		return IKnossEphemeralSize, nil
	default:
		return 0, ErrUnsupportedHandshakePattern
	}
}
