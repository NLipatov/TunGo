package udp

import "errors"

var (
	ErrWriteFailed      = errors.New("write failed")
	ErrEncryptionFailed = errors.New("failed to encrypt data")
)
