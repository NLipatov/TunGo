package udp

import "errors"

var (
	ErrReadFailed       = errors.New("read failed")
	ErrWriteFailed      = errors.New("write failed")
	ErrEncryptionFailed = errors.New("failed to encrypt data")
)
