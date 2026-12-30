package udp

import "errors"

var (
	ErrSendQueueFull    = errors.New("send queue full")
	ErrEncryptionFailed = errors.New("failed to encrypt data")
	ErrSenderClosed     = errors.New("sender is closed")
)
