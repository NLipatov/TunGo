package tcp

import "errors"

var (
	ErrInvalidLengthPrefixHeader = errors.New("invalid length prefix header")
	ErrZeroLengthFrame           = errors.New("zero length frame")
	ErrMaxFrameSizeExceeded      = errors.New("max frame size exceeded")
	ErrSendQueueFull             = errors.New("send queue full")
	ErrEncryptionFailed          = errors.New("failed to encrypt data")
	ErrWriteFailed               = errors.New("failed to write data")
	ErrSenderClosed              = errors.New("sender is closed")
)
