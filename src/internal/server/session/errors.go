package session

import "errors"

var (
	ErrNotFound       = errors.New("session not found")
	ErrInvalidPeer    = errors.New("invalid peer")
	ErrTransportWrite = errors.New("transport write failed")
	ErrEncryption     = errors.New("encryption failed")
	ErrPeerClosed     = errors.New("peer closed")
)
