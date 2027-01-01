package session

import "errors"

var (
	ErrNotFound   = errors.New("session not found")
	ErrPeerClosed = errors.New("peer closed")
)
