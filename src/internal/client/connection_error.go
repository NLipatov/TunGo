package client

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
)

type ConnectionStage uint8

const (
	StageDial ConnectionStage = iota
	StageTLS
	StageWebSocket
	StageVPNHandshake
)

func (s ConnectionStage) String() string {
	switch s {
	case StageDial:
		return "transport dial"
	case StageTLS:
		return "TLS handshake"
	case StageWebSocket:
		return "WebSocket upgrade"
	case StageVPNHandshake:
		return "VPN handshake"
	default:
		return "connection"
	}
}

// ConnectionError wraps the original error; Error does not redact its message.
type ConnectionError struct {
	Stage ConnectionStage
	Err   error
}

func (e *ConnectionError) Error() string { return fmt.Sprintf("%s: %v", e.Stage, e.Err) }
func (e *ConnectionError) Unwrap() error { return e.Err }

func atConnectionStage(stage ConnectionStage, err error) error {
	if err == nil {
		return nil
	}
	// Keep a TLS failure from being relabeled as a WebSocket failure.
	var staged *ConnectionError
	if errors.As(err, &staged) {
		return err
	}
	return &ConnectionError{Stage: stage, Err: err}
}

type connectionStageKey struct{}

func setConnectionStage(ctx context.Context, stage ConnectionStage) {
	if current, ok := ctx.Value(connectionStageKey{}).(*atomic.Uint32); ok {
		current.Store(uint32(stage))
	}
}
