package udp

import (
	"context"
	"fmt"
	"io"

	"tungo/internal/protocol/chacha20"
)

type conn interface {
	Datagrams() ([][]byte, error)
}

type serviceHandler interface {
	Handle(carrierEpoch uint16, plaintext []byte) (bool, error)
}

type transportHandler struct {
	ctx             context.Context
	conn            conn
	tun             io.Writer
	crypto          chacha20.Crypto
	rekey           rekeySession
	serviceHandler  serviceHandler
	activityTracker activityTracker
}

type activityTracker interface {
	MarkActive()
}

func newTransportHandler(
	ctx context.Context,
	conn conn,
	tun io.Writer,
	crypto chacha20.Crypto,
	rekey rekeySession,
	serviceHandler serviceHandler,
	activityTracker activityTracker,
) *transportHandler {
	return &transportHandler{
		ctx:             ctx,
		conn:            conn,
		tun:             tun,
		crypto:          crypto,
		rekey:           rekey,
		serviceHandler:  serviceHandler,
		activityTracker: activityTracker,
	}
}

func (t *transportHandler) HandleTransport() error {
	for {
		select {
		case <-t.ctx.Done():
			return nil
		default:
			datagrams, err := t.conn.Datagrams()
			if err != nil {
				if t.ctx.Err() != nil {
					return nil
				}
				return err
			}
			for _, datagram := range datagrams {
				if _, err := t.handleDatagram(datagram); err != nil {
					return err
				}
			}
		}
	}
}

func (t *transportHandler) handleDatagram(ciphertext []byte) (int, error) {
	if len(ciphertext) < 2 {
		return 0, nil
	}

	plaintext, epoch, decryptionErr := t.crypto.Decrypt(ciphertext)
	if decryptionErr != nil {
		// Drop undecryptable packets without terminating session.
		// If session is truly broken, keepalive timeout will detect it.
		// This makes client resilient to packet corruption and garbage injection.
		return 0, nil
	}
	t.activityTracker.MarkActive()
	t.rekey.ObservePeerEpoch(epoch)
	t.rekey.ActivateSendEpoch(epoch)
	if handled, err := t.serviceHandler.Handle(epoch, plaintext); handled {
		return 0, err
	}
	_, writeErr := t.tun.Write(plaintext)
	if writeErr != nil {
		if t.ctx.Err() != nil {
			return 0, nil
		}
		return 0, fmt.Errorf("failed to write to TUN: %s", writeErr)
	}
	return len(plaintext), nil
}
