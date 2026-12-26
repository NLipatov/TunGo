package udp

import (
	"context"
	"fmt"
	"io"

	"tungo/internal/protocol/chacha20"
	udptransport "tungo/internal/transport/udp"
)

type serviceHandler interface {
	Handle(carrierEpoch uint16, plaintext []byte) (bool, error)
}

type transportHandler struct {
	ctx             context.Context
	reader          io.Reader
	writer          io.Writer
	crypto          chacha20.Crypto
	egress          sender
	rekey           rekeySession
	serviceHandler  serviceHandler
	mtu             int
	activityTracker activityTracker
}

type activityTracker interface {
	MarkActive()
}

func newTransportHandler(
	ctx context.Context,
	reader io.Reader,
	writer io.Writer,
	crypto chacha20.Crypto,
	egress sender,
	rekey rekeySession,
	serviceHandler serviceHandler,
	mtu int,
	activityTracker activityTracker,
) *transportHandler {
	return &transportHandler{
		ctx:             ctx,
		reader:          reader,
		writer:          writer,
		crypto:          crypto,
		egress:          egress,
		rekey:           rekey,
		serviceHandler:  serviceHandler,
		mtu:             mtu,
		activityTracker: activityTracker,
	}
}

func (t *transportHandler) HandleTransport() error {
	buffer := make([]byte, udptransport.FrameBudget(t.mtu))
	for {
		select {
		case <-t.ctx.Done():
			return nil
		default:
			n, readErr := t.reader.Read(buffer[:])
			if readErr != nil {
				if t.ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("could not read a packet from adapter: %v", readErr)
			}
			_, err := t.handleDatagram(buffer[:n])
			if err != nil {
				return err
			}
		}
	}
}

func (t *transportHandler) handleDatagram(pkt []byte) (int, error) {
	if len(pkt) < 2 {
		return 0, nil
	}

	plaintext, epoch, decryptionErr := t.crypto.Decrypt(pkt)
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
	_, writeErr := t.writer.Write(plaintext)
	if writeErr != nil {
		if t.ctx.Err() != nil {
			return 0, nil
		}
		return 0, fmt.Errorf("failed to write to TUN: %s", writeErr)
	}
	return len(plaintext), nil
}
