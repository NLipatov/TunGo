package tcp

import (
	"context"
	"io"
	"log/slog"

	"tungo/internal/protocol/chacha20"
	transport "tungo/internal/transport/tcp"
)

type serviceHandler interface {
	Handle(carrierEpoch uint16, plaintext []byte) (bool, error)
}

type activityTracker interface {
	MarkActive()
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
	t := &transportHandler{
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
	return t
}

func (t *transportHandler) HandleTransport() error {
	buffer := make([]byte, transport.FrameBudget(t.mtu))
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
				slog.Warn("read from TCP failed", "err", readErr)
				return readErr
			}

			if n < chacha20.TCPOverhead ||
				n > transport.FrameBudget(t.mtu) {
				continue
			}

			plaintext, epoch, payloadErr := t.crypto.Decrypt(buffer[:n])
			if payloadErr != nil {
				slog.Warn("failed to decrypt data", "err", payloadErr)
				return payloadErr
			}
			t.activityTracker.MarkActive()
			t.rekey.ObservePeerEpoch(epoch)
			if handled, err := t.serviceHandler.Handle(epoch, plaintext); handled {
				if err == nil {
					continue
				}
				return err
			}
			if _, err := t.writer.Write(plaintext); err != nil {
				slog.Error("failed to write to TUN", "err", err)
				return err
			}
		}
	}
}
