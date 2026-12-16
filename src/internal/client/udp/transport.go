package udp

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"time"

	"tungo/internal/client/stopwatch"
	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
	udptransport "tungo/internal/transport/udp"

	"golang.org/x/crypto/chacha20poly1305"
)

type serviceHandler interface {
	Handle(carrierEpoch uint16, plaintext []byte) (bool, error)
}

type transportHandler struct {
	ctx            context.Context
	reader         io.Reader
	writer         io.Writer
	crypto         chacha20.Crypto
	egress         sender
	lastPingSentAt time.Time
	pingBuf        []byte
	readActivity   *stopwatch.Stopwatch
	rekey          rekeySession
	serviceHandler serviceHandler
	mtu            int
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
) *transportHandler {
	const pingLen = chacha20.UDPPayloadOffset + servicepacket.HeaderLen
	return &transportHandler{
		ctx:            ctx,
		reader:         reader,
		writer:         writer,
		crypto:         crypto,
		egress:         egress,
		pingBuf:        make([]byte, pingLen, pingLen+chacha20poly1305.Overhead),
		readActivity:   stopwatch.New(),
		rekey:          rekey,
		serviceHandler: serviceHandler,
		mtu:            mtu,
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
	t.readActivity.Reset()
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

func (t *transportHandler) checkLiveness() error {
	idleFor := t.readActivity.Elapsed()
	if idleFor > settings.PingRestartTimeout {
		return fmt.Errorf("server unreachable (no data for %s)", settings.PingRestartTimeout)
	}
	if idleFor > settings.PingInterval &&
		time.Since(t.lastPingSentAt) > settings.PingInterval {
		t.sendPing()
	}
	return nil
}

func (t *transportHandler) sendPing() {
	n, err := servicepacket.Put(t.pingBuf[chacha20.UDPPayloadOffset:], servicepacket.Ping, nil)
	if err != nil {
		slog.Warn("keepalive failed to encode ping", "err", err)
		return
	}
	if err := t.egress.Send(t.pingBuf[:chacha20.UDPPayloadOffset+n]); err != nil {
		return
	}
	t.lastPingSentAt = time.Now()
}
