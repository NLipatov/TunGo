package udp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"tungo/internal/client/stopwatch"
	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/transport/fragment"
	udptransport "tungo/internal/transport/udp"

	"golang.org/x/crypto/chacha20poly1305"
)

type transportRekey interface {
	ObservePeerEpoch(epoch uint16)
	ActivateSendEpoch(epoch uint16)
	HandleRekeyAck(carrierEpoch uint16, plaindata []byte) (ok bool, err error)
}

type transportHandler struct {
	ctx            context.Context
	reader         io.Reader
	writer         io.Writer
	crypto         chacha20.Crypto
	rekey          transportRekey
	egress         sender
	lastPingSentAt time.Time
	pingBuf        []byte
	readActivity   *stopwatch.Stopwatch
	assembler      fragment.Assembler
	mtu            int
}

func newTransportHandler(
	ctx context.Context,
	reader io.Reader,
	writer io.Writer,
	crypto chacha20.Crypto,
	rekey transportRekey,
	egress sender,
	mtu int,
) *transportHandler {
	const pingLen = udpPayloadOffset + 3
	return &transportHandler{
		ctx:          ctx,
		reader:       reader,
		writer:       writer,
		crypto:       crypto,
		rekey:        rekey,
		egress:       egress,
		pingBuf:      make([]byte, pingLen, pingLen+chacha20poly1305.Overhead),
		readActivity: stopwatch.New(),
		mtu:          mtu,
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

	decrypted, carrierEpoch, decryptionErr := t.crypto.Decrypt(pkt)
	if decryptionErr != nil {
		// Drop undecryptable packets without terminating session.
		// If session is truly broken, keepalive timeout will detect it.
		// This makes client resilient to packet corruption and garbage injection.
		return 0, nil
	}
	t.readActivity.Reset()

	// Authentication proves the peer epoch; UDP uses the same event to promote send.
	t.rekey.ObservePeerEpoch(carrierEpoch)
	t.rekey.ActivateSendEpoch(carrierEpoch)

	if handled, err := t.handleControlplane(carrierEpoch, decrypted); handled {
		return 0, err
	}

	_, writeErr := t.writer.Write(decrypted)
	if writeErr != nil {
		if t.ctx.Err() != nil {
			return 0, nil
		}
		return 0, fmt.Errorf("failed to write to TUN: %s", writeErr)
	}
	return len(decrypted), nil
}

// errEpochExhausted is returned when server signals epoch exhaustion.
// Client should reconnect with a fresh handshake.
var errEpochExhausted = errors.New("epoch exhausted; reconnect required")

func (t *transportHandler) handleControlplane(
	carrierEpoch uint16,
	plaintext []byte,
) (handled bool, err error) {
	spType, spOk := servicepacket.Parse(plaintext)
	if !spOk {
		return false, nil
	}

	switch spType {
	case servicepacket.EpochExhausted:
		// Server cannot create new epochs - reconnect immediately.
		slog.Warn("received EpochExhausted from server, initiating reconnect")
		return true, errEpochExhausted
	case servicepacket.RekeyAckV3:
		if _, err := t.rekey.HandleRekeyAck(carrierEpoch, plaintext); err != nil {
			slog.Error("rekey ack install/apply failed", "err", err)
			return true, err
		}
		return true, nil
	case servicepacket.Fragment:
		assembled, done, err := t.assembler.Assemble(plaintext[servicepacket.HeaderLen:])
		if err != nil || !done {
			return true, nil
		}
		if kind, ok := servicepacket.Parse(assembled); !ok || kind == servicepacket.Fragment {
			return true, nil
		}
		return t.handleControlplane(carrierEpoch, assembled)
	default:
		// ignore unknown service_packet packets (including Pong — recv timer already reset above)
		return true, nil
	}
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
	payload := t.pingBuf[udpPayloadOffset:]
	if err := servicepacket.Encode(servicepacket.Ping, payload); err != nil {
		return
	}
	if err := t.egress.Send(t.pingBuf[:]); err != nil {
		return
	}
	t.lastPingSentAt = time.Now()
}
