package tcp

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"time"

	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
	transport "tungo/internal/transport/tcp"

	"golang.org/x/crypto/chacha20poly1305"
)

// errEpochExhausted is returned when server signals epoch exhaustion.
// Client should reconnect with a fresh handshake.
var errEpochExhausted = errors.New("epoch exhausted; reconnect required")

type transportRekey interface {
	ObservePeerEpoch(epoch uint16)
	HandleRekeyAck(carrierEpoch uint16, plaindata []byte) (ok bool, err error)
}

type transportHandler struct {
	ctx          context.Context
	reader       io.Reader
	writer       io.Writer
	crypto       chacha20.Crypto
	rekey        transportRekey
	egress       sender
	lastRecvNano atomic.Int64
	pingBuf      []byte
	mtu          int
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
	t := &transportHandler{
		ctx:    ctx,
		reader: reader,
		writer: writer,
		crypto: crypto,
		rekey:  rekey,
		egress: egress,
		pingBuf: make(
			[]byte,
			chacha20.TCPEpochPrefixSize+servicepacket.HeaderLen,
			chacha20.TCPEpochPrefixSize+servicepacket.HeaderLen+chacha20poly1305.Overhead,
		),
		mtu: mtu,
	}
	t.lastRecvNano.Store(time.Now().UnixNano())
	return t
}

func (t *transportHandler) HandleTransport() error {
	go t.keepaliveLoop()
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

			payload, carrierEpoch, payloadErr := t.crypto.Decrypt(buffer[:n])
			if payloadErr != nil {
				slog.Warn("failed to decrypt data", "err", payloadErr)
				return payloadErr
			}
			t.rekey.ObservePeerEpoch(carrierEpoch)

			t.lastRecvNano.Store(time.Now().UnixNano())

			if spType, spOk := servicepacket.Parse(payload); spOk {
				switch spType {
				case servicepacket.EpochExhausted:
					slog.Warn("received EpochExhausted from server, initiating reconnect")
					return errEpochExhausted
				case servicepacket.RekeyAckV3:
					if _, err := t.rekey.HandleRekeyAck(carrierEpoch, payload); err != nil {
						slog.Error("rekey ack install/apply failed", "err", err)
						return err
					}
					continue
				default:
					// ignore unknown service_packet packets (including Pong — recv timer already reset above)
					continue
				}
			}
			if _, writeErr := t.writer.Write(payload); writeErr != nil {
				slog.Error("failed to write to TUN", "err", writeErr)
				return writeErr
			}
		}
	}
}

func (t *transportHandler) keepaliveLoop() {
	ticker := time.NewTicker(settings.PingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-ticker.C:
			lastRecv := time.Unix(0, t.lastRecvNano.Load())
			if time.Since(lastRecv) > settings.PingInterval {
				t.sendPing()
			}
		}
	}
}

func (t *transportHandler) sendPing() {
	payload := t.pingBuf[chacha20.TCPEpochPrefixSize:]
	if err := servicepacket.Encode(servicepacket.Ping, payload); err != nil {
		slog.Warn("keepalive failed to encode ping", "err", err)
		return
	}
	if err := t.egress.Send(t.pingBuf[:]); err != nil {
		slog.Warn("keepalive failed to send ping", "err", err)
	}
}
