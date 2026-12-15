package tcp

import (
	"context"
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

type serviceHandler interface {
	Handle(carrierEpoch uint16, plaintext []byte) (bool, error)
}

type transportHandler struct {
	ctx            context.Context
	reader         io.Reader
	writer         io.Writer
	crypto         chacha20.Crypto
	egress         sender
	lastRecvNano   atomic.Int64
	pingBuf        []byte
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
	t := &transportHandler{
		ctx:    ctx,
		reader: reader,
		writer: writer,
		crypto: crypto,
		egress: egress,
		pingBuf: make(
			[]byte,
			chacha20.TCPEpochPrefixSize+servicepacket.HeaderLen,
			chacha20.TCPEpochPrefixSize+servicepacket.HeaderLen+chacha20poly1305.Overhead,
		),
		rekey:          rekey,
		serviceHandler: serviceHandler,
		mtu:            mtu,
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

			plaintext, epoch, payloadErr := t.crypto.Decrypt(buffer[:n])
			if payloadErr != nil {
				slog.Warn("failed to decrypt data", "err", payloadErr)
				return payloadErr
			}
			t.lastRecvNano.Store(time.Now().UnixNano())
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
	n, err := servicepacket.Put(t.pingBuf[chacha20.TCPEpochPrefixSize:], servicepacket.Ping, nil)
	if err != nil {
		slog.Warn("keepalive failed to encode ping", "err", err)
		return
	}
	if err := t.egress.Send(t.pingBuf[:chacha20.TCPEpochPrefixSize+n]); err != nil {
		slog.Warn("keepalive failed to send ping", "err", err)
	}
}
