package tcp

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"time"

	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/ip"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/transport/fragment"
	transport "tungo/internal/transport/tcp"
)

type rekeyInitiator interface {
	MaybeBuildRekeyInit(now time.Time, dst []byte) (payload []byte, ok bool, err error)
}

type tunHandler struct {
	ctx            context.Context
	reader         io.Reader // abstraction over TUN device
	egress         sender
	rekeyInit      rekeyInitiator
	allowedSources map[netip.Addr]struct{}
	mtu            int
	rekeyBuffer    [fragment.MaxFragmentedMessageSize + chacha20.TCPOverhead +
		servicepacket.HeaderLen + fragment.FragmentHeaderSize]byte
}

func newTunHandler(ctx context.Context,
	reader io.Reader,
	egress sender,
	rekeyInit rekeyInitiator,
	allowedSources map[netip.Addr]struct{},
	mtu int,
) *tunHandler {
	return &tunHandler{
		ctx:            ctx,
		reader:         reader,
		egress:         egress,
		rekeyInit:      rekeyInit,
		allowedSources: allowedSources,
		mtu:            mtu,
	}
}

func (t *tunHandler) HandleTun() error {
	buffer := make([]byte, transport.FrameBudget(t.mtu))
	payload := buffer[chacha20.TCPEpochPrefixSize : t.mtu+chacha20.TCPEpochPrefixSize]
	for {
		select {
		case <-t.ctx.Done():
			return nil
		default:
			n, err := t.reader.Read(payload)
			if err != nil {
				if t.ctx.Err() != nil {
					return nil
				}
				slog.Error("failed to read from TUN", "err", err)
				return err
			}

			if len(t.allowedSources) > 0 && !ip.IsAllowedSource(payload[:n], t.allowedSources) {
				continue
			}

			// Pass buffer including the 2-byte epoch prefix reservation.
			if err := t.egress.Send(buffer[:chacha20.TCPEpochPrefixSize+n]); err != nil {
				slog.Error("write to TCP failed", "err", err)
				return err
			}
			servicePayload, ok, err := t.rekeyInit.MaybeBuildRekeyInit(
				time.Now().UTC(),
				t.rekeyBuffer[chacha20.TCPEpochPrefixSize:],
			)
			if err != nil {
				slog.Warn("failed to prepare rekey init", "err", err)
				continue
			}
			if ok {
				fragments, err := fragment.Split(servicePayload, transport.ServicePacketBudget(t.mtu))
				if err != nil {
					slog.Warn("failed to split rekey init", "err", err)
					continue
				}
				for _, fragment := range fragments {
					if err := servicepacket.Encode(servicepacket.Fragment, t.rekeyBuffer[chacha20.TCPEpochPrefixSize:]); err != nil {
						slog.Warn("failed to encode service packet header for rekey init", "err", err)
						break
					}
					n := copy(t.rekeyBuffer[chacha20.TCPEpochPrefixSize+servicepacket.HeaderLen:], fragment)
					if err := t.egress.Send(t.rekeyBuffer[:chacha20.TCPEpochPrefixSize+servicepacket.HeaderLen+n]); err != nil {
						slog.Warn("failed to send rekey init", "err", err)
						break
					}
				}
			}
		}
	}
}
