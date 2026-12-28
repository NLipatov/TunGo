package tcp

import (
	"context"
	"errors"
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
	tun            io.Reader // abstraction over TUN device
	sender         sender
	rekeyInit      rekeyInitiator
	allowedSources map[netip.Addr]struct{}
	mtu            int
	rekeyBuffer    [fragment.MaxFragmentedMessageSize + chacha20.TCPOverhead +
		servicepacket.HeaderLen + fragment.FragmentHeaderSize]byte
}

func newTunHandler(ctx context.Context,
	tun io.Reader,
	sender sender,
	rekeyInit rekeyInitiator,
	allowedSources map[netip.Addr]struct{},
	mtu int,
) *tunHandler {
	return &tunHandler{
		ctx:            ctx,
		tun:            tun,
		sender:         sender,
		rekeyInit:      rekeyInit,
		allowedSources: allowedSources,
		mtu:            mtu,
	}
}

func (t *tunHandler) HandleTun() error {
	buffer := make([]byte, t.mtu)
	for {
		select {
		case <-t.ctx.Done():
			return nil
		default:
			n, err := t.tun.Read(buffer)
			if err != nil {
				if t.ctx.Err() != nil {
					return nil
				}
				slog.Error("failed to read from TUN", "err", err)
				return err
			}

			if len(t.allowedSources) > 0 && !ip.IsAllowedSource(buffer[:n], t.allowedSources) {
				continue
			}
			if err := t.sender.Send(buffer[:n]); err != nil {
				if errors.Is(err, transport.ErrSendQueueFull) {
					slog.Debug("write to TCP failed, packet dropped", "err", err)
					continue
				}
				slog.Error("write to TCP failed", "err", err)
				return err
			}
			servicePayload, ok, err := t.rekeyInit.MaybeBuildRekeyInit(
				time.Now().UTC(),
				t.rekeyBuffer[:],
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
					n, err := servicepacket.Put(t.rekeyBuffer[:], servicepacket.Fragment, fragment)
					if err != nil {
						slog.Warn("failed to encode rekey init fragment", "err", err)
						break
					}
					if err := t.sender.SendControl(t.rekeyBuffer[:n], nil); err != nil {
						slog.Warn("failed to send rekey init", "err", err)
						break
					}
				}
			}
		}
	}
}
