package udp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/ip"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/transport/fragment"
	udptransport "tungo/internal/transport/udp"
	"tungo/internal/tun"
)

type sender interface {
	Send(plaintext []byte) error
	Append(plaintext []byte) error
	Flush() error
}

type rekeyInitiator interface {
	MaybeBuildRekeyInit(now time.Time, dst []byte) (payload []byte, ok bool, err error)
}

type tunHandler struct {
	ctx            context.Context
	tun            tun.Device
	sender         sender
	allowedSources map[netip.Addr]struct{}
	rekeyBuffer    [fragment.MaxFragmentedMessageSize + chacha20.UDPOverhead +
		servicepacket.HeaderLen + fragment.FragmentHeaderSize]byte
	rekeyInit rekeyInitiator
	mtu       int
}

func newTunHandler(ctx context.Context,
	tun tun.Device,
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

// HandleTun reads packets from the TUN and sends them to the server in batches.
func (t *tunHandler) HandleTun() error {
	buffer := make([]byte, t.mtu)
	// maxReads limits how many packets are read before pending batches are flushed,
	// so under constant load no packet waits indefinitely.
	const maxReads = 64
	reads, pending := 0, false
	// Main loop to read from TUN and send data
	for {
		if t.ctx.Err() != nil {
			return nil
		}
		var n int
		var err error
		switch {
		case !pending:
			// No batch is pending, so a blocking read delays nothing.
			reads = 0
			n, err = t.tun.Read(buffer)
			if err != nil {
				if t.ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("could not read a packet from TUN: %w", err)
			}
		case reads >= maxReads:
			if err := t.checkSend(t.sender.Flush()); err != nil {
				return err
			}
			pending = false
			continue
		default:
			n, err = t.tun.TryRead(buffer)
			if err != nil {
				if err := t.checkSend(t.sender.Flush()); err != nil {
					return err
				}
				pending = false
				continue
			}
		}
		reads++
		if n > 0 && (len(t.allowedSources) == 0 || ip.IsAllowedSource(buffer[:n], t.allowedSources)) {
			if err := t.checkSend(t.sender.Append(buffer[:n])); err != nil {
				return err
			}
			pending = true
		}
		t.maybeRekey()
	}
}

func (t *tunHandler) maybeRekey() {
	servicePacket, ok, err := t.rekeyInit.MaybeBuildRekeyInit(time.Now().UTC(), t.rekeyBuffer[:])
	if err != nil {
		slog.Warn("failed to prepare rekey init", "err", err)
		return
	}
	if ok {
		fragments, err := fragment.Split(
			servicePacket,
			udptransport.ServicePacketBudget(t.mtu),
		)
		if err != nil {
			slog.Warn("failed to split rekey init", "err", err)
			return
		}
		for _, fragment := range fragments {
			n, err := servicepacket.Put(t.rekeyBuffer[:], servicepacket.Fragment, fragment)
			if err != nil {
				slog.Warn("failed to encode rekey init fragment", "err", err)
				break
			}
			if err := t.sender.Send(t.rekeyBuffer[:n]); err != nil {
				slog.Warn("failed to send rekey init", "err", err)
			}
		}
	}
}

func (t *tunHandler) checkSend(err error) error {
	if err == nil || t.ctx.Err() != nil {
		return nil
	}
	if _, ok := errors.AsType[net.Error](err); ok {
		// Transient socket error (e.g. WSAENOBUFS) — packet lost, socket is fine.
		slog.Warn("transient write error, packet dropped", "err", err)
		return nil
	}
	return fmt.Errorf("could not send packet to transport: %w", err)
}
