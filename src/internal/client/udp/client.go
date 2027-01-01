package udp

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"tungo/internal/client/control"
	"tungo/internal/client/keepalive"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/transport/fragment"
	udptransport "tungo/internal/transport/udp"
	"tungo/internal/tun"
)

type rekeySession interface {
	rekeyInitiator
	ObservePeerEpoch(epoch uint16)
	ActivateSendEpoch(epoch uint16)
	HandleRekeyAck(epoch uint16, plaintext []byte) (ok bool, err error)
}

// Client moves packets between a TUN device and a UDP transport.
type Client struct {
	ctx       context.Context
	tun       *tunHandler
	transport *transportHandler
	keepalive *keepalive.Keepalive
}

const (
	writeDeadline  = time.Second
	readBufferSize = 4 * 1024 * 1024 // 4 MiB
)

// New builds the complete client UDP packet loop.
func New(
	ctx context.Context,
	conn *net.UDPConn,
	tun tun.Device,
	crypto chacha20.Crypto,
	rekey rekeySession,
	allowedSources map[netip.Addr]struct{},
	mtu int,
	probes <-chan struct{},
) *Client {
	// The default buffer overflows when packets arrive in bursts.
	// A failure only costs speed: the system may limit the size.
	if err := conn.SetReadBuffer(readBufferSize); err != nil {
		slog.Debug("failed to set the UDP read buffer", "err", err)
	}
	udpTransport := udptransport.NewClientConn(conn, writeDeadline, mtu)
	sender := udptransport.NewSender(udpTransport, crypto, mtu)
	ka := keepalive.New(
		ctx,
		sender,
		make([]byte, servicepacket.HeaderLen),
		0,
		probes,
	)
	tunHandler := newTunHandler(ctx, tun, sender, rekey, allowedSources, mtu)
	serviceHandler := control.NewHandler(&fragment.Assembler{}, rekey)
	transportHandler := newTransportHandler(ctx, udpTransport, tun, crypto, rekey, serviceHandler, mtu, ka)
	return &Client{
		ctx:       ctx,
		tun:       tunHandler,
		transport: transportHandler,
		keepalive: ka,
	}
}

// Run moves packets in both directions until the context is cancelled or one
// direction fails.
func (c *Client) Run() error {
	errCh := make(chan error, 3)
	go func() { errCh <- c.tun.HandleTun() }()
	go func() { errCh <- c.transport.HandleTransport() }()
	go func() { errCh <- c.keepalive.Watch() }()

	select {
	case <-c.ctx.Done():
		return c.ctx.Err()
	case err := <-errCh:
		return err
	}
}
