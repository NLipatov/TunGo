package tcp

import (
	"context"
	"io"
	"net/netip"
	"tungo/internal/client/control"
	"tungo/internal/client/keepalive"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/transport/fragment"
	tcptransport "tungo/internal/transport/tcp"
)

type sender interface {
	Send(plaintext []byte) error
	SendControl(plaintext []byte, after func()) error
}

type rekeySession interface {
	rekeyInitiator

	ObservePeerEpoch(epoch uint16)
	HandleRekeyAck(epoch uint16, plaindata []byte) (ok bool, err error)
}

// Client moves packets between a TUN device and a TCP-style transport.
type Client struct {
	ctx       context.Context
	tun       *tunHandler
	transport *transportHandler
	keepalive *keepalive.Keepalive
	sender    *tcptransport.Sender
}

// New builds the complete client packet loop used by TCP, WS, and WSS.
func New(
	ctx context.Context,
	conn *tcptransport.FramedConn,
	tun io.ReadWriter,
	crypto chacha20.Crypto,
	rekey rekeySession,
	allowedSources map[netip.Addr]struct{},
	mtu int,
	probes <-chan struct{},
) *Client {
	sender := tcptransport.NewSender(conn, crypto, mtu)
	ka := keepalive.New(
		ctx,
		sender,
		make([]byte, servicepacket.HeaderLen),
		0,
		probes,
	)
	tunHandler := newTunHandler(ctx, tun, sender, rekey, allowedSources, mtu)
	serviceHandler := control.NewHandler(&fragment.Assembler{}, rekey)
	transportHandler := newTransportHandler(ctx, conn, tun, crypto, rekey, serviceHandler, mtu, ka)
	return &Client{
		ctx:       ctx,
		tun:       tunHandler,
		transport: transportHandler,
		keepalive: ka,
		sender:    sender,
	}
}

// Run moves packets in both directions until the context is cancelled or one
// direction fails.
func (c *Client) Run() error {
	defer func() { _ = c.sender.Close() }()
	errCh := make(chan error, 4)
	go func() { errCh <- c.tun.HandleTun() }()
	go func() { errCh <- c.transport.HandleTransport() }()
	go func() { errCh <- c.keepalive.Watch() }()
	go func() { errCh <- c.sender.Run() }()

	select {
	case <-c.ctx.Done():
		return c.ctx.Err()
	case err := <-errCh:
		return err
	}
}
