package tcp

import (
	"context"
	"io"
	"net/netip"
	"tungo/internal/client/control"
	"tungo/internal/client/packetsender"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/transport/fragment"
)

type sender interface {
	Send([]byte) error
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
}

// New builds the complete client packet loop used by TCP, WS, and WSS.
func New(
	ctx context.Context,
	transport io.ReadWriteCloser,
	tun io.ReadWriter,
	crypto chacha20.Crypto,
	rekey rekeySession,
	allowedSources map[netip.Addr]struct{},
	mtu int,
) *Client {
	outbound := packetsender.New(transport, crypto)
	tunHandler := newTunHandler(ctx, tun, outbound, rekey, allowedSources, mtu)
	serviceHandler := control.NewHandler(&fragment.Assembler{}, rekey)
	transportHandler := newTransportHandler(ctx, transport, tun, crypto, outbound, rekey, serviceHandler, mtu)

	return &Client{
		ctx:       ctx,
		tun:       tunHandler,
		transport: transportHandler,
	}
}

// Run moves packets in both directions until the context is cancelled or one
// direction fails.
func (c *Client) Run() error {
	errCh := make(chan error, 2)
	go func() { errCh <- c.tun.HandleTun() }()
	go func() { errCh <- c.transport.HandleTransport() }()

	select {
	case <-c.ctx.Done():
		return c.ctx.Err()
	case err := <-errCh:
		return err
	}
}
