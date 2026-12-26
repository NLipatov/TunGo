package tcp

import (
	"context"
	"io"
	"net/netip"
	"tungo/internal/client/control"
	"tungo/internal/client/keepalive"
	"tungo/internal/client/packetsender"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/transport/fragment"

	"golang.org/x/crypto/chacha20poly1305"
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
	keepalive *keepalive.Keepalive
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
	probes <-chan struct{},
) *Client {
	outbound := packetsender.New(transport, crypto)
	ka := keepalive.New(
		ctx,
		outbound,
		make(
			[]byte,
			chacha20.TCPEpochPrefixSize+servicepacket.HeaderLen,
			chacha20.TCPEpochPrefixSize+servicepacket.HeaderLen+chacha20poly1305.Overhead,
		),
		chacha20.TCPEpochPrefixSize,
		probes,
	)
	tunHandler := newTunHandler(ctx, tun, outbound, rekey, allowedSources, mtu)
	serviceHandler := control.NewHandler(&fragment.Assembler{}, rekey)
	transportHandler := newTransportHandler(ctx, transport, tun, crypto, outbound, rekey, serviceHandler, mtu, ka)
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
