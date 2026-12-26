package udp

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"tungo/internal/client/control"
	"tungo/internal/client/keepalive"
	"tungo/internal/client/packetsender"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/transport/fragment"
	udptransport "tungo/internal/transport/udp"

	"golang.org/x/crypto/chacha20poly1305"
)

type sender interface {
	Send([]byte) error
}

type rekeySession interface {
	rekeyInitiator
	ObservePeerEpoch(epoch uint16)
	ActivateSendEpoch(epoch uint16)
	HandleRekeyAck(epoch uint16, plaindata []byte) (ok bool, err error)
}

// Client moves packets between a TUN device and a UDP transport.
type Client struct {
	ctx       context.Context
	tun       *tunHandler
	transport *transportHandler
	keepalive *keepalive.Keepalive
}

const (
	writeDeadline = time.Second
)

// New builds the complete client UDP packet loop.
func New(
	ctx context.Context,
	conn *net.UDPConn,
	tun io.ReadWriter,
	crypto chacha20.Crypto,
	rekey rekeySession,
	allowedSources map[netip.Addr]struct{},
	mtu int,
	probes <-chan struct{},
) *Client {
	udpTransport := udptransport.NewClientConn(conn, writeDeadline, mtu)
	outbound := packetsender.New(udpTransport, crypto)
	ka := keepalive.New(
		ctx,
		outbound,
		make([]byte, chacha20.UDPPayloadOffset+servicepacket.HeaderLen, chacha20.UDPPayloadOffset+servicepacket.HeaderLen+chacha20poly1305.Overhead),
		chacha20.UDPPayloadOffset,
		probes,
	)
	tunHandler := newTunHandler(ctx, tun, outbound, rekey, allowedSources, mtu)
	serviceHandler := control.NewHandler(&fragment.Assembler{}, rekey)
	transportHandler := newTransportHandler(ctx, udpTransport, tun, crypto, outbound, rekey, serviceHandler, mtu, ka)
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
