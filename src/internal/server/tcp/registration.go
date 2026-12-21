package tcp

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"tungo/internal/config/addressing"
	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/noise"
	"tungo/internal/protocol/rekey"
	"tungo/internal/server/session"
	"tungo/internal/transport/fragment"
	transport "tungo/internal/transport/tcp"
)

type responder interface {
	Respond(ctx context.Context, budget time.Duration, transport noise.ServerTransportCloser) (int, *noise.Handshake, error)
}

type epochController interface {
	ReadyForRekey() bool
	SendEpoch() uint16
	StartRekey(c2s, s2c []byte) (uint16, error)
	ActivateSendEpoch(uint16)
	ObservePeerEpoch(uint16)
	CurrentKeys() (clientToServer, serverToClient []byte)
}

type RemoteAddresser interface {
	RemoteAddr() net.Addr
}

type newCrypto func(chacha20.KeyMaterial, bool) (chacha20.Crypto, epochController, error)

// registrar turns an untrusted net.Conn into an established Peer
// (handshake + crypto init + session repo add).
type registrar struct {
	newCrypto       newCrypto
	sessionRepo     *session.Repository
	responder       responder
	interfaceSubnet netip.Prefix
	ipv6Subnet      netip.Prefix
	mtu             int
}

func newRegistrar(
	responder responder,
	newCrypto newCrypto,
	sessionRepo *session.Repository,
	interfaceSubnet netip.Prefix,
	ipv6Subnet netip.Prefix,
	mtu int,
) *registrar {
	return &registrar{
		newCrypto:       newCrypto,
		sessionRepo:     sessionRepo,
		responder:       responder,
		interfaceSubnet: interfaceSubnet,
		ipv6Subnet:      ipv6Subnet,
		mtu:             mtu,
	}
}

// RegisterClient performs the handshake/crypto handshake on conn,
// creates a Peer, adds it to the repository, and returns it alongside
// the framing transport. The caller is responsible for driving the
// packet loop using the returned peer and transport.
func (r *registrar) registerClient(ctx context.Context, conn net.Conn) (*session.Peer, *peerSender, io.ReadCloser, error) {
	slog.Info("TCP client connected", "remote_addr", conn.RemoteAddr())

	// Extract remote address early — needed for cookie IP binding during
	// the handshake (DoS protection) and later for session tracking.
	addr := conn.RemoteAddr()
	tcpAddr, ok := addr.(*net.TCPAddr)
	if !ok {
		_ = conn.Close()
		return nil, nil, nil, fmt.Errorf("invalid remote address type: %T", addr)
	}

	// Enable OS-level TCP keepalive for dead connection detection.
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(settings.ServerIdleTimeout)
	}
	deadlineConn := transport.WithReadDeadline(conn, settings.ServerIdleTimeout)
	framedConn, err := transport.NewFramedConn(deadlineConn, transport.FrameBudget(r.mtu))
	if err != nil {
		_ = conn.Close() // Prevent socket leak on framing adapter failure
		return nil, nil, nil, err
	}
	handshakeTransport := struct {
		io.Writer
		RemoteAddresser
		io.Closer
		noise.MessageReader
	}{
		framedConn,                            // writer
		framedConn,                            // RemoteAddresser
		framedConn,                            // Closer
		fragment.NewMessageReader(framedConn), // MessageReader
	}
	clientID, h, err := r.responder.Respond(ctx, settings.HandshakeTimeBudget, handshakeTransport)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("client %s failed registration: %w", conn.RemoteAddr(), err)
	}
	internalIP, allocErr := addressing.AllocateClientIP(r.interfaceSubnet, clientID)
	if allocErr != nil {
		_ = framedConn.Close()
		return nil, nil, nil, fmt.Errorf("client %s IP allocation failed: %w", conn.RemoteAddr(), allocErr)
	}
	slog.Info("TCP client registered", "remote_addr", conn.RemoteAddr(), "internal_ip", internalIP)

	cryptoSession, epochController, err := r.newCrypto(h, true)
	if err != nil {
		_ = framedConn.Close()
		return nil, nil, nil, fmt.Errorf("client %s failed registration: %w", conn.RemoteAddr(), err)
	}
	var rekeyCoordinator *rekey.ServerRekeyCoordinator
	if epochController != nil {
		rekeyCoordinator = rekey.NewServerRekeyCoordinator(epochController, h)
	}

	// Extract authentication info from IK handshake result if available
	var allowedIPs []netip.Prefix
	clientPubKey := h.ClientPubKey()

	// Add IPv6 address to allowedIPs for dual-stack support
	if r.ipv6Subnet.IsValid() {
		ipv6Addr, ipv6Err := addressing.AllocateClientIP(r.ipv6Subnet, clientID)
		if ipv6Err == nil {
			allowedIPs = append(allowedIPs, netip.PrefixFrom(ipv6Addr, 128))
		}
	}

	sender := newPeerSender(deadlineConn, cryptoSession, r.mtu)
	go sender.processSendQueue()
	peer := session.NewPeerWithAuth(
		cryptoSession, rekeyCoordinator, internalIP, tcpAddr.AddrPort(), clientPubKey, allowedIPs, sender,
	)
	r.sessionRepo.Stage(peer)
	return peer, sender, framedConn, nil
}
