package tcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"

	"tungo/internal/config/addressing"
	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/noise"
	"tungo/internal/protocol/rekey"
	"tungo/internal/server/session"
	"tungo/internal/transport/fragment"
	transport "tungo/internal/transport/tcp"
)

type handshake interface {
	chacha20.KeyMaterial
	ServerSideHandshake(noise.HandshakeTransport) (int, error)
	rekeyHandshake
}

type authenticatedHandshake interface {
	ClientPubKey() []byte
	AllowedIPs() []netip.Prefix
}

type rekeyHandshake interface {
	RespondRekey(prologue, msg1 []byte, pattern noise.HandshakePattern) (msg2, c2s, s2c []byte, err error)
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

type newHandshake func() handshake
type newCrypto func(chacha20.KeyMaterial, bool) (chacha20.Crypto, epochController, error)

// registrar turns an untrusted net.Conn into an established Peer
// (handshake + crypto init + session repo add).
type registrar struct {
	newHandshake    newHandshake
	newCrypto       newCrypto
	sessionManager  tcpRegistrationRepo
	interfaceSubnet netip.Prefix
	ipv6Subnet      netip.Prefix
	mtu             int
}

type tcpRegistrationRepo interface {
	Add(*session.Peer)
	Delete(*session.Peer)
	GetByInternalAddrPort(netip.Addr) (*session.Peer, error)
}

func newRegistrar(
	newHandshake newHandshake,
	newCrypto newCrypto,
	sessionManager tcpRegistrationRepo,
	interfaceSubnet netip.Prefix,
	ipv6Subnet netip.Prefix,
	mtu int,
) *registrar {
	return &registrar{
		newHandshake:    newHandshake,
		newCrypto:       newCrypto,
		sessionManager:  sessionManager,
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
	clientID, h, err := r.handshake(ctx, framedConn)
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

	// If session not found, or client is using a new (IP, port) address (e.g., after NAT rebinding), re-register the client.
	existingPeer, getErr := r.sessionManager.GetByInternalAddrPort(internalIP)
	if getErr == nil {
		r.sessionManager.Delete(existingPeer)
		slog.Info("replacing existing session", "internal_ip", internalIP)
	} else if !errors.Is(getErr, session.ErrNotFound) {
		_ = framedConn.Close()
		return nil, nil, nil, fmt.Errorf(
			"connection closed: %s (internal IP %s lookup failed: %v)",
			conn.RemoteAddr(),
			internalIP,
			getErr,
		)
	}

	// Extract authentication info from IK handshake result if available
	var clientPubKey []byte
	var allowedIPs []netip.Prefix
	if authenticated, ok := h.(authenticatedHandshake); ok {
		clientPubKey = authenticated.ClientPubKey()
		allowedIPs = authenticated.AllowedIPs()
	}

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
	r.sessionManager.Add(peer)

	return peer, sender, framedConn, nil
}

func (r *registrar) handshake(ctx context.Context, conn net.Conn) (clientID int, h handshake, err error) {
	ctx, cancel := context.WithTimeout(ctx, settings.HandshakeTimeBudget)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	for attempt := 0; ; attempt++ {
		h = r.newHandshake()
		clientID, err = h.ServerSideHandshake(struct {
			io.Reader
			io.Writer
			RemoteAddresser
		}{
			fragment.NewReader(conn), // reader
			conn,                     // writer
			conn,                     // RemoteAddresser
		})
		if err == nil {
			break
		}
		if errors.Is(err, noise.ErrCookieRequired) && attempt == 0 {
			slog.Warn(
				"TCP cookie sent, awaiting retry",
				"remote_addr", conn.RemoteAddr(),
			)
			continue
		}
		stop()
		_ = conn.Close()
		if ctx.Err() != nil {
			return 0, nil, fmt.Errorf("handshake: %w", ctx.Err())
		}
		return 0, nil, err
	}
	if !stop() {
		return 0, nil, fmt.Errorf("handshake: %w", ctx.Err())
	}
	return clientID, h, nil
}
