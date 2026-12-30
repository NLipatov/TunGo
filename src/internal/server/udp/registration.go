package udp

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"tungo/internal/config/addressing"
	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/noise"
	"tungo/internal/protocol/rekey"
	"tungo/internal/server/session"
	udptransport "tungo/internal/transport/udp"
)

type responder interface {
	Respond(ctx context.Context, budget time.Duration, transport noise.ServerTransportCloser) (int, *noise.Handshake, error)
	Accepts(sealedMsg1 []byte) bool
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

type newCrypto func(chacha20.KeyMaterial, bool) (chacha20.Crypto, epochController, error)

const (
	// maxConcurrentRegistrations limits the number of simultaneous handshakes
	// to prevent memory exhaustion from spoofed source addresses.
	maxConcurrentRegistrations = 2000
)

// registrationKey separates handshakes to different local IPs, even when they
// originate from the same client endpoint on a shared wildcard listener.
type registrationKey struct {
	clientAddrPort netip.AddrPort
	serverAddr     netip.Addr
}

type registration struct {
	queue  *registrationQueue
	ctx    context.Context
	cancel context.CancelFunc
}

// registrar turns unknown UDP peers into established sessions using a
// per-endpoint-pair packet queue.
type registrar struct {
	ctx context.Context

	listenerConn *net.UDPConn
	sessionRepo  *session.Repository

	newCrypto newCrypto

	interfaceSubnet netip.Prefix
	ipv6Subnet      netip.Prefix

	mu            sync.Mutex
	registrations map[registrationKey]registration
	ringBuffer    []registration
	ringBufferCur int

	responder responder
	mtu       int
}

func newRegistrar(
	ctx context.Context,
	listenerConn *net.UDPConn,
	sessionRepo *session.Repository,
	responder responder,
	newCrypto newCrypto,
	interfaceSubnet netip.Prefix,
	ipv6Subnet netip.Prefix,
	mtu int,
) *registrar {
	return &registrar{
		ctx:             ctx,
		listenerConn:    listenerConn,
		sessionRepo:     sessionRepo,
		responder:       responder,
		newCrypto:       newCrypto,
		interfaceSubnet: interfaceSubnet,
		ipv6Subnet:      ipv6Subnet,
		registrations:   make(map[registrationKey]registration),
		ringBuffer:      make([]registration, maxConcurrentRegistrations),
		mtu:             mtu,
	}
}

func (r *registrar) closeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, registration := range r.registrations {
		registration.cancel()
		registration.queue.Close()
	}
	clear(r.registrations)
	clear(r.ringBuffer)
	r.ringBufferCur = 0
}

func (r *registrar) enqueuePacket(key registrationKey, packet []byte) {
	registration := r.getOrCreateRegistration(key)
	if registration.queue.enqueue(packet) {
		go r.registerClient(key, registration)
	}
}

func (r *registrar) getOrCreateRegistration(key registrationKey) registration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if reg, ok := r.registrations[key]; ok {
		return reg
	}
	ctx, cancel := context.WithTimeout(r.ctx, settings.HandshakeTimeBudget)
	reg := registration{
		queue:  newRegistrationQueue(r.responder),
		ctx:    ctx,
		cancel: cancel,
	}
	context.AfterFunc(ctx, func() {
		r.removeRegistration(key, reg)
	})
	r.registrations[key] = reg
	if r.ringBuffer[r.ringBufferCur].queue != nil {
		r.ringBuffer[r.ringBufferCur].cancel()
		r.ringBuffer[r.ringBufferCur].queue.Close()
	}
	r.ringBuffer[r.ringBufferCur] = reg
	r.ringBufferCur = (r.ringBufferCur + 1) % len(r.ringBuffer)
	return reg
}

func (r *registrar) registerClient(key registrationKey, reg registration) {
	defer r.removeRegistration(key, reg)
	clientAddrPort := key.clientAddrPort
	// Transport reads packets queued by the UDP receive loop during registration.
	// and writes responses to the shared UDP socket.
	regTransport := udptransport.NewRegistrationConn(r.listenerConn, clientAddrPort, key.serverAddr, reg.queue)

	clientID, h, err := r.responder.Respond(reg.ctx, settings.HandshakeTimeBudget, regTransport)
	if err != nil {
		slog.Warn(
			"UDP host failed registration",
			"client", clientAddrPort.Addr().Unmap(),
			"err", err,
		)
		return
	}

	internalIP, allocErr := addressing.AllocateClientIP(r.interfaceSubnet, clientID)
	if allocErr != nil {
		slog.Error("UDP host IP allocation failed", "external_addr", session.UnmapAddrPort(clientAddrPort).String(), "err", allocErr)
		return
	}

	cryptoSession, epochController, err := r.newCrypto(h, true)
	if err != nil {
		slog.Error("failed to init UDP crypto session", "external_addr", session.UnmapAddrPort(clientAddrPort).String(), "err", err)
		return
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
	sender := udptransport.NewSender(regTransport, cryptoSession, r.mtu)
	peer := session.NewPeerWithAuth(
		cryptoSession, rekeyCoordinator, internalIP, clientAddrPort, clientPubKey, allowedIPs, sender,
	)
	r.sessionRepo.Stage(peer)
	go func() {
		stop := context.AfterFunc(r.ctx, func() { r.sessionRepo.Delete(peer) })
		defer stop()
		_ = sender.Run()
	}()
	slog.Info("UDP client registered", "peer", peer)
}

func (r *registrar) removeRegistration(key registrationKey, reg registration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.registrations[key]; ok && cur.queue == reg.queue {
		cur.cancel()
		cur.queue.Close()
		delete(r.registrations, key)
	}
}
