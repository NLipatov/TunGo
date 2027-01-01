package udp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"tungo/internal/protocol/chacha20"
	udpcrypto "tungo/internal/protocol/chacha20/udp"
	"tungo/internal/protocol/ip"
	"tungo/internal/protocol/keys"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/server/session"
	"tungo/internal/transport/fragment"
	udptransport "tungo/internal/transport/udp"
	"tungo/internal/tun"
)

const (
	socketBufferSize = 4 * 1024 * 1024 // 4 MiB
	// maxReadSize fits any read: GRO joins datagrams up to the 16-bit UDP length limit.
	maxReadSize = 65535
)

// Server moves packets between a TUN device and UDP client transports.
type Server struct {
	ctx             context.Context
	tun             tun.Device
	conn            *net.UDPConn
	peers           *session.Repository
	registrar       *registrar
	deriver         keys.DefaultKeyDeriver
	transportBuffer []byte
	responder       responder
	mtu             int
}

// New configures conn for receiving destination addresses. On error, the caller
// retains ownership of conn and must close it.
func New(
	ctx context.Context,
	tun tun.Device,
	conn *net.UDPConn,
	peers *session.Repository,
	responder responder,
	ipv4Subnet netip.Prefix,
	ipv6Subnet netip.Prefix,
	mtu int,
) (*Server, error) {
	if err := setControlMessage(conn); err != nil {
		return nil, fmt.Errorf("enable UDP destination control messages: %w", err)
	}
	setSocketBuffers(conn)
	s := &Server{
		ctx: ctx, tun: tun, conn: conn,
		peers: peers,
		registrar: newRegistrar(
			ctx,
			conn,
			peers,
			responder,
			func(material chacha20.KeyMaterial, isServer bool) (chacha20.Crypto, epochController, error) {
				return udpcrypto.NewFromHandshake(material, isServer)
			},
			ipv4Subnet,
			ipv6Subnet,
			mtu,
		),
		responder: responder,
		mtu:       mtu,
	}
	if udptransport.EnableGRO(conn) {
		s.transportBuffer = make([]byte, maxReadSize)
	} else {
		s.transportBuffer = make([]byte, udptransport.DatagramBudget(mtu))
	}
	return s, nil
}

func setControlMessage(conn *net.UDPConn) error {
	// ListenUDP("udp", 0.0.0.0) may create a dual-stack IPv6 socket.
	// IPv6 packet info also reports destinations of mapped IPv4 datagrams.
	if conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Is4() {
		return ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagDst, true)
	}
	return ipv6.NewPacketConn(conn).SetControlMessage(ipv6.FlagDst, true)
}

// setSocketBuffers enlarges the buffers, as packets of all clients share them.
// A failure only costs speed: the system may limit the size.
func setSocketBuffers(conn *net.UDPConn) {
	if err := conn.SetReadBuffer(socketBufferSize); err != nil {
		slog.Debug("failed to set the UDP read buffer", "err", err)
	}
	if err := conn.SetWriteBuffer(socketBufferSize); err != nil {
		slog.Debug("failed to set the UDP write buffer", "err", err)
	}
}

// Run moves packets in both directions until the context is cancelled or one
// direction fails.
func (s *Server) Run() error {
	errCh := make(chan error, 2)
	go func() { errCh <- s.runTun() }()
	go func() { errCh <- s.runTransport() }()

	select {
	case <-s.ctx.Done():
		return s.ctx.Err()
	case err := <-errCh:
		return err
	}
}

func (s *Server) runTransport() error {
	defer func() { _ = s.conn.Close() }()

	_ = context.AfterFunc(s.ctx, func() {
		_ = s.conn.Close()
	})

	maxDatagramSize := udptransport.DatagramBudget(s.mtu)
	var oob [1024]byte
	for {
		n, oobn, _, addr, err := s.conn.ReadMsgUDPAddrPort(s.transportBuffer[:], oob[:])
		if err != nil {
			if s.ctx.Err() != nil {
				s.registrar.closeAll()
				return nil
			}
			slog.Warn("failed to read from UDP", "err", err)
			continue
		}
		if n == 0 {
			continue // empty datagram
		}
		size := udptransport.SegmentSize(oob[:oobn])
		if size == 0 {
			size = n // single datagram
		}
		if size > maxDatagramSize {
			continue // larger than any valid datagram.
		}
		for frame := range slices.Chunk(s.transportBuffer[:n], size) {
			if err := s.handleDatagram(addr, frame, oob[:oobn]); err != nil {
				slog.Warn("failed to handle UDP packet", "err", err)
			}
		}
	}
}

func (s *Server) handleDatagram(clientAddrPort netip.AddrPort, frame, oob []byte) error {
	routeID, ok := udpcrypto.ReadRouteID(frame)
	if !ok {
		return s.handleNewPeer(clientAddrPort, frame, oob)
	}
	peer, found := s.peers.GetByRouteID(routeID)
	if !found {
		return s.handleNewPeer(clientAddrPort, frame, oob)
	}
	return s.handleKnownPeer(clientAddrPort, peer, frame)
}

func (s *Server) handleNewPeer(clientAddrPort netip.AddrPort, frame, oob []byte) error {
	if len(frame) > 0 && frame[0] != fragment.Marker &&
		!s.responder.Accepts(frame) {
		return nil
	}
	serverAddr, err := datagramDestination(oob)
	if err != nil {
		return err
	}
	s.registrar.enqueuePacket(
		registrationKey{
			clientAddrPort: clientAddrPort,
			serverAddr:     serverAddr,
		},
		frame,
	)
	return nil
}

func (s *Server) handleKnownPeer(addr netip.AddrPort, peer *session.Peer, frame []byte) error {
	plaintext, epoch, err := peer.Decrypt(frame)
	if err != nil {
		return nil
	}
	if !peer.IsPromoted() {
		s.peers.Promote(peer)
	}
	if peer.ExternalAddrPort() != addr {
		s.peers.UpdateExternalAddr(peer, addr)
	}
	return s.handleDecrypted(peer, epoch, plaintext)
}

// Copy the destination out of the receive buffer before it is reused. A missing
// destination must not silently fall back to the kernel's default reply source.
func datagramDestination(oob []byte) (netip.Addr, error) {
	var cm4 ipv4.ControlMessage
	if err := cm4.Parse(oob); err != nil {
		return netip.Addr{}, fmt.Errorf("parse UDP IPv4 control message: %w", err)
	}
	if addr, ok := netip.AddrFromSlice(cm4.Dst); ok {
		return addr.Unmap(), nil
	}
	var cm6 ipv6.ControlMessage
	if err := cm6.Parse(oob); err != nil {
		return netip.Addr{}, fmt.Errorf("parse UDP IPv6 control message: %w", err)
	}
	if addr, ok := netip.AddrFromSlice(cm6.Dst); ok {
		return addr.Unmap(), nil
	}
	return netip.Addr{}, errors.New("UDP destination control message missing")
}

func (s *Server) handleDecrypted(
	peer *session.Peer,
	epoch uint16,
	plaintext []byte,
) error {
	if peer.IsClosed() {
		return nil
	}
	peer.TouchActivity()
	peer.ObservePeerEpoch(epoch)
	peer.ActivateSendEpoch(epoch)
	if handled, err := s.handleService(peer, epoch, plaintext); handled {
		return err
	}

	source, ok := ip.ExtractSourceIP(plaintext)
	if !ok || !peer.IsSourceAllowed(source) {
		return nil
	}
	if _, err := s.tun.Write(plaintext); err != nil {
		return fmt.Errorf("write to TUN: %w", err)
	}
	return nil
}

func (s *Server) runTun() error {
	buffer := make([]byte, s.mtu)
	pendingPeers := make(map[*session.Peer]struct{})
	// maxReads limits how many packets are read before pending batches are flushed,
	// so under constant load no packet waits indefinitely.
	const maxReads = 64
	reads := 0
	for {
		if s.ctx.Err() != nil {
			return nil
		}
		var n int
		var err error
		switch {
		case len(pendingPeers) == 0:
			// No batch is pending, so a blocking read delays nothing.
			reads = 0
			n, err = s.tun.Read(buffer)
			if err != nil {
				if temporary, ok := err.(interface{ Temporary() bool }); ok && temporary.Temporary() {
					continue
				}
				return err
			}
		case reads >= maxReads:
			s.flushPeers(pendingPeers)
			continue
		default:
			n, err = s.tun.TryRead(buffer)
			if err != nil {
				s.flushPeers(pendingPeers)
				continue
			}
		}
		reads++
		if n == 0 {
			continue
		}
		destination, ok := ip.ExtractDestIP(buffer[:n])
		if !ok {
			continue
		}
		peer, err := s.peers.FindByDestinationIP(destination)
		if err != nil {
			continue
		}
		if err := peer.Append(buffer[:n]); err != nil {
			if !errors.Is(err, session.ErrPeerClosed) {
				slog.Warn("dropping peer after send failure", "peer", peer, "err", err)
				s.peers.Delete(peer)
			}
			continue
		}
		pendingPeers[peer] = struct{}{}
	}
}

func (s *Server) flushPeers(pendingPeers map[*session.Peer]struct{}) {
	for peer := range pendingPeers {
		if err := peer.Flush(); err != nil {
			slog.Debug("UDP batch flush failed", "err", err, "peer", peer)
		}
	}
	clear(pendingPeers)
}

func (s *Server) handleService(peer *session.Peer, carrierEpoch uint16, plaintext []byte) (bool, error) {
	if kind, body, ok := servicepacket.Parse(plaintext); ok {
		switch kind {
		case servicepacket.RekeyInit, servicepacket.RekeyInitV2, servicepacket.RekeyInitV3:
			return true, s.handleRekey(peer, carrierEpoch, plaintext)
		case servicepacket.Ping:
			return true, s.sendService(peer, servicepacket.Pong, nil)
		case servicepacket.Fragment:
			assembled, done, err := peer.AssembleFragment(body)
			if err != nil || !done {
				return true, nil
			}
			// Fragments carry only service packets: data packets are never fragmented,
			// and nested fragmentation is not allowed.
			if kind, _, ok := servicepacket.Parse(assembled); !ok || kind == servicepacket.Fragment {
				return true, nil
			}
			return s.handleService(peer, carrierEpoch, assembled)
		}
		return true, nil
	}
	return false, nil
}

func (s *Server) handleRekey(peer *session.Peer, carrierEpoch uint16, plaintext []byte) error {
	response, _, rekeyed, err := peer.HandleRekey(carrierEpoch, &s.deriver, plaintext)
	if err != nil {
		if errors.Is(err, chacha20.ErrEpochExhausted) {
			_ = s.sendService(peer, servicepacket.EpochExhausted, nil)
		}
		return nil
	}
	if !rekeyed {
		return nil
	}
	if kind, _, ok := servicepacket.Parse(response); ok && kind == servicepacket.RekeyAckV3 {
		budget := udptransport.ServicePacketBudget(s.mtu)
		fragments, err := fragment.Split(
			response,
			budget,
		)
		if err != nil {
			return err
		}
		for _, fragment := range fragments {
			if err := s.sendService(peer, servicepacket.Fragment, fragment); err != nil {
				return err
			}
		}
		return nil
	}
	if len(response) > s.mtu {
		return io.ErrShortBuffer
	}
	n := copy(s.transportBuffer, response)
	return s.sendPayload(peer, n)
}

func (s *Server) sendService(peer *session.Peer, kind servicepacket.HeaderType, body []byte) error {
	payload := s.transportBuffer[:s.mtu]
	n, err := servicepacket.Put(payload, kind, body)
	if err != nil {
		return err
	}
	return s.sendPayload(peer, n)
}

func (s *Server) sendPayload(peer *session.Peer, n int) error {
	if n > s.mtu {
		return io.ErrShortBuffer
	}
	s.peerSend(peer, s.transportBuffer[:n])
	return nil
}

func (s *Server) peerSend(peer *session.Peer, payload []byte) {
	err := peer.Send(payload)
	switch {
	case err == nil:
	case errors.Is(err, session.ErrPeerClosed),
		errors.Is(err, udptransport.ErrWriteFailed):
		slog.Debug("failed to send packet to peer", "peer", peer, "err", err)
	default:
		slog.Warn("dropping peer after send failure", "peer", peer, "err", err)
		s.peers.Delete(peer)
	}
}
