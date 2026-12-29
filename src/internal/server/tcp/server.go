package tcp

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"tungo/internal/protocol/chacha20"
	tcpcrypto "tungo/internal/protocol/chacha20/tcp"
	"tungo/internal/protocol/ip"
	"tungo/internal/protocol/keys"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/server/session"
	"tungo/internal/transport/fragment"
	tcptransport "tungo/internal/transport/tcp"
)

// Server moves packets between a TUN device and TCP-style client transports.
type Server struct {
	ctx       context.Context
	tun       io.ReadWriter
	listener  net.Listener
	peers     *session.Repository
	registrar *registrar
	deriver   keys.DefaultKeyDeriver
	mtu       int
}

func New(
	ctx context.Context,
	tun io.ReadWriter,
	listener net.Listener,
	peers *session.Repository,
	responder responder,
	ipv4Subnet netip.Prefix,
	ipv6Subnet netip.Prefix,
	mtu int,
) *Server {
	return &Server{
		ctx: ctx, tun: tun, listener: listener,
		peers: peers,
		mtu:   mtu,
		registrar: newRegistrar(
			responder,
			func(material chacha20.KeyMaterial, isServer bool) (chacha20.Crypto, epochController, error) {
				return tcpcrypto.NewFromHandshake(material, isServer)
			},
			peers,
			ipv4Subnet,
			ipv6Subnet,
			mtu,
		),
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
	defer func() { _ = s.listener.Close() }()
	context.AfterFunc(s.ctx, func() {
		_ = s.listener.Close()
	})
	// retryDelay backs off a failing Accept, such as when file descriptors run
	// out, instead of spinning: 5 ms at first, doubling up to 1 s, as net/http does.
	var retryDelay time.Duration
	for {
		conn, err := s.listener.Accept()
		if s.ctx.Err() != nil {
			return nil
		}
		if err != nil {
			retryDelay = min(
				max(2*retryDelay, 5*time.Millisecond),
				time.Second,
			)
			slog.Warn(
				"failed to accept connection", "err", err,
				"retry_in", retryDelay,
			)
			afterDelay := time.After(retryDelay)
			select {
			case <-s.ctx.Done():
				return nil
			case <-afterDelay:
			}
			continue
		}
		retryDelay = 0
		go s.serveClient(conn)
	}
}

func (s *Server) serveClient(conn net.Conn) {
	peer, sender, transport, err := s.registrar.registerClient(s.ctx, conn)
	if err != nil {
		slog.Warn("failed to register client", "external_addr", conn.RemoteAddr().String(), "err", err)
		return
	}
	stop := context.AfterFunc(s.ctx, func() {
		s.peers.Delete(peer)
	})
	defer func() {
		stop()
		s.peers.Delete(peer)
		slog.Info("client disconnected", "peer", peer)
	}()
	buffer := make([]byte, tcptransport.FrameBudget(s.mtu))
	for {
		if s.ctx.Err() != nil {
			return
		}
		n, err := transport.Read(buffer)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				slog.Warn("failed to read from client", "err", err, "peer", peer)
			}
			return
		}
		err = s.handleFrame(peer, sender, buffer[:n])
		if errors.Is(err, session.ErrPeerClosed) ||
			errors.Is(err, tcptransport.ErrSenderClosed) {
			return
		}
		if err != nil {
			slog.Warn("failed to handle client frame", "err", err, "peer", peer)
			return
		}
	}
}

func (s *Server) handleFrame(
	peer *session.Peer,
	sender *tcptransport.Sender,
	frame []byte,
) error {
	if len(frame) < chacha20.TCPOverhead ||
		len(frame) > tcptransport.FrameBudget(s.mtu) {
		return nil
	}
	plaintext, epoch, err := peer.Decrypt(frame)
	if err != nil {
		return err
	}
	if !peer.IsPromoted() {
		s.peers.Promote(peer)
	}
	peer.TouchActivity()
	peer.ObservePeerEpoch(epoch)
	if handled, err := s.handleService(peer, sender, epoch, plaintext, frame); handled {
		return err
	}
	source, ok := ip.ExtractSourceIP(plaintext)
	if !ok || !peer.IsSourceAllowed(source) {
		return nil
	}
	if _, err := s.tun.Write(plaintext); err != nil {
		return err
	}
	return nil
}

func (s *Server) runTun() error {
	// TUN yields IP packets of at most MTU bytes.
	buffer := make([]byte, s.mtu)
	for {
		if s.ctx.Err() != nil {
			return nil
		}
		n, err := s.tun.Read(buffer)
		if err != nil {
			if temporary, ok := err.(interface{ Temporary() bool }); ok && temporary.Temporary() {
				continue
			}
			return err
		}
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
		err = peer.Send(buffer[:n])
		switch {
		case err == nil:
		case errors.Is(err, tcptransport.ErrSenderClosed), errors.Is(err, session.ErrPeerClosed):
		case errors.Is(err, tcptransport.ErrWriteFailed), errors.Is(err, tcptransport.ErrSendQueueFull):
			slog.Debug("failed to send packet to peer", "peer", peer, "err", err)
		default:
			slog.Warn("dropping peer after send failure", "peer", peer, "err", err)
			s.peers.Delete(peer)
		}
	}
}

func (s *Server) handleService(
	peer *session.Peer,
	sender *tcptransport.Sender,
	carrierEpoch uint16,
	plaintext, frame []byte,
) (bool, error) {
	response, epoch, rekeyed, err := peer.HandleRekey(carrierEpoch, &s.deriver, plaintext)
	if err != nil {
		if errors.Is(err, chacha20.ErrEpochExhausted) {
			return true, s.sendControl(sender, servicepacket.EpochExhausted, nil, frame, nil)
		}
		return true, nil
	}
	if rekeyed {
		if kind, _, ok := servicepacket.Parse(response); ok && kind == servicepacket.RekeyAckV3 {
			budget := tcptransport.ServicePacketBudget(s.mtu)
			fragments, err := fragment.Split(response, budget)
			if err != nil {
				return true, err
			}
			for i, fragment := range fragments {
				var after func()
				if i == len(fragments)-1 {
					after = func() { peer.ActivateSendEpoch(epoch) }
				}
				if err := s.sendControl(sender, servicepacket.Fragment, fragment, frame, after); err != nil {
					return true, err
				}
			}
			return true, nil
		}
		return true, sender.SendControl(response, func() {
			peer.ActivateSendEpoch(epoch)
		})
	}
	kind, body, ok := servicepacket.Parse(plaintext)
	if !ok {
		return false, nil
	}
	switch kind {
	case servicepacket.Ping:
		return true, s.sendControl(sender, servicepacket.Pong, nil, frame, nil)
	case servicepacket.Fragment:
		assembled, done, err := peer.AssembleFragment(body)
		if err != nil || !done {
			return true, nil
		}
		if kind, _, ok := servicepacket.Parse(assembled); !ok || kind == servicepacket.Fragment {
			return true, nil
		}
		return s.handleService(peer, sender, carrierEpoch, assembled, frame)
	}
	return true, nil
}

func (s *Server) sendControl(
	sender *tcptransport.Sender,
	t servicepacket.HeaderType,
	body, frame []byte, after func(),
) error {
	payload := frame[:cap(frame)]
	n, err := servicepacket.Put(payload, t, body)
	if err != nil {
		return err
	}
	return sender.SendControl(payload[:n], after)
}
