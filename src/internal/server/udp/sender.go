package udp

import (
	"fmt"
	"net/netip"
	"sync"

	"tungo/internal/server/session"
)

type conn interface {
	Write(ciphertext []byte) (int, error)
	Close() error
	SetAddrPort(netip.AddrPort)
}

type crypto interface {
	Encrypt([]byte) ([]byte, error)
}

type peerSender struct {
	conn   conn
	crypto crypto
	mu     sync.Mutex
}

func newPeerSender(
	wc conn,
	crypto crypto,
) *peerSender {
	return &peerSender{
		conn:   wc,
		crypto: crypto,
	}
}

func (s *peerSender) Send(plaintext []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ciphertext, err := s.crypto.Encrypt(plaintext)
	if err != nil {
		return fmt.Errorf("%w: %w", session.ErrEncryption, err)
	}
	if _, err = s.conn.Write(ciphertext); err != nil {
		return fmt.Errorf("%w: %w", session.ErrTransportWrite, err)
	}
	return nil
}

func (s *peerSender) Close() error {
	return s.conn.Close()
}

func (s *peerSender) SetAddrPort(addr netip.AddrPort) {
	s.conn.SetAddrPort(addr)
}
