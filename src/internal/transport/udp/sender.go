package udp

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync"

	"tungo/internal/protocol/chacha20"
)

const (
	maxSegments = 64             // kernel limit for UDP GSO
	batchCap    = 65535 - 40 - 8 // IPv6 and UDP headers
)

type conn interface {
	WriteBatch(batch []byte, segmentSize int) error
	Close() error
	SetAddrPort(netip.AddrPort)
}

type crypto interface {
	Encrypt([]byte) ([]byte, error)
}

type Sender struct {
	mu               sync.Mutex
	conn             conn
	crypto           crypto
	buffer           []byte
	batch            []byte
	batchSegmentSize int
	closeOnce        sync.Once
	maxDatagramSize  int
}

func NewSender(
	conn conn,
	crypto crypto,
	mtu int,
) *Sender {
	maxDatagramSize := DatagramBudget(mtu)
	return &Sender{
		conn:            conn,
		crypto:          crypto,
		buffer:          make([]byte, maxDatagramSize),
		batch:           make([]byte, 0, batchCap),
		maxDatagramSize: maxDatagramSize,
	}
}

func (s *Sender) Send(plaintext []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.appendLocked(plaintext); err != nil {
		return err
	}
	return s.flushLocked()
}

func (s *Sender) Append(plaintext []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendLocked(plaintext)
}

func (s *Sender) appendLocked(plaintext []byte) error {
	if len(plaintext)+chacha20.UDPOverhead > s.maxDatagramSize {
		return io.ErrShortBuffer
	}
	n := copy(s.buffer[chacha20.UDPPayloadOffset:], plaintext)
	ciphertext, err := s.crypto.Encrypt(s.buffer[:chacha20.UDPPayloadOffset+n])
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEncryptionFailed, err)
	}
	if !s.fits(ciphertext) {
		if err := s.flushLocked(); err != nil {
			slog.Debug("failed to flush UDP batch", "err", err)
		}
	}
	if len(s.batch) == 0 {
		s.batchSegmentSize = len(ciphertext)
	}
	s.batch = append(s.batch, ciphertext...)
	return nil
}

// fits reports whether packet can join the batch: only the last datagram may be shorter.
func (s *Sender) fits(packet []byte) bool {
	if len(s.batch) == 0 {
		return true
	}
	size := len(packet)
	if len(s.batch)+size > batchCap {
		return false
	}
	if len(s.batch)/s.batchSegmentSize >= maxSegments {
		return false
	}
	return size <= s.batchSegmentSize && len(s.batch)%s.batchSegmentSize == 0
}

func (s *Sender) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushLocked()
}

func (s *Sender) flushLocked() error {
	defer s.resetBatch()
	if len(s.batch) == 0 {
		return nil
	}
	if err := s.conn.WriteBatch(s.batch, s.batchSegmentSize); err != nil {
		return fmt.Errorf("%w: %w", ErrWriteFailed, err)
	}
	return nil
}

func (s *Sender) resetBatch() {
	s.batchSegmentSize = 0
	s.batch = s.batch[:0]
}

func (s *Sender) Close() error {
	var err error
	s.closeOnce.Do(func() {
		err = s.conn.Close()
	})
	return err
}

func (s *Sender) SetAddrPort(addr netip.AddrPort) { s.conn.SetAddrPort(addr) }
