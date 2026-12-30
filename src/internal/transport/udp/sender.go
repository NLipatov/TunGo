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

type sendTask struct {
	data *[]byte
	n    int
}

type Sender struct {
	conn             conn
	crypto           crypto
	dataq            chan sendTask
	bufferPool       sync.Pool
	batch            []byte
	batchSegmentSize int
	done, closing    chan struct{}
	closeOnce        sync.Once
	err              error
	maxFrameSize     int
}

func NewSender(
	conn conn,
	crypto crypto,
	mtu int,
) *Sender {
	maxDatagramSize := FrameBudget(mtu)
	return &Sender{
		conn:    conn,
		crypto:  crypto,
		closing: make(chan struct{}),
		done:    make(chan struct{}),
		dataq:   make(chan sendTask, 1024),
		bufferPool: sync.Pool{
			New: func() any {
				buffer := make([]byte, maxDatagramSize)
				return &buffer
			},
		},
		batch:        make([]byte, 0, batchCap),
		maxFrameSize: maxDatagramSize,
	}
}

func (s *Sender) Send(plaintext []byte) error {
	if len(plaintext)+chacha20.UDPOverhead > s.maxFrameSize {
		return io.ErrShortBuffer
	}
	select {
	case <-s.done:
		return s.err
	case <-s.closing:
		return ErrSenderClosed
	default:
	}
	buf := s.bufferPool.Get().(*[]byte)
	copied := copy((*buf)[chacha20.UDPPayloadOffset:], plaintext)
	select {
	case s.dataq <- sendTask{
		data: buf,
		n:    chacha20.UDPPayloadOffset + copied,
	}:
	default:
		s.bufferPool.Put(buf)
		return ErrSendQueueFull
	}
	return nil
}

func (s *Sender) Run() error {
	defer close(s.done)
	s.processSendQueue()
	return s.err
}

func (s *Sender) processSendQueue() {
	for {
		select {
		case <-s.closing:
			s.err = ErrSenderClosed
			return
		case task := <-s.dataq:
			if err := s.appendBatch(task); err != nil {
				s.err = err
				_ = s.conn.Close()
				return
			}
			var drain bool
			for !drain {
				select {
				case task = <-s.dataq:
					if !s.fits(task) {
						s.flush()
					}
					if err := s.appendBatch(task); err != nil {
						s.err = err
						_ = s.conn.Close()
						return
					}
				default:
					drain = true
				}
			}
			s.flush()
		}
	}
}

// fits reports whether task can join the batch: only the last datagram may be shorter.
func (s *Sender) fits(task sendTask) bool {
	size := task.n + chacha20.UDPAEADTag
	return size <= s.batchSegmentSize &&
		len(s.batch)%s.batchSegmentSize == 0 &&
		len(s.batch)+size <= batchCap &&
		len(s.batch)/s.batchSegmentSize < maxSegments
}

func (s *Sender) flush() {
	if err := s.conn.WriteBatch(s.batch, s.batchSegmentSize); err != nil {
		slog.Debug("failed to write UDP batch", "err", err)
	}
	s.resetBatch()
}

func (s *Sender) resetBatch() {
	s.batchSegmentSize = 0
	s.batch = s.batch[:0]
}

func (s *Sender) appendBatch(task sendTask) error {
	defer s.bufferPool.Put(task.data)
	ciphertext, err := s.crypto.Encrypt((*task.data)[:task.n])
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEncryptionFailed, err)
	}
	if len(s.batch) == 0 {
		s.batchSegmentSize = task.n + chacha20.UDPAEADTag
	}
	s.batch = append(s.batch, ciphertext...)
	return nil
}

func (s *Sender) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closing)
		err = s.conn.Close()
		<-s.done
	})
	return err
}

func (s *Sender) SetAddrPort(addr netip.AddrPort) {
	s.conn.SetAddrPort(addr)
}
