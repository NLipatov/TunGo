package tcp

import (
	"fmt"
	"io"
	"sync"

	"tungo/internal/protocol/chacha20"
)

// FrameWriteCloser writes frames as consecutive LP frames; *framedConn implements it.
type FrameWriteCloser interface {
	WriteFrames(frames [][]byte) error
	Close() error
}

const (
	batchCap = 1024 * 64
)

type sendTask struct {
	data *[]byte
	n    int
}

type controlSendTask struct {
	sendTask
	after func()
}

type Sender struct {
	w      FrameWriteCloser
	crypto interface {
		Encrypt([]byte) ([]byte, error)
	}
	dataq         chan sendTask
	controlq      chan controlSendTask
	done, closing chan struct{}
	closeOnce     sync.Once
	err           error
	bufferPool    sync.Pool
	maxFrameSize  int
	batchFrames   [][]byte
	batchBuffers  []*[]byte
	batchTotal    int
}

func NewSender(
	frameWriterCloser FrameWriteCloser,
	crypto interface {
		Encrypt([]byte) ([]byte, error)
	},
	mtu int,
) *Sender {
	maxFrameSize := FrameBudget(mtu)
	return &Sender{
		w:            frameWriterCloser,
		crypto:       crypto,
		controlq:     make(chan controlSendTask, 4),
		dataq:        make(chan sendTask, 1024),
		closing:      make(chan struct{}),
		done:         make(chan struct{}),
		maxFrameSize: maxFrameSize,
		bufferPool: sync.Pool{
			New: func() any {
				buffer := make([]byte, maxFrameSize)
				return &buffer
			},
		},
		batchFrames:  make([][]byte, 0, (batchCap+maxFrameSize-1)/maxFrameSize),
		batchBuffers: make([]*[]byte, 0, (batchCap+maxFrameSize-1)/maxFrameSize),
	}
}

// Run writes queued frames until Close or a write failure and returns the cause.
// Call it exactly once; Close stops it and waits for it to return.
func (s *Sender) Run() error {
	defer close(s.done)
	s.processSendQueue()
	return s.err
}

func (s *Sender) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closing)
		err = s.w.Close()
		<-s.done
	})
	return err
}

// Append queues the packet; Run batches queued packets by itself.
func (s *Sender) Append(plaintext []byte) error { return s.Send(plaintext) }

// Flush does nothing: Run sends queued packets by itself.
func (s *Sender) Flush() error { return nil }

// Send queues a packet without blocking; it drops the packet and returns
// ErrSendQueueFull when the queue is full.
func (s *Sender) Send(plaintext []byte) error {
	if len(plaintext)+chacha20.TCPOverhead > s.maxFrameSize {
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
	copied := copy((*buf)[chacha20.TCPEpochPrefixSize:], plaintext)
	select {
	case s.dataq <- sendTask{
		data: buf,
		n:    chacha20.TCPEpochPrefixSize + copied,
	}:
	default:
		s.bufferPool.Put(buf)
		return ErrSendQueueFull
	}
	return nil
}

// SendControl queues a control frame, waiting for queue space instead of
// dropping it, and calls after once the frame is written.
func (s *Sender) SendControl(plaintext []byte, after func()) error {
	if len(plaintext)+chacha20.TCPOverhead > s.maxFrameSize {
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
	copied := copy((*buf)[chacha20.TCPEpochPrefixSize:], plaintext)
	select {
	case <-s.done:
		s.bufferPool.Put(buf)
		return s.err
	case <-s.closing:
		s.bufferPool.Put(buf)
		return ErrSenderClosed
	case s.controlq <- controlSendTask{
		data:  buf,
		n:     chacha20.TCPEpochPrefixSize + copied,
		after: after,
	}:
	}
	return nil
}

func (s *Sender) processSendQueue() {
	for {
		s.resetBatch()
		select {
		case <-s.closing:
			s.err = ErrSenderClosed
			return
		case task := <-s.dataq:
			var drain bool
			if err := s.appendFrame(task); err != nil {
				s.err = err
				_ = s.w.Close()
				return
			}
			for !drain && s.batchTotal+s.maxFrameSize <= batchCap {
				select {
				case task = <-s.dataq:
					if err := s.appendFrame(task); err != nil {
						s.err = err
						_ = s.w.Close()
						return
					}
				default:
					drain = true
				}
			}
			if err := s.w.WriteFrames(s.batchFrames); err != nil {
				s.err = fmt.Errorf("%w: %w", ErrWriteFailed, err)
				_ = s.w.Close()
				return
			}
			for _, b := range s.batchBuffers {
				s.bufferPool.Put(b)
			}
		case task := <-s.controlq:
			if err := s.appendFrame(task.sendTask); err != nil {
				s.err = err
				_ = s.w.Close()
				return
			}
			if err := s.w.WriteFrames(s.batchFrames); err != nil {
				s.err = fmt.Errorf("%w: %w", ErrWriteFailed, err)
				_ = s.w.Close()
				return
			}
			s.bufferPool.Put(task.data)
			if task.after != nil {
				task.after()
			}
		}
	}
}

func (s *Sender) resetBatch() {
	s.batchBuffers = s.batchBuffers[:0]
	s.batchFrames = s.batchFrames[:0]
	s.batchTotal = 0
}

func (s *Sender) appendFrame(task sendTask) error {
	ciphertext, err := s.crypto.Encrypt((*task.data)[:task.n])
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEncryptionFailed, err)
	}
	s.batchFrames = append(s.batchFrames, ciphertext)
	s.batchBuffers = append(s.batchBuffers, task.data)
	s.batchTotal += len(ciphertext)
	return nil
}
