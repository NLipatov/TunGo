package tcp

import (
	"fmt"
	"io"
	"sync"

	"tungo/internal/protocol/chacha20"
)

const (
	batchCap = 1024 * 64
)

type dataSendTask struct {
	data *[]byte
	n    int
}

type controlSendTask struct {
	data  *[]byte
	n     int
	after func()
}

type Sender struct {
	writeCloser io.WriteCloser
	crypto      interface {
		Encrypt([]byte) ([]byte, error)
	}
	dataq         chan dataSendTask
	controlq      chan controlSendTask
	done, closing chan struct{}
	closeOnce     sync.Once
	err           error
	bufferPool    sync.Pool
	maxFrameSize  int
}

func NewSender(
	writeCloser io.WriteCloser,
	crypto interface {
		Encrypt([]byte) ([]byte, error)
	},
	mtu int,
) *Sender {
	return &Sender{
		writeCloser:  writeCloser,
		crypto:       crypto,
		controlq:     make(chan controlSendTask, 4),
		dataq:        make(chan dataSendTask, 1024),
		closing:      make(chan struct{}),
		done:         make(chan struct{}),
		maxFrameSize: FrameBudget(mtu),
		bufferPool: sync.Pool{
			New: func() any {
				buffer := make([]byte, FrameBudget(mtu))
				return &buffer
			},
		},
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
		err = s.writeCloser.Close()
		<-s.done
	})
	return err
}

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
	case s.dataq <- dataSendTask{
		data: buf,
		n:    chacha20.TCPEpochPrefixSize + copied,
	}:
	default:
		s.bufferPool.Put(buf)
		return ErrSendQueueFull
	}
	return nil
}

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
	// batch is owned by this goroutine and reused once each synchronous Write returns.
	batch := make([]byte, 0, batchCap)
	for {
		select {
		case <-s.closing:
			s.err = ErrSenderClosed
			return
		case task := <-s.dataq:
			if err := s.sendBatch(batch, task); err != nil {
				s.err = err
				_ = s.writeCloser.Close()
				return
			}
		case task := <-s.controlq:
			err := s.encryptAndWrite(batch, (*task.data)[:task.n])
			s.bufferPool.Put(task.data)
			if err != nil {
				s.err = err
				_ = s.writeCloser.Close()
				return
			}
			if task.after != nil {
				task.after()
			}
		}
	}
}

func (s *Sender) encryptAndWrite(batch, plaintext []byte) error {
	frame, err := s.appendFrame(batch[:0], plaintext)
	if err != nil {
		return err
	}
	if _, err = s.writeCloser.Write(frame); err != nil {
		return fmt.Errorf("%w: %w", ErrWriteFailed, err)
	}
	return nil
}

func (s *Sender) sendBatch(batch []byte, task dataSendTask) error {
	var err error
	var drain bool
	batch, err = s.appendFrame(batch[:0], (*task.data)[:task.n])
	s.bufferPool.Put(task.data)
	for err == nil &&
		!drain &&
		len(batch)+LengthPrefix+s.maxFrameSize <= cap(batch) {
		select {
		case task = <-s.dataq:
			batch, err = s.appendFrame(batch, (*task.data)[:task.n])
			s.bufferPool.Put(task.data)
		default:
			drain = true
		}
	}
	if err != nil {
		return err
	}
	if _, err = s.writeCloser.Write(batch); err != nil {
		return fmt.Errorf("%w: %w", ErrWriteFailed, err)
	}
	return nil
}

func (s *Sender) appendFrame(batch, data []byte) ([]byte, error) {
	ciphertext, err := s.crypto.Encrypt(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEncryptionFailed, err)
	}
	return AppendFrame(batch, ciphertext), nil
}
