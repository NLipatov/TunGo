package tcp

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
)

const LengthPrefix = 2

// FramedConn reads and writes length-prefixed (LP) frames over a stream connection.
// Writes are serialized; concurrent reads, or adapters that do not support
// simultaneous Read and Write, still require external synchronization.
type FramedConn struct {
	net.Conn
	maxFrameSize int

	writeMu     sync.Mutex
	writeBuffer []byte

	// bufReader amortizes underlying Read syscalls: header + payload served from a single buffer refill.
	bufReader *bufio.Reader
	// pre-allocated header buffer for reads (to avoid any chance of escape/allocation)
	readHeaderBuffer [2]byte

	framesBuf []byte
}

func NewFramedConn(
	conn net.Conn,
	maxFrameSize int,
) (*FramedConn, error) {
	if conn == nil {
		return nil, fmt.Errorf("adapter must not be nil")
	}
	if maxFrameSize <= 0 {
		return nil, fmt.Errorf("frame cap must be > 0")
	}
	if maxFrameSize > math.MaxUint16 {
		return nil, fmt.Errorf("max frame size %d exceeds u16 transport cap %d", maxFrameSize, math.MaxUint16)
	}
	return &FramedConn{
		Conn:         conn,
		maxFrameSize: maxFrameSize,
		writeBuffer:  make([]byte, LengthPrefix+maxFrameSize),
		bufReader:    bufio.NewReader(conn),
	}, nil
}

func (f *FramedConn) WriteFrames(frames [][]byte) error {
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	f.framesBuf = f.framesBuf[:0]
	for _, frame := range frames {
		if len(frame) == 0 {
			return ErrZeroLengthFrame
		}
		if len(frame) > f.maxFrameSize {
			return ErrMaxFrameSizeExceeded
		}
		f.framesBuf = f.appendLPFrame(f.framesBuf, frame)
	}
	return f.writeFull(f.Conn, f.framesBuf)
}

// Write writes one u16-BE length-prefixed frame. Returns len(data) on success.
// Header and payload share one write so message transports do not send the
// length prefix as a separate message. The frame buffer is reused under writeMu.
// NOTE: On errors adapter DOES NOT drain; the caller MUST close the connection.
func (f *FramedConn) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, ErrZeroLengthFrame
	}
	if len(data) > f.maxFrameSize {
		return 0, ErrMaxFrameSizeExceeded
	}
	f.writeMu.Lock()
	defer f.writeMu.Unlock()

	frame := f.appendLPFrame(f.writeBuffer[:0], data)
	if err := f.writeFull(f.Conn, frame); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (f *FramedConn) writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if n > 0 {
			p = p[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// Read reads exactly one u16-BE length-prefixed frame into buffer and returns payload size.
// NOTE: On errors adapter DOES NOT drain; the caller MUST close the connection.
func (f *FramedConn) Read(buffer []byte) (int, error) {
	if _, err := io.ReadFull(f.bufReader, f.readHeaderBuffer[:]); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidLengthPrefixHeader, err)
	}
	length := int(binary.BigEndian.Uint16(f.readHeaderBuffer[:]))
	if length == 0 {
		return 0, ErrZeroLengthFrame
	}
	if length > f.maxFrameSize {
		return 0, ErrMaxFrameSizeExceeded
	}
	if length > len(buffer) {
		return 0, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(f.bufReader, buffer[:length]); err != nil {
		return 0, err
	}
	return length, nil
}

// appendLPFrame appends a length-prefixed (LP) frame.
// len(payload) must not exceed math.MaxUint16.
// LP-frame wire:
//
//	| 2B | LP Bytes |
//	| LP | Payload  |
func (f *FramedConn) appendLPFrame(buf, payload []byte) []byte {
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(payload)))
	return append(buf, payload...)
}
