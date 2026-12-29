package ws

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	transport "tungo/internal/transport/tcp"

	"github.com/coder/websocket"
)

type socket interface {
	Reader(context.Context) (websocket.MessageType, io.Reader, error)
	Write(context.Context, websocket.MessageType, []byte) error
	CloseNow() (err error)
}

var _ net.Conn = (*Conn)(nil)

// Conn adapts a WebSocket connection to net.Conn.
type Conn struct {
	conn   socket
	ctx    context.Context
	reader io.Reader
	lAddr  net.Addr
	rAddr  net.Addr
	mtu    int
	stop   func() bool
}

func NewConn(
	ctx context.Context,
	conn *websocket.Conn,
	lAddr, rAddr net.Addr,
	mtu int,
) *Conn {
	c := Conn{
		ctx:   context.WithoutCancel(ctx),
		conn:  conn,
		lAddr: lAddr,
		rAddr: rAddr,
		mtu:   mtu,
	}
	c.stop = context.AfterFunc(ctx, func() {
		_ = conn.CloseNow()
	})
	return &c
}

func (a *Conn) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}

	// Balance oversized writes across messages instead of emitting a tiny tail
	// when the framing prefix takes a full-size payload over the old peer limit.
	messages := 1 + (len(data)-1)/transport.FrameBudget(a.mtu)
	messageSize := 1 + (len(data)-1)/messages
	written := 0
	for written < len(data) {
		end := min(written+messageSize, len(data))
		if err := a.conn.Write(a.ctx, websocket.MessageBinary, data[written:end]); err != nil {
			return written, a.mapWriteErr(err)
		}
		written = end
	}

	return written, nil
}

// Read reads from the current binary WebSocket frame (or fetches the next one).
// Non-binary frames are drained. EOF at frame boundary does not bubble up.
func (a *Conn) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}

	for {
		if a.reader != nil {
			n, err := a.reader.Read(buf)
			switch err {
			case nil:
				if n == 0 {
					return 0, io.ErrNoProgress
				}
				return n, nil
			case io.EOF:
				a.reader = nil
				if n > 0 {
					return n, nil
				}
				continue // next frame
			default:
				a.reader = nil
				return n, a.mapReadErr(err)
			}
		}

		mt, r, err := a.conn.Reader(a.ctx)
		if err != nil {
			return 0, a.mapReadErr(err)
		}

		if mt != websocket.MessageBinary {
			// drain non-binary under the same ctx
			_, _ = io.Copy(io.Discard, r)
			continue
		}

		a.reader = r
	}
}

func (a *Conn) Close() error {
	a.stop()
	// A repeated CloseNow waits for the earlier close to finish and returns net.ErrClosed.
	if err := a.conn.CloseNow(); !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func (a *Conn) LocalAddr() net.Addr {
	if a.lAddr != nil {
		return a.lAddr
	}
	return &net.TCPAddr{}
}

func (a *Conn) RemoteAddr() net.Addr {
	if a.rAddr != nil {
		return a.rAddr
	}
	return &net.TCPAddr{}
}

// SetDeadline is a no-op.
// Idle connections are closed by the client keepalive or the server idle reaper.
func (a *Conn) SetDeadline(deadline time.Time) error {
	return nil
}

// SetReadDeadline is a no-op; see SetDeadline.
func (a *Conn) SetReadDeadline(deadline time.Time) error {
	return nil
}

// SetWriteDeadline is a no-op; see SetDeadline.
func (a *Conn) SetWriteDeadline(deadline time.Time) error {
	return nil
}

// mapReadErr normalizes read-side errors to net.Conn semantics.
func (a *Conn) mapReadErr(err error) error {
	if err == nil {
		return nil
	}
	// Map graceful WS close to io.EOF (as net.Conn Read would do).
	if ce, ok := errors.AsType[websocket.CloseError](err); ok {
		switch ce.Code {
		case websocket.StatusNormalClosure, websocket.StatusGoingAway:
			return io.EOF
		case websocket.StatusAbnormalClosure, websocket.StatusNoStatusRcvd:
			return io.ErrUnexpectedEOF
		}
		// other close codes: return as-is for caller to diagnose
		return err
	}
	return err
}

// mapWriteErr normalizes write-side errors to net.Conn semantics.
func (a *Conn) mapWriteErr(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[websocket.CloseError](err); ok {
		// For writes after close, most net.Conn impls return net.ErrClosed.
		return net.ErrClosed
	}
	return err
}
