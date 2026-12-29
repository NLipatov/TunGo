package udp

import (
	"errors"
	"io"
	"net/netip"
	"testing"

	"tungo/internal/server/session"
)

// sessionConn adapts a test writer to the registration transport a peer
// sender writes through, recording Close and SetAddrPort.
type sessionConn struct {
	io.Writer
	closed bool
	addr   netip.AddrPort
}

func (c *sessionConn) Close() error                    { c.closed = true; return nil }
func (c *sessionConn) SetAddrPort(addr netip.AddrPort) { c.addr = addr }

type encryptFunc func([]byte) ([]byte, error)

func (f encryptFunc) Encrypt(data []byte) ([]byte, error) { return f(data) }

type writeFunc func([]byte) (int, error)

func (f writeFunc) Write(data []byte) (int, error) { return f(data) }

func TestPeerSender_ClassifiesErrors(t *testing.T) {
	cause := errors.New("cause")
	passthrough := encryptFunc(func(data []byte) ([]byte, error) { return data, nil })
	discard := writeFunc(func(data []byte) (int, error) { return len(data), nil })

	for _, tt := range []struct {
		name    string
		crypto  encryptFunc
		writer  writeFunc
		wantErr error
	}{
		{name: "success", crypto: passthrough, writer: discard},
		{
			name:    "encryption",
			crypto:  func([]byte) ([]byte, error) { return nil, cause },
			writer:  discard,
			wantErr: session.ErrEncryption,
		},
		{
			name:    "transport write",
			crypto:  passthrough,
			writer:  func([]byte) (int, error) { return 0, cause },
			wantErr: session.ErrTransportWrite,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := newPeerSender(&sessionConn{Writer: tt.writer}, tt.crypto).Send([]byte("packet"))
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("Send error = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) || !errors.Is(err, cause) {
				t.Fatalf("Send error = %v, want %v wrapping %v", err, tt.wantErr, cause)
			}
		})
	}
}

// Closing the session and following a roaming client must reach the
// registration transport, not stop at the sender.
func TestPeerSender_ForwardsCloseAndAddrPort(t *testing.T) {
	conn := &sessionConn{Writer: io.Discard}
	sender := newPeerSender(conn, encryptFunc(func(data []byte) ([]byte, error) { return data, nil }))

	roamed := netip.MustParseAddrPort("198.51.100.7:4500")
	sender.SetAddrPort(roamed)
	if conn.addr != roamed {
		t.Fatalf("transport address = %v, want %v", conn.addr, roamed)
	}
	if err := sender.Close(); err != nil || !conn.closed {
		t.Fatalf("Close error = %v, transport closed = %v; want the transport closed", err, conn.closed)
	}
}
