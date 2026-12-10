package udp

import (
	"net"
	"tungo/internal/config/settings"
)

// MaxHandshakeDatagramSize is the largest UDP payload that crosses any IPv6
// path unfragmented: the IPv6 minimum MTU minus the IPv6 (40) and UDP (8)
// headers. Handshake messages are split to fit it.
const MaxHandshakeDatagramSize = settings.MinimumIPv6MTU - 40 - 8 // 1232

// FragmentedConn wraps a client UDP conn for the duration of the handshake.
// Write splits each message into fragments of at most MaxHandshakeDatagramSize
// bytes and sends every fragment as its own datagram tagged with
// DatagramKindFragment; the server's registration queue assembles them. Read
// and RemoteAddr pass through: server replies fit one datagram.
//
// Use it only for the handshake: the session must get the original conn,
// since tunnel datagrams are never fragmented this way.
type FragmentedConn struct {
	net.Conn
}

func NewFragmentedConn(conn net.Conn) net.Conn {
	return &FragmentedConn{
		conn,
	}
}

func (f *FragmentedConn) Write(b []byte) (int, error) {
	fragments, err := Split(b, MaxHandshakeDatagramSize-1)
	if err != nil {
		return 0, err
	}
	datagram := make([]byte, MaxHandshakeDatagramSize)
	datagram[0] = DatagramKindFragment
	for _, fragment := range fragments {
		n := 1 + copy(datagram[1:], fragment)
		if _, err := f.Conn.Write(datagram[:n]); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}
