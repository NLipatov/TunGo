package udp

import (
	"bytes"
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

func TestEnableGRO_JoinsDatagrams(t *testing.T) {
	const size = 1000
	for _, tt := range []struct {
		name     string
		total    int
		wantSize int
	}{
		{"batch with a short last datagram", size*10 + 300, size},
		{"single datagram", size, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, server := newLoopbackPair(t, time.Second)
			if client.gsoOOB == nil {
				t.Skip("kernel does not support UDP GSO")
			}
			if !EnableGRO(server) {
				t.Skip("kernel does not support UDP GRO")
			}
			batch := newTestBatch(size, tt.total)
			if err := client.WriteBatch(batch, size); err != nil {
				t.Fatal(err)
			}
			buf, oob := make([]byte, 65535), make([]byte, 1024)
			n, oobn, _, _, err := server.ReadMsgUDPAddrPort(buf, oob)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf[:n], batch) {
				t.Fatalf("one read returned %d bytes, want the whole batch of %d", n, len(batch))
			}
			if got := SegmentSize(oob[:oobn]); got != tt.wantSize {
				t.Fatalf("SegmentSize() = %d, want %d", got, tt.wantSize)
			}
			// The server also receives an address message, and the kernel does not promise the order.
			address := (&ipv4.ControlMessage{Src: net.IPv4(127, 0, 0, 1)}).Marshal()
			if got := SegmentSize(append(address, oob[:oobn]...)); got != tt.wantSize {
				t.Fatalf("SegmentSize() after an address message = %d, want %d", got, tt.wantSize)
			}
		})
	}
}

func TestEnableGRO_UnusableSocket(t *testing.T) {
	_, closed := newLoopbackPair(t, time.Second)
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	for name, conn := range map[string]*net.UDPConn{"closed": closed, "uninitialized": {}} {
		if EnableGRO(conn) {
			t.Errorf("GRO is reported as enabled on a socket that is %s", name)
		}
	}
}

func TestSegmentSize_MalformedControlMessage(t *testing.T) {
	if got := SegmentSize([]byte{1, 2, 3}); got != 0 {
		t.Fatalf("SegmentSize() = %d, want 0", got)
	}
}
