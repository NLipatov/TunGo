package udp

import (
	"bytes"
	"net"
	"slices"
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

func TestClientConn_DatagramsSplitsJoinedBatch(t *testing.T) {
	client, server := newLoopbackPair(t, time.Second)
	if !EnableGRO(client.conn) {
		t.Skip("kernel does not support UDP GRO")
	}
	address := client.conn.LocalAddr().(*net.UDPAddr).AddrPort()
	sender := newGSOWriter(server, nil, address)
	if sender.gsoOOB == nil {
		t.Skip("kernel does not support UDP GSO")
	}
	const size = 1000
	batch := newTestBatch(size, size*10+300)
	if err := sender.WriteBatch(batch, size); err != nil {
		t.Fatal(err)
	}
	requireRead(t, client, slices.Collect(slices.Chunk(batch, size))...)

	requireNoReadAllocs(t, client, func() error { return sender.WriteBatch(batch, size) })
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
