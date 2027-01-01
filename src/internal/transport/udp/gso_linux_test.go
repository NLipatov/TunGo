package udp

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func newGSOTestPair(t *testing.T, serverNetwork, clientAddr, serverAddr string) (*serverConn, *net.UDPConn) {
	t.Helper()
	listener, err := net.ListenUDP(serverNetwork, nil)
	if err != nil {
		t.Skipf("listen %s: %v", serverNetwork, err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	client, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(clientAddr), 0)))
	if err != nil {
		t.Skipf("listen on %s: %v", clientAddr, err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if !supportsGSO(listener) {
		t.Skip("kernel does not support UDP GSO")
	}
	adapter := NewServerConn(
		listener, client.LocalAddr().(*net.UDPAddr).AddrPort(), netip.MustParseAddr(serverAddr), &mockQueue{},
	)
	if adapter.gsoOOB == nil {
		t.Fatal("GSO is supported but not enabled")
	}
	return adapter, client
}

// GSO batches must keep the source address selected at registration.
func TestServerConn_WriteBatch_GSO(t *testing.T) {
	for _, tt := range []struct {
		name, network, client, server string
	}{
		{"IPv4", "udp4", "127.0.0.1", "127.0.0.2"},
		{"IPv4 on dual-stack socket", "udp", "127.0.0.1", "127.0.0.2"},
		{"IPv6", "udp6", "::1", "::1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			adapter, client := newGSOTestPair(t, tt.network, tt.client, tt.server)
			batch := newTestBatch(1400, 1400*9+300)
			if err := adapter.WriteBatch(batch, 1400); err != nil {
				t.Fatal(err)
			}
			if adapter.gsoOOB == nil {
				t.Fatal("kernel rejected the GSO batch")
			}
			requireDatagrams(t, client, batch, 1400, netip.MustParseAddr(tt.server))
		})
	}
}

// A batch the kernel rejects must still be delivered, and GSO must stay off.
func TestServerConn_WriteBatch_GSORejected(t *testing.T) {
	adapter, client := newGSOTestPair(t, "udp4", "127.0.0.1", "127.0.0.2")
	batch := newTestBatch(10, 10*200) // more segments than any kernel accepts (64 or 128)
	if err := adapter.WriteBatch(batch, 10); err != nil {
		t.Fatal(err)
	}
	if adapter.gsoOOB != nil {
		t.Fatal("GSO must be disabled after rejection")
	}
	requireDatagrams(t, client, batch, 10, netip.MustParseAddr("127.0.0.2"))
}

// A connected socket has no source address control message, only the segment size.
func TestClientConn_WriteBatch_GSORejected(t *testing.T) {
	ad, server := newLoopbackPair(t, time.Second)
	if ad.gsoOOB == nil {
		t.Skip("kernel does not support UDP GSO")
	}
	batch := newTestBatch(10, 10*200)
	if err := ad.WriteBatch(batch, 10); err != nil {
		t.Fatal(err)
	}
	if ad.gsoOOB != nil {
		t.Fatal("GSO must be disabled after rejection")
	}
	requireDatagrams(t, server, batch, 10, netip.MustParseAddr("127.0.0.1"))
}
