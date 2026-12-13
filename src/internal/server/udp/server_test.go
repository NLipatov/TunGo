package udp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	udpcrypto "tungo/internal/protocol/chacha20/udp"
	"tungo/internal/protocol/keys"
	"tungo/internal/protocol/noise"
	tunnelrekey "tungo/internal/protocol/rekey"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/server/session"
)

const testRekeyPacketLen = 3 + 32

type passthroughCrypto struct {
	plaintext []byte
	decrypts  int
	routeID   uint64
}

func (c *passthroughCrypto) Encrypt(data []byte) ([]byte, error) { return data, nil }
func (c *passthroughCrypto) Decrypt([]byte) ([]byte, uint16, error) {
	c.decrypts++
	return c.plaintext, 0, nil
}
func (c *passthroughCrypto) RouteID() uint64 { return c.routeID }

type captureWriter struct {
	packet []byte
}

func (w *captureWriter) Write(packet []byte) (int, error) {
	w.packet = append(w.packet[:0], packet...)
	return len(packet), nil
}

type epochManager struct {
	epoch uint16
}

// rekeyResponder records the Noise pattern chosen by the coordinator.
type rekeyResponder struct {
	pattern *noise.HandshakePattern
}

func (r rekeyResponder) RespondRekey(_, _ []byte, pattern noise.HandshakePattern) ([]byte, []byte, []byte, error) {
	*r.pattern = pattern
	return []byte("noise-msg2"), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32), nil
}

var noiseRekeyCases = []struct {
	name    string
	init    servicepacket.HeaderType
	ack     servicepacket.HeaderType
	pattern noise.HandshakePattern
}{
	{"v2", servicepacket.RekeyInitV2, servicepacket.RekeyAckV2, noise.NoiseIK},
	{"v3", servicepacket.RekeyInitV3, servicepacket.RekeyAckV3, noise.NoiseIKnossPSK},
}

func (m *epochManager) StageEpoch(_, _ []byte) (uint16, error) {
	m.epoch++
	return m.epoch, nil
}
func (*epochManager) PromoteSendEpoch(uint16)   {}
func (*epochManager) RetirePreviousEpoch() bool { return true }

type testTun struct {
	packet []byte
	writes [][]byte
	read   bool
}

func (t *testTun) Read(dst []byte) (int, error) {
	if t.read {
		return 0, io.EOF
	}
	t.read = true
	return copy(dst, t.packet), nil
}
func (t *testTun) Write(packet []byte) (int, error) {
	t.writes = append(t.writes, append([]byte(nil), packet...))
	return len(packet), nil
}
func (*testTun) Close() error { return nil }

func ipv4Packet(src, dst netip.Addr) []byte {
	packet := make([]byte, 20)
	packet[0] = 0x45
	src4 := src.As4()
	dst4 := dst.As4()
	copy(packet[12:16], src4[:])
	copy(packet[16:20], dst4[:])
	return packet
}

func TestServer_HandleKnownPeerWritesPlaintextToTun(t *testing.T) {
	internal := netip.MustParseAddr("10.0.0.2")
	plaintext := ipv4Packet(internal, netip.MustParseAddr("1.1.1.1"))
	crypto := &passthroughCrypto{plaintext: plaintext}
	peer := session.NewPeer(crypto, nil, internal, netip.MustParseAddrPort("192.0.2.1:1"), nil)
	tun := &testTun{}
	server := &Server{tun: tun, peers: session.NewRepository()}
	if err := server.handleKnownPeer(peer.ExternalAddrPort(), peer, nil); err != nil {
		t.Fatal(err)
	}
	if len(tun.writes) != 1 || string(tun.writes[0]) != string(plaintext) {
		t.Fatalf("TUN writes = %q", tun.writes)
	}
}

func TestServer_HandleDatagramLooksUpPeerByRouteID(t *testing.T) {
	internal := netip.MustParseAddr("10.0.0.2")
	external := netip.MustParseAddrPort("192.0.2.1:51820")
	const routeID uint64 = 0x0102030405060708
	crypto := &passthroughCrypto{
		plaintext: ipv4Packet(internal, netip.MustParseAddr("1.1.1.1")),
		routeID:   routeID,
	}
	peer := session.NewPeer(crypto, nil, internal, external, nil)
	peers := session.NewRepository()
	peers.Add(peer)
	tun := &testTun{}
	server := &Server{tun: tun, peers: peers}
	frame := make([]byte, udpcrypto.MinPacketSize)
	binary.BigEndian.PutUint64(frame[:udpcrypto.RouteIDLength], routeID)
	roamed := netip.MustParseAddrPort("192.0.2.2:51820")

	if err := server.handleDatagram(roamed, frame, nil); err != nil {
		t.Fatal(err)
	}
	if crypto.decrypts != 1 || len(tun.writes) != 1 {
		t.Fatalf("known route ID: decrypts=%d writes=%d", crypto.decrypts, len(tun.writes))
	}
	if peer.ExternalAddrPort() != roamed {
		t.Fatalf("external address = %v, want %v", peer.ExternalAddrPort(), roamed)
	}
	// An unknown route ID goes to registration, which rejects the frame
	// without destination metadata before any registrar work.
	binary.BigEndian.PutUint64(frame[:udpcrypto.RouteIDLength], routeID+1)
	if err := server.handleDatagram(roamed, frame, nil); err == nil {
		t.Fatal("unknown route ID must go to registration")
	}
	if crypto.decrypts != 1 {
		t.Fatalf("unknown route ID must not trial-decrypt peers: decrypts=%d", crypto.decrypts)
	}
}

func TestServer_RegistrationRequiresDestination(t *testing.T) {
	r := newRegistrar(t.Context(), nil, nil, nil, nil, netip.Prefix{}, netip.Prefix{})
	server := &Server{peers: session.NewRepository(), registrar: r}
	frame := make([]byte, udpcrypto.MinPacketSize)
	remote := netip.MustParseAddrPort("192.0.2.1:51820")
	if err := server.handleDatagram(remote, frame, nil); err == nil {
		t.Fatal("registration without destination metadata must fail")
	}
	if count := registrationCount(r); count != 0 {
		t.Fatalf("registrations = %d, want 0", count)
	}
}

type failingCrypto struct {
	routeID uint64
}

func (failingCrypto) Encrypt(data []byte) ([]byte, error) { return data, nil }
func (failingCrypto) Decrypt([]byte) ([]byte, uint16, error) {
	return nil, 0, errors.New("authentication failed")
}
func (c failingCrypto) RouteID() uint64 { return c.routeID }

func TestServer_HandleDatagramDropsUndecryptablePacketOfKnownPeer(t *testing.T) {
	const routeID uint64 = 0x0102030405060708
	external := netip.MustParseAddrPort("192.0.2.1:51820")
	peer := session.NewPeer(failingCrypto{routeID: routeID}, nil, netip.MustParseAddr("10.0.0.2"), external, nil)
	peers := session.NewRepository()
	peers.Add(peer)
	tun := &testTun{}
	server := &Server{tun: tun, peers: peers}
	frame := make([]byte, udpcrypto.MinPacketSize)
	binary.BigEndian.PutUint64(frame[:udpcrypto.RouteIDLength], routeID)

	if err := server.handleDatagram(netip.MustParseAddrPort("192.0.2.2:51820"), frame, nil); err != nil {
		t.Fatalf("undecryptable packet must be dropped silently, got %v", err)
	}
	if len(tun.writes) != 0 {
		t.Fatalf("TUN writes = %d, want 0", len(tun.writes))
	}
	// An unauthenticated packet must not move the peer to its source address.
	if peer.ExternalAddrPort() != external {
		t.Fatalf("external address = %v, want %v", peer.ExternalAddrPort(), external)
	}
}

// blockingHandshake signals when registration receives its first packet and
// then waits on the registration queue until the queue is closed.
type blockingHandshake struct {
	udpRegHandshake
	started chan struct{}
	ended   chan struct{}
}

func (h *blockingHandshake) ServerSideHandshake(transport noise.HandshakeTransport) (int, error) {
	buf := make([]byte, 2048)
	if _, err := transport.Read(buf); err != nil {
		return 0, err
	}
	close(h.started)
	_, err := transport.Read(buf)
	close(h.ended)
	return 0, err
}

func TestServer_RunTransportRegistersUnknownPeerAndClosesRegistrationsOnCancel(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := setControlMessage(conn); err != nil {
		t.Fatal(err)
	}

	h := &blockingHandshake{started: make(chan struct{}), ended: make(chan struct{})}
	// The registrar outlives the server context, so only closeAll can close its queues.
	r := newRegistrar(
		context.Background(), conn, session.NewRepository(),
		func() handshake { return h }, nil,
		netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{},
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &Server{ctx: ctx, conn: conn, peers: session.NewRepository(), registrar: r}
	done := make(chan error, 1)
	go func() { done <- server.runTransport() }()

	client, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if _, err := client.Write(make([]byte, udpcrypto.MinPacketSize)); err != nil {
		t.Fatal(err)
	}

	select {
	case <-h.started:
	case <-time.After(2 * time.Second):
		t.Fatal("unknown peer packet did not reach registration")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runTransport returned %v, want nil on cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("runTransport did not stop after cancellation")
	}
	select {
	case <-h.ended:
	case <-time.After(2 * time.Second):
		t.Fatal("registration queue was not closed on shutdown")
	}
}

func TestServer_RunTunRoutesPacketDirectlyToPeer(t *testing.T) {
	internal := netip.MustParseAddr("10.0.0.2")
	tun := &testTun{packet: ipv4Packet(netip.MustParseAddr("1.1.1.1"), internal)}
	writer := &captureWriter{}
	peer := session.NewPeer(&passthroughCrypto{}, nil, internal, netip.MustParseAddrPort("192.0.2.1:1"), newPeerSender(writer, &passthroughCrypto{}))
	peers := session.NewRepository()
	peers.Add(peer)
	server := &Server{ctx: context.Background(), tun: tun, peers: peers}

	if err := server.runTun(); err != io.EOF {
		t.Fatalf("RunTun error = %v, want EOF", err)
	}
	if len(writer.packet) != udpcrypto.PayloadOffset+len(tun.packet) {
		t.Fatalf("sent length = %d, want %d", len(writer.packet), udpcrypto.PayloadOffset+len(tun.packet))
	}
	if string(writer.packet[udpcrypto.PayloadOffset:]) != string(tun.packet) {
		t.Fatal("sent payload differs from TUN packet")
	}
}

type failingEncryptCrypto struct{}

func (failingEncryptCrypto) Encrypt([]byte) ([]byte, error) {
	return nil, errors.New("nonce exhausted")
}
func (failingEncryptCrypto) Decrypt([]byte) ([]byte, uint16, error) { return nil, 0, nil }

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("no buffer space available") }

func TestServer_RunTunSendFailure(t *testing.T) {
	for _, tt := range []struct {
		name        string
		crypto      chacha20.Crypto
		writer      io.Writer
		wantDeleted bool
	}{
		{name: "success keeps peer", crypto: &passthroughCrypto{}, writer: &captureWriter{}},
		{name: "transport write keeps peer", crypto: &passthroughCrypto{}, writer: failingWriter{}},
		{name: "encryption deletes peer", crypto: failingEncryptCrypto{}, writer: &captureWriter{}, wantDeleted: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			internal := netip.MustParseAddr("10.0.0.2")
			tun := &testTun{packet: ipv4Packet(netip.MustParseAddr("1.1.1.1"), internal)}
			peer := session.NewPeer(tt.crypto, nil, internal, netip.MustParseAddrPort("192.0.2.1:1"), newPeerSender(tt.writer, tt.crypto))
			peers := session.NewRepository()
			peers.Add(peer)
			server := &Server{ctx: context.Background(), tun: tun, peers: peers}

			if err := server.runTun(); err != io.EOF {
				t.Fatalf("RunTun error = %v, want EOF", err)
			}
			if peer.IsClosed() != tt.wantDeleted {
				t.Fatalf("peer closed = %v, want %v", peer.IsClosed(), tt.wantDeleted)
			}
			_, err := peers.GetByInternalAddrPort(internal)
			if found := err == nil; found == tt.wantDeleted {
				t.Fatalf("peer found in repository = %v, want %v", found, !tt.wantDeleted)
			}
		})
	}
}

func TestServer_PingDoesNotRequireRekey(t *testing.T) {
	writer := &captureWriter{}
	peer := session.NewPeer(&passthroughCrypto{}, nil, netip.Addr{}, netip.AddrPort{}, newPeerSender(writer, &passthroughCrypto{}))
	server := &Server{}
	ping := make([]byte, 3)
	if err := servicepacket.Encode(servicepacket.Ping, ping); err != nil {
		t.Fatal(err)
	}

	handled, err := server.handleService(peer, 0, ping)
	if err != nil || !handled {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	kind, ok := servicepacket.Parse(writer.packet[udpcrypto.PayloadOffset:])
	if !ok || kind != servicepacket.Pong {
		t.Fatalf("response kind=%v ok=%v", kind, ok)
	}
}

func TestServer_RekeySendsAckWithoutPrematureUDPActivation(t *testing.T) {
	deriver := &keys.DefaultKeyDeriver{}
	clientPub, _, err := deriver.GenerateX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	init := make([]byte, testRekeyPacketLen)
	copy(init[3:], clientPub[:])
	if err := servicepacket.Encode(servicepacket.RekeyInit, init); err != nil {
		t.Fatal(err)
	}
	fsm := rekey.NewStateMachine(&epochManager{}, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	coordinator := tunnelrekey.NewServerRekeyCoordinator(fsm, nil)
	writer := &captureWriter{}
	peer := session.NewPeer(&passthroughCrypto{}, coordinator, netip.Addr{}, netip.AddrPort{}, newPeerSender(writer, &passthroughCrypto{}))
	server := &Server{}

	handled, err := server.handleService(peer, 0, init)
	if err != nil || !handled {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	kind, ok := servicepacket.Parse(writer.packet[udpcrypto.PayloadOffset:])
	if !ok || kind != servicepacket.RekeyAck {
		t.Fatalf("response kind=%v ok=%v", kind, ok)
	}
	if got := fsm.SendEpoch(); got != 0 {
		t.Fatalf("send epoch=%d, want old epoch 0 until authenticated peer traffic", got)
	}
}

func TestServer_NoiseRekeySendsAckWithoutPrematureUDPActivation(t *testing.T) {
	for _, tc := range noiseRekeyCases {
		t.Run(tc.name, func(t *testing.T) {
			init := append(make([]byte, 3), []byte("noise-msg1")...)
			if err := servicepacket.Encode(tc.init, init); err != nil {
				t.Fatal(err)
			}
			var pattern noise.HandshakePattern
			fsm := rekey.NewStateMachine(&epochManager{}, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
			coordinator := tunnelrekey.NewServerRekeyCoordinator(fsm, rekeyResponder{pattern: &pattern})
			writer := &captureWriter{}
			peer := session.NewPeer(&passthroughCrypto{}, coordinator, netip.Addr{}, netip.AddrPort{}, newPeerSender(writer, &passthroughCrypto{}))
			server := &Server{}

			handled, err := server.handleService(peer, 0, init)
			if err != nil || !handled {
				t.Fatalf("handled=%v err=%v", handled, err)
			}
			response := writer.packet[udpcrypto.PayloadOffset:]
			kind, ok := servicepacket.Parse(response)
			if !ok || kind != tc.ack || string(response[3:]) != "noise-msg2" {
				t.Fatalf("unexpected response: kind=%v ok=%v body=%q", kind, ok, response[3:])
			}
			if pattern != tc.pattern {
				t.Fatalf("responder pattern=%d, want %d", pattern, tc.pattern)
			}
			if got := fsm.SendEpoch(); got != 0 {
				t.Fatalf("send epoch=%d, want old epoch 0 until authenticated peer traffic", got)
			}
		})
	}
}
