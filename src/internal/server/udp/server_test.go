package udp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	"tungo/internal/protocol/keys"
	"tungo/internal/protocol/noise"
	tunnelrekey "tungo/internal/protocol/rekey"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/server/session"
	"tungo/internal/transport/fragment"
	transport "tungo/internal/transport/udp"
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

// captureWriter keeps the last packet in packet and every packet in packets.
type captureWriter struct {
	packet  []byte
	packets [][]byte
}

func (w *captureWriter) Write(packet []byte) (int, error) {
	w.packet = append(w.packet[:0], packet...)
	w.packets = append(w.packets, append([]byte(nil), packet...))
	return len(packet), nil
}

// sessionConn passes each datagram of a batch to a test writer.
type sessionConn struct{ io.Writer }

func (c *sessionConn) WriteBatch(batch []byte, segmentSize int) error {
	for datagram := range slices.Chunk(batch, segmentSize) {
		if _, err := c.Write(datagram); err != nil {
			return err
		}
	}
	return nil
}
func (*sessionConn) Close() error               { return nil }
func (*sessionConn) SetAddrPort(netip.AddrPort) {}

func newSender(writer io.Writer, crypto chacha20.Crypto, mtu int) *transport.Sender {
	return transport.NewSender(&sessionConn{writer}, crypto, mtu)
}

// assembleAck reassembles the service packet the server sent as Fragment
// service packets, and checks every datagram against the budget for mtu.
func assembleAck(t *testing.T, packets [][]byte, mtu int) []byte {
	t.Helper()
	var assembler fragment.Assembler
	budget := transport.FragmentBudget(mtu)
	for i, packet := range packets {
		// packet holds route-id, nonce and payload; the passthrough crypto
		// leaves out the AEAD tag the real one appends.
		if size := len(packet) + chacha20poly1305.Overhead; size > budget {
			t.Fatalf("datagram %d is %d bytes once encrypted, exceeds budget %d", i, size, budget)
		}
		payload := packet[chacha20.UDPPayloadOffset:]
		if kind, _, ok := servicepacket.Parse(payload); !ok || kind != servicepacket.Fragment {
			t.Fatalf("datagram %d kind=%v ok=%v, want Fragment", i, kind, ok)
		}
		assembled, done, err := assembler.Assemble(payload[servicepacket.HeaderLen:])
		if err != nil {
			t.Fatalf("datagram %d: %v", i, err)
		}
		if done {
			if i != len(packets)-1 {
				t.Fatalf("assembled after %d of %d datagrams", i+1, len(packets))
			}
			return assembled
		}
	}
	t.Fatalf("ack not assembled from %d datagrams", len(packets))
	return nil
}

type epochManager struct {
	epoch uint16
}

// rekeyResponder records the Noise pattern chosen by the coordinator.
type rekeyResponder struct {
	pattern *noise.HandshakePattern
	msg2    []byte // "noise-msg2" when empty
}

func (r rekeyResponder) RespondRekey(_, _ []byte, pattern noise.HandshakePattern) ([]byte, []byte, []byte, error) {
	*r.pattern = pattern
	msg2 := r.msg2
	if len(msg2) == 0 {
		msg2 = []byte("noise-msg2")
	}
	return msg2, bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32), nil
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

// errTestTunEmpty is temporary, like the EAGAIN of a real TUN.
type errTestTunEmpty struct{}

func (errTestTunEmpty) Error() string   { return "TUN is empty" }
func (errTestTunEmpty) Temporary() bool { return true }

// testTun delivers bursts of packets: Read waits for the next burst, TryRead
// reads only what is left of the current one. After the last burst Read
// returns io.EOF.
type testTun struct {
	bursts  [][][]byte
	pending [][]byte
	onRead  func() // called before Read waits
	idle    int
	writes  [][]byte
}

func (t *testTun) Read(dst []byte) (int, error) {
	t.idle = 0
	if len(t.pending) == 0 {
		if t.onRead != nil {
			t.onRead()
		}
		if len(t.bursts) == 0 {
			return 0, io.EOF
		}
		t.pending, t.bursts = t.bursts[0], t.bursts[1:]
	}
	return t.next(dst), nil
}

func (t *testTun) TryRead(dst []byte) (int, error) {
	if len(t.pending) == 0 {
		if t.idle++; t.idle > 100 {
			panic("the server spins on an empty TUN")
		}
		return 0, errTestTunEmpty{}
	}
	return t.next(dst), nil
}

func (t *testTun) next(dst []byte) int {
	n := copy(dst, t.pending[0])
	t.pending = t.pending[1:]
	return n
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
	// An active session of the client keeps the new one staged until it
	// proves itself.
	activatePeer(t, peers, session.NewPeer(&passthroughCrypto{routeID: routeID + 100}, nil, internal, external, nil))
	peers.Stage(peer)
	tun := &testTun{}
	server := &Server{tun: tun, peers: peers, responder: &udpRegResponder{}}
	frame := make([]byte, chacha20.UDPOverhead)
	binary.BigEndian.PutUint64(frame[:chacha20.UDPRouteIDSize], routeID)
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
	// The first datagram that decrypts proves the session and promotes it.
	if routed, err := peers.FindByDestinationIP(internal); !peer.IsPromoted() || err != nil || routed != peer {
		t.Fatalf("the first decrypted datagram must promote the peer: promoted=%v routed=%p err=%v", peer.IsPromoted(), routed, err)
	}
	// An unknown route ID goes to registration, which rejects the frame
	// without destination metadata before any registrar work.
	binary.BigEndian.PutUint64(frame[:chacha20.UDPRouteIDSize], routeID+1)
	if err := server.handleDatagram(roamed, frame, nil); err == nil {
		t.Fatal("unknown route ID must go to registration")
	}
	if crypto.decrypts != 1 {
		t.Fatalf("unknown route ID must not trial-decrypt peers: decrypts=%d", crypto.decrypts)
	}
}

// A whole datagram the responder does not accept is dropped before the server
// parses its destination or the registrar does any work; a fragment cannot be
// screened yet and goes on to registration.
func TestServer_ScreensWholeDatagramsBeforeRegistration(t *testing.T) {
	responder := newRecordingResponder()
	responder.rejects = true
	r := newRegistrar(t.Context(), nil, nil, responder, nil, netip.Prefix{}, netip.Prefix{}, settings.DefaultMTU)
	server := &Server{peers: session.NewRepository(), registrar: r, responder: responder}
	remote := netip.MustParseAddrPort("192.0.2.1:51820")

	// No destination metadata: parsing it would fail, so a nil error shows
	// the datagram was dropped before the parse.
	junk := make([]byte, chacha20.UDPOverhead)
	junk[0] = byte(noise.NoiseIK)
	if err := server.handleDatagram(remote, junk, nil); err != nil {
		t.Fatalf("a rejected datagram must be dropped before its destination is parsed: %v", err)
	}
	if registrationCount(r) != 0 || responder.screened.Load() != 1 || responder.calls.Load() != 0 {
		t.Fatalf("registrations=%d screened=%d started=%d; want 0, 1, 0", registrationCount(r), responder.screened.Load(), responder.calls.Load())
	}

	piece := make([]byte, chacha20.UDPOverhead)
	piece[0] = fragment.Marker
	if err := server.handleDatagram(remote, piece, nil); err == nil {
		t.Fatal("a fragment must pass the screen and reach the destination parse")
	}
	if responder.screened.Load() != 1 {
		t.Fatal("a fragment must not be screened before assembly")
	}
}

func TestServer_RegistrationRequiresDestination(t *testing.T) {
	r := newRegistrar(t.Context(), nil, nil, nil, nil, netip.Prefix{}, netip.Prefix{}, settings.DefaultMTU)
	server := &Server{peers: session.NewRepository(), registrar: r, responder: acceptingResponder{}}
	frame := make([]byte, chacha20.UDPOverhead)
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
	owner := session.NewPeer(&passthroughCrypto{routeID: routeID + 100}, nil, netip.MustParseAddr("10.0.0.2"), external, nil)
	activatePeer(t, peers, owner)
	peers.Stage(peer)
	tun := &testTun{}
	server := &Server{tun: tun, peers: peers}
	frame := make([]byte, chacha20.UDPOverhead)
	binary.BigEndian.PutUint64(frame[:chacha20.UDPRouteIDSize], routeID)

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
	// Nor may it promote the peer: only a packet that decrypts proves a session.
	if peer.IsPromoted() {
		t.Fatal("an undecryptable packet must not promote the peer")
	}
	if routed, err := peers.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); err != nil || routed != owner {
		t.Fatalf("an unproven peer must not take the internal address: peer=%p err=%v", routed, err)
	}
}

// blockingResponder signals when registration receives its first packet and
// then waits on the registration queue until the queue is closed.
type blockingResponder struct {
	started chan struct{}
	ended   chan struct{}
}

func (*blockingResponder) Accepts([]byte) bool { return true }

func (r *blockingResponder) Respond(_ context.Context, _ time.Duration, transport noise.ServerTransportCloser) (int, *noise.Handshake, error) {
	if _, err := transport.ReadMessage(); err != nil {
		return 0, nil, err
	}
	close(r.started)
	_, err := transport.ReadMessage()
	close(r.ended)
	_ = transport.Close()
	return 0, nil, err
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

	h := &blockingResponder{started: make(chan struct{}), ended: make(chan struct{})}
	// The registrar outlives the server context, so only closeAll can close its queues.
	r := newRegistrar(
		context.Background(), conn, session.NewRepository(),
		h, nil,
		netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU,
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := &Server{
		ctx: ctx, conn: conn, peers: session.NewRepository(), registrar: r, responder: h,
		mtu:             settings.DefaultMTU,
		transportBuffer: make([]byte, transport.DatagramBudget(settings.DefaultMTU)),
	}
	done := make(chan error, 1)
	go func() { done <- server.runTransport() }()

	client, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	// A whole (unfragmented) message: its first byte is a pattern, not the fragment marker.
	msg1 := make([]byte, chacha20.UDPOverhead)
	msg1[0] = byte(noise.NoiseIK)
	if _, err := client.Write(msg1); err != nil {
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

const sealedTag = 0xee

// sealedCrypto accepts only whole datagrams, which end with sealedTag.
type sealedCrypto struct{ passthroughCrypto }

func (*sealedCrypto) Decrypt(datagram []byte) ([]byte, uint16, error) {
	last := len(datagram) - 1
	if last < chacha20.UDPRouteIDSize || datagram[last] != sealedTag {
		return nil, 0, errors.New("not a whole datagram")
	}
	// Writing past the end of a datagram must not reach the next one.
	_ = append(datagram, bytes.Repeat([]byte{0xff}, chacha20.UDPRouteIDSize)...)
	return datagram[chacha20.UDPRouteIDSize:last], 0, nil
}

// sealedDatagram returns a datagram of the given size for route ID 0.
func sealedDatagram(packet []byte, size int) []byte {
	datagram := make([]byte, size)
	copy(datagram[chacha20.UDPRouteIDSize:], packet)
	datagram[size-1] = sealedTag
	return datagram
}

// channelTun passes every written packet to packets.
type channelTun struct {
	testTun
	packets chan []byte
}

func (t *channelTun) Write(packet []byte) (int, error) {
	t.packets <- bytes.Clone(packet)
	return len(packet), nil
}

// rejectingResponder accepts no handshakes, so datagrams of unknown peers are dropped.
type rejectingResponder struct{ *blockingResponder }

func (rejectingResponder) Accepts([]byte) bool { return false }

// startTransport runs the receive loop of a server with one peer, which newPeer
// creates for the address of the returned client socket.
func startTransport(t *testing.T, newPeer func(client netip.AddrPort) *session.Peer) (*Server, *net.UDPConn, *channelTun) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client, err := net.DialUDP("udp4", nil, conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	peers := session.NewRepository()
	activatePeer(t, peers, newPeer(client.LocalAddr().(*net.UDPAddr).AddrPort()))
	tun := &channelTun{packets: make(chan []byte, 64)}
	ctx, cancel := context.WithCancel(t.Context())
	server, err := New(
		ctx, tun, conn, peers, rejectingResponder{},
		netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{}, settings.DefaultMTU,
	)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.runTransport() }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("runTransport() = %v, want nil on cancellation", err)
		}
	})
	return server, client, tun
}

// numberedPacket returns a packet from batchPeerA that is identified by id.
func numberedPacket(id int) []byte {
	return ipv4Packet(batchPeerA, netip.AddrFrom4([4]byte{1, 1, 1, byte(id)}))
}

// requireNumberedPackets checks that the TUN gets packets 0, 1, ... count-1.
func requireNumberedPackets(t *testing.T, tun *channelTun, count int) {
	t.Helper()
	for id := range count {
		select {
		case got := <-tun.packets:
			if want := numberedPacket(id); !bytes.Equal(got[:len(want)], want) {
				t.Fatalf("packet %d: TUN got %v, want %v", id, got[:len(want)], want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("packet %d did not reach the TUN", id)
		}
	}
}

// The kernel may join datagrams of one client into one read. Each of them must
// be handled on its own, and invalid ones must not stop the server.
func TestServer_RunTransportHandlesEveryDatagram(t *testing.T) {
	server, client, tun := startTransport(t, func(addr netip.AddrPort) *session.Peer {
		return session.NewPeer(&sealedCrypto{}, nil, batchPeerA, addr, nil)
	})
	const size = 1000
	maxSize := transport.DatagramBudget(settings.DefaultMTU)
	write := func(datagram []byte) {
		t.Helper()
		if _, err := client.Write(datagram); err != nil {
			t.Fatal(err)
		}
	}
	var batch []byte
	for id := range 10 {
		batch = append(batch, sealedDatagram(numberedPacket(id), size)...)
	}
	batch = append(batch, sealedDatagram(numberedPacket(10), size/2)...)
	if err := transport.NewClientConn(client, time.Second, settings.DefaultMTU).WriteBatch(batch, size); err != nil {
		t.Fatal(err)
	}
	write(nil)
	write(sealedDatagram(numberedPacket(100), maxSize+1))
	write(sealedDatagram(numberedPacket(11), maxSize))

	requireNumberedPackets(t, tun, 12)
	server.registrar.mu.Lock()
	defer server.registrar.mu.Unlock()
	if got := len(server.registrar.registrations); got != 0 {
		t.Fatalf("an empty datagram started %d registrations", got)
	}
}

// A rekey reply must not overwrite datagrams that came in the same read.
func TestServer_RunTransportRekeyKeepsFollowingDatagrams(t *testing.T) {
	for _, tc := range noiseRekeyCases {
		t.Run(tc.name, func(t *testing.T) {
			var pattern noise.HandshakePattern
			responder := rekeyResponder{pattern: &pattern, msg2: bytes.Repeat([]byte{0xab}, 1000)}
			_, client, tun := startTransport(t, func(addr netip.AddrPort) *session.Peer {
				fsm := rekey.NewStateMachine(&epochManager{}, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
				sender := newSender(io.Discard, &passthroughCrypto{}, settings.DefaultMTU)
				return session.NewPeer(
					&sealedCrypto{}, tunnelrekey.NewServerRekeyCoordinator(fsm, responder), batchPeerA, addr, sender,
				)
			})

			msg1 := []byte("noise-msg1")
			init := make([]byte, servicepacket.HeaderLen+len(msg1))
			if _, err := servicepacket.Put(init, tc.init, msg1); err != nil {
				t.Fatal(err)
			}
			const size, packets = 100, 5
			batch := sealedDatagram(init, size)
			for id := range packets {
				batch = append(batch, sealedDatagram(numberedPacket(id), size)...)
			}
			if err := transport.NewClientConn(client, time.Second, settings.DefaultMTU).WriteBatch(batch, size); err != nil {
				t.Fatal(err)
			}
			requireNumberedPackets(t, tun, packets)
			if pattern != tc.pattern {
				t.Fatalf("rekey used pattern %v, want %v", pattern, tc.pattern)
			}
		})
	}
}

func TestServer_RunTunRoutesPacketDirectlyToPeer(t *testing.T) {
	internal := netip.MustParseAddr("10.0.0.2")
	packet := make([]byte, settings.MaximumMTU)
	copy(packet, ipv4Packet(netip.MustParseAddr("1.1.1.1"), internal))
	tun := &testTun{bursts: [][][]byte{{packet}}}
	writer := &captureWriter{}
	sender := newSender(writer, &passthroughCrypto{}, settings.MaximumMTU)
	peer := session.NewPeer(&passthroughCrypto{}, nil, internal, netip.MustParseAddrPort("192.0.2.1:1"), sender)
	peers := session.NewRepository()
	activatePeer(t, peers, peer)
	server := &Server{ctx: context.Background(), tun: tun, peers: peers, mtu: settings.MaximumMTU}

	if err := server.runTun(); err != io.EOF {
		t.Fatalf("RunTun error = %v, want EOF", err)
	}
	if len(writer.packets) != 1 {
		t.Fatalf("sent %d packets, want 1", len(writer.packets))
	}
	if !bytes.Equal(writer.packet[chacha20.UDPPayloadOffset:], packet) {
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
			sender := newSender(tt.writer, tt.crypto, settings.MaximumMTU)
			peer := session.NewPeer(tt.crypto, nil, internal, netip.MustParseAddrPort("192.0.2.1:1"), sender)
			peers := session.NewRepository()
			activatePeer(t, peers, peer)

			tun := &testTun{bursts: [][][]byte{{ipv4Packet(netip.MustParseAddr("1.1.1.1"), internal)}}}
			server := &Server{ctx: context.Background(), tun: tun, peers: peers, mtu: settings.MaximumMTU}
			if err := server.runTun(); err != io.EOF {
				t.Fatalf("RunTun error = %v, want EOF", err)
			}
			if peer.IsClosed() != tt.wantDeleted {
				t.Fatalf("peer closed = %v, want %v", peer.IsClosed(), tt.wantDeleted)
			}
			_, err := peers.FindByDestinationIP(internal)
			if found := err == nil; found == tt.wantDeleted {
				t.Fatalf("peer found in repository = %v, want %v", found, !tt.wantDeleted)
			}
		})
	}
}

// taggedCrypto keeps the real datagram layout, which batching relies on.
type taggedCrypto struct{ passthroughCrypto }

func (*taggedCrypto) Encrypt(data []byte) ([]byte, error) {
	return append(data, make([]byte, chacha20.UDPAEADTag)...), nil
}

// batchConn records the payloads of every batch.
type batchConn struct {
	batches [][][]byte
	onWrite func()
}

func (c *batchConn) WriteBatch(batch []byte, segmentSize int) error {
	var payloads [][]byte
	for datagram := range slices.Chunk(batch, segmentSize) {
		payloads = append(payloads, bytes.Clone(datagram[chacha20.UDPPayloadOffset:len(datagram)-chacha20.UDPAEADTag]))
	}
	c.batches = append(c.batches, payloads)
	if c.onWrite != nil {
		c.onWrite()
	}
	return nil
}
func (*batchConn) Close() error               { return nil }
func (*batchConn) SetAddrPort(netip.AddrPort) {}

func (c *batchConn) payloads() [][]byte { return slices.Concat(c.batches...) }

var (
	batchPeerA = netip.MustParseAddr("10.0.0.2")
	batchPeerB = netip.MustParseAddr("10.0.0.3")
)

func activateBatchPeer(t *testing.T, peers *session.Repository, internal netip.Addr, crypto chacha20.Crypto) (*session.Peer, *batchConn) {
	t.Helper()
	conn := &batchConn{}
	sender := transport.NewSender(conn, crypto, settings.DefaultMTU)
	external := netip.AddrPortFrom(internal, 1)
	peer := session.NewPeer(crypto, nil, internal, external, sender)
	activatePeer(t, peers, peer)
	return peer, conn
}

// packetTo returns a packet whose source identifies it.
func packetTo(internal netip.Addr, id byte) []byte {
	return ipv4Packet(netip.AddrFrom4([4]byte{1, 1, 1, id}), internal)
}

func assertPackets(t *testing.T, name string, got, want [][]byte) {
	t.Helper()
	if !slices.EqualFunc(got, want, bytes.Equal) {
		t.Fatalf("%s got packets %v, want %v", name, got, want)
	}
}

// Packets read from the TUN together leave in one batch, and nothing is held
// back while the server waits for the next packet.
func TestServer_RunTunSendsBatchBeforeWaiting(t *testing.T) {
	peers := session.NewRepository()
	_, conn := activateBatchPeer(t, peers, batchPeerA, &taggedCrypto{passthroughCrypto{routeID: 1}})
	first := [][]byte{packetTo(batchPeerA, 1), packetTo(batchPeerA, 2), packetTo(batchPeerA, 3)}
	second := [][]byte{packetTo(batchPeerA, 4)}
	tun := &testTun{bursts: [][][]byte{first, second}}
	wantBatches := 0
	tun.onRead = func() {
		if len(conn.batches) != wantBatches {
			t.Errorf("sent %d batches before waiting for the TUN, want %d", len(conn.batches), wantBatches)
		}
		wantBatches++
	}
	server := &Server{ctx: t.Context(), tun: tun, peers: peers, mtu: settings.DefaultMTU}
	if err := server.runTun(); err != io.EOF {
		t.Fatalf("runTun error = %v, want EOF", err)
	}
	assertPackets(t, "peer", conn.payloads(), slices.Concat(first, second))
}

// Packets of different peers may alternate, and some have no peer at all.
func TestServer_RunTunDeliversMixedBurst(t *testing.T) {
	peers := session.NewRepository()
	_, connA := activateBatchPeer(t, peers, batchPeerA, &taggedCrypto{passthroughCrypto{routeID: 1}})
	_, connB := activateBatchPeer(t, peers, batchPeerB, &taggedCrypto{passthroughCrypto{routeID: 2}})
	a := [][]byte{packetTo(batchPeerA, 1), packetTo(batchPeerA, 2), packetTo(batchPeerA, 3), packetTo(batchPeerA, 4)}
	b := [][]byte{packetTo(batchPeerB, 5), packetTo(batchPeerB, 6)}
	unknown, malformed := packetTo(netip.MustParseAddr("10.0.0.9"), 7), []byte{0xff}
	tun := &testTun{bursts: [][][]byte{
		{malformed, a[0], a[1], b[0], unknown, a[2], b[1], malformed},
		{unknown},
		{a[3], unknown},
	}}
	sentBeforeWait := []int{0, 5, 5, 6}
	tun.onRead = func() {
		if got := len(connA.payloads()) + len(connB.payloads()); got != sentBeforeWait[0] {
			t.Errorf("sent %d packets before waiting for the TUN, want %d", got, sentBeforeWait[0])
		}
		sentBeforeWait = sentBeforeWait[1:]
	}
	server := &Server{ctx: t.Context(), tun: tun, peers: peers, mtu: settings.DefaultMTU}
	if err := server.runTun(); err != io.EOF {
		t.Fatalf("runTun error = %v, want EOF", err)
	}
	assertPackets(t, "peer A", connA.payloads(), a)
	assertPackets(t, "peer B", connB.payloads(), b)
}

// Alternating packets must still form one batch for each peer.
func TestServer_RunTunBatchesAlternatingPeers(t *testing.T) {
	const packetsPerPeer = 5
	peers := session.NewRepository()
	var conns []*batchConn
	var burst [][]byte
	for i := range 4 {
		_, conn := activateBatchPeer(t, peers, netip.AddrFrom4([4]byte{10, 0, 0, byte(2 + i)}), &taggedCrypto{passthroughCrypto{routeID: uint64(i + 1)}})
		conns = append(conns, conn)
	}
	for id := range packetsPerPeer {
		for i := range conns {
			burst = append(burst, packetTo(netip.AddrFrom4([4]byte{10, 0, 0, byte(2 + i)}), byte(id)))
		}
	}
	server := &Server{ctx: t.Context(), tun: &testTun{bursts: [][][]byte{burst}}, peers: peers, mtu: settings.DefaultMTU}
	if err := server.runTun(); err != io.EOF {
		t.Fatalf("runTun error = %v, want EOF", err)
	}
	for i, conn := range conns {
		if len(conn.batches) != 1 || len(conn.batches[0]) != packetsPerPeer {
			t.Fatalf("peer %d got %d packets in %d batches, want %d in 1", i, len(conn.payloads()), len(conn.batches), packetsPerPeer)
		}
	}
}

// Under constant load the TUN may never become empty: a packet of a quiet peer
// must not wait for that, and reaching the limit must not disable batching.
func TestServer_RunTunLimitsWaitUnderLoad(t *testing.T) {
	const load = 1000
	peers := session.NewRepository()
	_, quiet := activateBatchPeer(t, peers, batchPeerA, &taggedCrypto{passthroughCrypto{routeID: 1}})
	_, busy := activateBatchPeer(t, peers, batchPeerB, &taggedCrypto{passthroughCrypto{routeID: 2}})
	burst := append([][]byte{packetTo(batchPeerA, 1)}, slices.Repeat([][]byte{packetTo(batchPeerB, 2)}, load)...)
	last := slices.Repeat([][]byte{packetTo(batchPeerB, 3)}, 3)
	tun := &testTun{bursts: [][][]byte{burst, last}}
	quiet.onWrite = func() {
		if waited := load - len(tun.pending); waited > 256 {
			t.Errorf("the quiet peer waited for %d packets of the busy one", waited)
		}
	}
	server := &Server{ctx: t.Context(), tun: tun, peers: peers, mtu: settings.DefaultMTU}
	if err := server.runTun(); err != io.EOF {
		t.Fatalf("runTun error = %v, want EOF", err)
	}
	if got := len(quiet.payloads()); got != 1 {
		t.Fatalf("the quiet peer got %d packets, want 1", got)
	}
	if got := len(busy.payloads()); got != load+len(last) {
		t.Fatalf("the busy peer got %d packets, want %d", got, load+len(last))
	}
	if got := len(busy.batches); got > load/16 {
		t.Fatalf("sent %d packets in %d batches, want far fewer batches", load, got)
	}
	if got := len(busy.batches[len(busy.batches)-1]); got != len(last) {
		t.Fatalf("the last batch has %d packets, want %d", got, len(last))
	}
}

// interruptedTun fails its first blocking reads with a temporary error.
type interruptedTun struct {
	*testTun
	interrupts int
}

func (t *interruptedTun) Read(dst []byte) (int, error) {
	if t.interrupts > 0 {
		t.interrupts--
		return 0, errTestTunEmpty{}
	}
	return t.testTun.Read(dst)
}

func TestServer_RunTunSurvivesTemporaryReadErrors(t *testing.T) {
	peers := session.NewRepository()
	_, conn := activateBatchPeer(t, peers, batchPeerA, &taggedCrypto{passthroughCrypto{routeID: 1}})
	want := [][]byte{packetTo(batchPeerA, 1)}
	tun := &interruptedTun{testTun: &testTun{bursts: [][][]byte{want}}, interrupts: 2}
	server := &Server{ctx: t.Context(), tun: tun, peers: peers, mtu: settings.DefaultMTU}
	if err := server.runTun(); err != io.EOF {
		t.Fatalf("runTun error = %v, want EOF", err)
	}
	assertPackets(t, "peer", conn.payloads(), want)
}

// A peer whose session fails in the middle of a burst must not affect others.
func TestServer_RunTunContinuesAfterPeerFailure(t *testing.T) {
	peers := session.NewRepository()
	failed, _ := activateBatchPeer(t, peers, batchPeerA, failingEncryptCrypto{})
	_, conn := activateBatchPeer(t, peers, batchPeerB, &taggedCrypto{passthroughCrypto{routeID: 2}})
	want := [][]byte{packetTo(batchPeerB, 1), packetTo(batchPeerB, 2)}
	tun := &testTun{bursts: [][][]byte{{want[0], packetTo(batchPeerA, 3), packetTo(batchPeerA, 4), want[1]}}}
	server := &Server{ctx: t.Context(), tun: tun, peers: peers, mtu: settings.DefaultMTU}
	if err := server.runTun(); err != io.EOF {
		t.Fatalf("runTun error = %v, want EOF", err)
	}
	if !failed.IsClosed() {
		t.Fatal("the peer that cannot encrypt was not deleted")
	}
	assertPackets(t, "healthy peer", conn.payloads(), want)
}

func newServiceTestServer(mtu int) *Server {
	return &Server{mtu: mtu, replyBuffer: make([]byte, mtu)}
}

func TestServer_PingDoesNotRequireRekey(t *testing.T) {
	writer := &captureWriter{}
	peer := session.NewPeer(&passthroughCrypto{}, nil, netip.Addr{}, netip.AddrPort{}, newSender(writer, &passthroughCrypto{}, settings.DefaultMTU))
	server := newServiceTestServer(settings.DefaultMTU)
	ping := make([]byte, 3)
	if _, err := servicepacket.Put(ping, servicepacket.Ping, nil); err != nil {
		t.Fatal(err)
	}

	handled, err := server.handleService(peer, 0, ping)
	if err != nil || !handled {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	kind, _, ok := servicepacket.Parse(writer.packet[chacha20.UDPPayloadOffset:])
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
	if _, err := servicepacket.Put(init, servicepacket.RekeyInit, clientPub[:]); err != nil {
		t.Fatal(err)
	}
	fsm := rekey.NewStateMachine(&epochManager{}, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	coordinator := tunnelrekey.NewServerRekeyCoordinator(fsm, nil)
	writer := &captureWriter{}
	peer := session.NewPeer(&passthroughCrypto{}, coordinator, netip.Addr{}, netip.AddrPort{}, newSender(writer, &passthroughCrypto{}, settings.DefaultMTU))
	server := newServiceTestServer(settings.DefaultMTU)

	handled, err := server.handleService(peer, 0, init)
	if err != nil || !handled {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	kind, _, ok := servicepacket.Parse(writer.packet[chacha20.UDPPayloadOffset:])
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
			init := make([]byte, servicepacket.HeaderLen+len("noise-msg1"))
			if _, err := servicepacket.Put(init, tc.init, []byte("noise-msg1")); err != nil {
				t.Fatal(err)
			}
			var pattern noise.HandshakePattern
			fsm := rekey.NewStateMachine(&epochManager{}, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
			coordinator := tunnelrekey.NewServerRekeyCoordinator(fsm, rekeyResponder{pattern: &pattern})
			writer := &captureWriter{}
			peer := session.NewPeer(&passthroughCrypto{}, coordinator, netip.Addr{}, netip.AddrPort{}, newSender(writer, &passthroughCrypto{}, settings.DefaultMTU))
			server := newServiceTestServer(settings.DefaultMTU)

			handled, err := server.handleService(peer, 0, init)
			if err != nil || !handled {
				t.Fatalf("handled=%v err=%v", handled, err)
			}
			response := writer.packet[chacha20.UDPPayloadOffset:]
			if tc.ack == servicepacket.RekeyAckV3 {
				// The V3 ack always travels as Fragment service packets.
				response = assembleAck(t, writer.packets, settings.DefaultMTU)
			}
			kind, _, ok := servicepacket.Parse(response)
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

// An ML-KEM RekeyAckV3 (~3.2 KB) is split into Fragment service packets that
// each fit the datagram budget for the MTU once encrypted and reassemble into
// the original ack.
func TestServer_RekeyAckV3FragmentsFitDatagramBudget(t *testing.T) {
	msg2 := bytes.Repeat([]byte{7}, 3184) // Noise IKnoss+psk2+mlkem msg2 with an empty payload
	for _, mtu := range []int{settings.MinimumIPv4MTU, settings.DefaultMTU, settings.MaximumMTU} {
		t.Run(fmt.Sprintf("mtu_%d", mtu), func(t *testing.T) {
			init := make([]byte, servicepacket.HeaderLen+len("noise-msg1"))
			if _, err := servicepacket.Put(init, servicepacket.RekeyInitV3, []byte("noise-msg1")); err != nil {
				t.Fatal(err)
			}
			var pattern noise.HandshakePattern
			fsm := rekey.NewStateMachine(&epochManager{}, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
			coordinator := tunnelrekey.NewServerRekeyCoordinator(fsm, rekeyResponder{pattern: &pattern, msg2: msg2})
			writer := &captureWriter{}
			peer := session.NewPeer(&passthroughCrypto{}, coordinator, netip.Addr{}, netip.AddrPort{}, newSender(writer, &passthroughCrypto{}, mtu))
			server := newServiceTestServer(mtu)

			if handled, err := server.handleService(peer, 0, init); err != nil || !handled {
				t.Fatalf("handled=%v err=%v", handled, err)
			}
			if len(writer.packets) < 2 {
				t.Fatalf("sent %d datagrams, want the ack split into at least 2", len(writer.packets))
			}
			ack := assembleAck(t, writer.packets, mtu)
			if kind, _, ok := servicepacket.Parse(ack); !ok || kind != servicepacket.RekeyAckV3 {
				t.Fatalf("assembled kind=%v ok=%v, want RekeyAckV3", kind, ok)
			}
			if !bytes.Equal(ack[servicepacket.HeaderLen:], msg2) {
				t.Fatal("assembled ack body differs from msg2")
			}
		})
	}
}

// activatePeer registers a peer the way the server does: staged at
// registration, promoted by its first authenticated packet.
func activatePeer(t *testing.T, peers *session.Repository, peer *session.Peer) {
	t.Helper()
	peers.Stage(peer)
	peers.Promote(peer)
}
