package tcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"tungo/internal/transport/fragment"
	tcptransport "tungo/internal/transport/tcp"

	"golang.org/x/crypto/chacha20poly1305"

	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	"tungo/internal/protocol/keys"
	"tungo/internal/protocol/noise"
	tunnelrekey "tungo/internal/protocol/rekey"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/server/session"
)

const testRekeyPacketLen = 3 + 32

const testWaitTimeout = time.Second

type plaintextCrypto struct {
	plaintext []byte
}

func (c *plaintextCrypto) Encrypt(data []byte) ([]byte, error)    { return data, nil }
func (c *plaintextCrypto) Decrypt([]byte) ([]byte, uint16, error) { return c.plaintext, 0, nil }

// recordingFrameWriter hands a copy of every written frame to packets.
type recordingFrameWriter struct {
	packets   chan []byte
	closed    chan struct{}
	closeOnce sync.Once
}

func newRecordingFrameWriter() *recordingFrameWriter {
	return &recordingFrameWriter{packets: make(chan []byte, 1024), closed: make(chan struct{})}
}

func (w *recordingFrameWriter) WriteFrames(frames [][]byte) error {
	for _, frame := range frames {
		w.packets <- bytes.Clone(frame)
	}
	return nil
}

func (w *recordingFrameWriter) Close() error {
	w.closeOnce.Do(func() { close(w.closed) })
	return nil
}

// failingFrameWriter fails every write.
type failingFrameWriter struct{}

func (failingFrameWriter) WriteFrames([][]byte) error { return io.ErrClosedPipe }
func (failingFrameWriter) Close() error               { return nil }

type failingEncryptCrypto struct{}

func (failingEncryptCrypto) Encrypt([]byte) ([]byte, error) {
	return nil, errors.New("nonce exhausted")
}

// startSender runs a sender until the test ends.
func startSender(t *testing.T, writer tcptransport.FrameWriteCloser, crypto interface {
	Encrypt([]byte) ([]byte, error)
}, mtu int) *tcptransport.Sender {
	t.Helper()
	sender := tcptransport.NewSender(writer, crypto, mtu)
	go func() { _ = sender.Run() }()
	t.Cleanup(func() { _ = sender.Close() })
	return sender
}

// fillSendQueue fills an idle sender's data queue.
func fillSendQueue(t *testing.T, sender *tcptransport.Sender) {
	t.Helper()
	for range 1 << 16 {
		err := sender.Send([]byte("x"))
		if errors.Is(err, tcptransport.ErrSendQueueFull) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("send queue never filled")
}

func waitPacket(t *testing.T, packets <-chan []byte) []byte {
	t.Helper()
	select {
	case packet := <-packets:
		return packet
	case <-time.After(testWaitTimeout):
		t.Fatal("timed out waiting for written packet")
		return nil
	}
}

func TestServer_ServeClientReadError(t *testing.T) {
	for _, tt := range []struct {
		name     string
		data     []byte
		wantWarn bool
	}{
		{name: "clean close"},
		{name: "partial header", data: []byte{0}, wantWarn: true},
		{name: "invalid length", data: []byte{0, 0}, wantWarn: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			originalLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(originalLogger) })

			responder := &tcpRegResponder{clientID: 1}
			cf := &tcpRegCryptoFactory{crypto: tcpRegCrypto{}}
			peers := session.NewRepository()
			server := &Server{
				ctx:   t.Context(),
				peers: peers,
				mtu:   settings.DefaultEthernetMTU,
				registrar: newRegistrar(
					responder, cf.FromHandshake, peers,
					netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{},
					settings.DefaultEthernetMTU,
				),
			}
			conn := &tcpRegConn{
				remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 12345},
				reader:     bytes.NewReader(tt.data),
			}
			server.serveClient(conn)

			if got := strings.Contains(logs.String(), "failed to read from client"); got != tt.wantWarn {
				t.Errorf("read warning = %v, want %v; logs:\n%s", got, tt.wantWarn, &logs)
			}
			if !strings.Contains(logs.String(), "client disconnected") {
				t.Errorf("missing disconnect log:\n%s", &logs)
			}
			if !conn.closed.Load() {
				t.Error("connection was not closed")
			}
			if _, err := peers.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); !errors.Is(err, session.ErrNotFound) {
				t.Errorf("peer was not removed: %v", err)
			}
		})
	}
}

type epochManager struct {
	epoch uint16
}

// rekeyResponder records the Noise pattern chosen by the coordinator.
type rekeyResponder struct {
	pattern *noise.HandshakePattern
	msg2    []byte // "noise-msg2" when empty
	msg1s   *[][]byte
}

func (r rekeyResponder) RespondRekey(_, msg1 []byte, pattern noise.HandshakePattern) ([]byte, []byte, []byte, error) {
	*r.pattern = pattern
	if r.msg1s != nil {
		*r.msg1s = append(*r.msg1s, bytes.Clone(msg1))
	}
	msg2 := r.msg2
	if len(msg2) == 0 {
		msg2 = []byte("noise-msg2")
	}
	return msg2, bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32), nil
}

// sendEpochRecorder records the server send epoch each frame is encrypted under.
type sendEpochRecorder struct {
	plaintextCrypto
	fsm    *rekey.StateMachine
	epochs []uint16
}

func (c *sendEpochRecorder) Encrypt(data []byte) ([]byte, error) {
	c.epochs = append(c.epochs, c.fsm.SendEpoch())
	return data, nil
}

// assembleAck reassembles the service packet the server sent as Fragment
// service packets and checks every frame against FrameBudget for mtu.
func assembleAck(t *testing.T, packets <-chan []byte, count, mtu int) []byte {
	t.Helper()
	var assembler fragment.Assembler
	for i := range count {
		frame := waitPacket(t, packets)
		// The plaintext crypto keeps the epoch prefix and leaves out the tag.
		if size := len(frame) + chacha20poly1305.Overhead; size > tcptransport.FrameBudget(mtu) {
			t.Fatalf("frame %d is %d bytes once encrypted, exceeds %d", i, size, tcptransport.FrameBudget(mtu))
		}
		packet := frame[chacha20.TCPEpochPrefixSize:]
		if kind, _, ok := servicepacket.Parse(packet); !ok || kind != servicepacket.Fragment {
			t.Fatalf("frame %d kind=%v ok=%v, want Fragment", i, kind, ok)
		}
		msg, done, err := assembler.Assemble(packet[servicepacket.HeaderLen:])
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if done {
			if i != count-1 {
				t.Fatalf("assembled after %d of %d frames", i+1, count)
			}
			return msg
		}
	}
	t.Fatalf("ack not assembled from %d frames", count)
	return nil
}

// fragmentCount is the number of Fragment service packets a message of size
// bytes takes on TCP with mtu.
func fragmentCount(size, mtu int) int {
	piece := tcptransport.ServicePacketBudget(mtu) - fragment.FragmentHeaderSize
	return (size + piece - 1) / piece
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

type onePacketTun struct {
	packet []byte
	writes [][]byte
	read   bool
}

func (t *onePacketTun) Read(dst []byte) (int, error) {
	if t.read {
		return 0, io.EOF
	}
	t.read = true
	return copy(dst, t.packet), nil
}
func (t *onePacketTun) Write(packet []byte) (int, error) {
	t.writes = append(t.writes, append([]byte(nil), packet...))
	return len(packet), nil
}
func (*onePacketTun) Close() error { return nil }

func ipv4Packet(src, dst netip.Addr) []byte {
	packet := make([]byte, 20)
	packet[0] = 0x45
	src4 := src.As4()
	dst4 := dst.As4()
	copy(packet[12:16], src4[:])
	copy(packet[16:20], dst4[:])
	return packet
}

func TestServer_RunTunRoutesPacketDirectlyToPeer(t *testing.T) {
	internal := netip.MustParseAddr("10.0.0.2")
	tun := &onePacketTun{packet: ipv4Packet(netip.MustParseAddr("1.1.1.1"), internal)}
	writer := newRecordingFrameWriter()
	sender := startSender(t, writer, &plaintextCrypto{}, settings.DefaultEthernetMTU)
	peer := session.NewPeer(&plaintextCrypto{}, nil, internal, netip.MustParseAddrPort("192.0.2.1:1"), sender)
	peers := session.NewRepository()
	activatePeer(t, peers, peer)
	server := &Server{ctx: context.Background(), tun: tun, peers: peers, mtu: settings.DefaultEthernetMTU}

	if err := server.runTun(); err != io.EOF {
		t.Fatalf("RunTun error = %v, want EOF", err)
	}
	packet := waitPacket(t, writer.packets)
	if len(packet) != chacha20.TCPEpochPrefixSize+len(tun.packet) {
		t.Fatalf("sent length = %d, want %d", len(packet), chacha20.TCPEpochPrefixSize+len(tun.packet))
	}
	if string(packet[chacha20.TCPEpochPrefixSize:]) != string(tun.packet) {
		t.Fatal("sent payload differs from TUN packet")
	}
	if peer.IsClosed() {
		t.Fatal("peer was deleted after a successful send")
	}
}

func TestServer_RunTunKeepsPeerWhenSendQueueIsFull(t *testing.T) {
	internal := netip.MustParseAddr("10.0.0.2")
	tun := &onePacketTun{packet: ipv4Packet(netip.MustParseAddr("1.1.1.1"), internal)}
	sender := tcptransport.NewSender(newRecordingFrameWriter(), &plaintextCrypto{}, settings.DefaultEthernetMTU)
	fillSendQueue(t, sender)
	peer := session.NewPeer(&plaintextCrypto{}, nil, internal, netip.MustParseAddrPort("192.0.2.1:1"), sender)
	peers := session.NewRepository()
	activatePeer(t, peers, peer)
	server := &Server{ctx: context.Background(), tun: tun, peers: peers, mtu: settings.DefaultEthernetMTU}

	if err := server.runTun(); err != io.EOF {
		t.Fatalf("RunTun error = %v, want EOF", err)
	}
	if peer.IsClosed() {
		t.Fatal("peer was deleted on a full send queue")
	}
}

// A dead sender either belongs to a session that is already being torn
// down or will be torn down by its own connection; only an unexpected
// failure makes the TUN reader delete the peer.
func TestServer_RunTunClassifiesSenderFailures(t *testing.T) {
	for _, tt := range []struct {
		name        string
		writer      tcptransport.FrameWriteCloser
		crypto      interface{ Encrypt([]byte) ([]byte, error) }
		closeFirst  bool
		wantDeleted bool
	}{
		{name: "closed sender", writer: newRecordingFrameWriter(), crypto: &plaintextCrypto{}, closeFirst: true},
		{name: "write failure", writer: failingFrameWriter{}, crypto: &plaintextCrypto{}},
		{name: "encryption failure", writer: newRecordingFrameWriter(), crypto: failingEncryptCrypto{}, wantDeleted: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			internal := netip.MustParseAddr("10.0.0.2")
			sender := tcptransport.NewSender(tt.writer, tt.crypto, settings.DefaultEthernetMTU)
			stopped := make(chan error, 1)
			go func() { stopped <- sender.Run() }()
			if tt.closeFirst {
				if err := sender.Close(); err != nil {
					t.Fatal(err)
				}
			} else if err := sender.Send([]byte("x")); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-stopped:
				if err == nil {
					t.Fatal("stopped sender reported no cause")
				}
			case <-time.After(testWaitTimeout):
				t.Fatal("sender did not stop")
			}
			peer := session.NewPeer(&plaintextCrypto{}, nil, internal, netip.MustParseAddrPort("192.0.2.1:1"), sender)
			peers := session.NewRepository()
			activatePeer(t, peers, peer)
			tun := &onePacketTun{packet: ipv4Packet(netip.MustParseAddr("1.1.1.1"), internal)}
			server := &Server{ctx: context.Background(), tun: tun, peers: peers, mtu: settings.DefaultEthernetMTU}

			if err := server.runTun(); err != io.EOF {
				t.Fatalf("runTun error = %v, want EOF", err)
			}
			if peer.IsClosed() != tt.wantDeleted {
				t.Fatalf("peer deleted = %v, want %v", peer.IsClosed(), tt.wantDeleted)
			}
		})
	}
}

func TestServer_PingDoesNotRequireRekey(t *testing.T) {
	writer := newRecordingFrameWriter()
	sender := startSender(t, writer, &plaintextCrypto{}, settings.DefaultEthernetMTU)
	peer := session.NewPeer(&plaintextCrypto{}, nil, netip.Addr{}, netip.AddrPort{}, sender)
	server := &Server{}
	ping := make([]byte, 3)
	if _, err := servicepacket.Put(ping, servicepacket.Ping, nil); err != nil {
		t.Fatal(err)
	}

	handled, err := server.handleService(peer, sender, 0, ping, receivedFrame(settings.DefaultEthernetMTU, ping))
	if err != nil || !handled {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	kind, _, ok := servicepacket.Parse(waitPacket(t, writer.packets)[chacha20.TCPEpochPrefixSize:])
	if !ok || kind != servicepacket.Pong {
		t.Fatalf("response kind=%v ok=%v", kind, ok)
	}
}

func TestServer_HandleFrameDecryptsAuthorizesAndWritesTun(t *testing.T) {
	internal := netip.MustParseAddr("10.0.0.2")
	plaintext := ipv4Packet(internal, netip.MustParseAddr("1.1.1.1"))
	peer := session.NewPeer(
		&plaintextCrypto{plaintext: plaintext}, nil, internal, netip.MustParseAddrPort("192.0.2.1:1"), nil,
	)
	tun := &onePacketTun{}
	peers := session.NewRepository()
	// An active session of the client keeps the new one staged until it
	// proves itself.
	activatePeer(t, peers, session.NewPeer(&plaintextCrypto{}, nil, internal, netip.MustParseAddrPort("192.0.2.9:9"), nil))
	peers.Stage(peer)
	server := &Server{tun: tun, peers: peers}
	sender := tcptransport.NewSender(newRecordingFrameWriter(), &plaintextCrypto{}, settings.DefaultEthernetMTU)
	frame := make([]byte, chacha20.TCPEpochPrefixSize+16)

	if err := server.handleFrame(peer, sender, frame); err != nil {
		t.Fatal(err)
	}
	if len(tun.writes) != 1 || string(tun.writes[0]) != string(plaintext) {
		t.Fatalf("TUN writes=%q", tun.writes)
	}
	// The first frame that decrypts proves the session and promotes it.
	if routed, err := peers.FindByDestinationIP(internal); !peer.IsPromoted() || err != nil || routed != peer {
		t.Fatalf("the first decrypted frame must promote the peer: promoted=%v routed=%p err=%v", peer.IsPromoted(), routed, err)
	}

	peer = session.NewPeer(
		&plaintextCrypto{plaintext: ipv4Packet(netip.MustParseAddr("10.0.0.99"), netip.MustParseAddr("1.1.1.1"))},
		nil, internal, netip.MustParseAddrPort("192.0.2.1:1"), nil,
	)
	if err := server.handleFrame(peer, sender, frame); err != nil || len(tun.writes) != 1 {
		t.Fatalf("disallowed frame: writes=%d err=%v", len(tun.writes), err)
	}
}

func TestServer_RekeySendsAckAndActivatesTCP(t *testing.T) {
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
	writer := newRecordingFrameWriter()
	sender := startSender(t, writer, &plaintextCrypto{}, settings.DefaultEthernetMTU)
	peer := session.NewPeer(&plaintextCrypto{}, coordinator, netip.Addr{}, netip.AddrPort{}, sender)
	server := &Server{}

	handled, err := server.handleService(peer, sender, 0, init, receivedFrame(settings.DefaultEthernetMTU, init))
	if err != nil || !handled {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	ack := waitPacket(t, writer.packets)
	// Close waits for the writer, so the activation scheduled after the ack has run.
	if err := sender.Close(); err != nil {
		t.Fatal(err)
	}
	kind, _, ok := servicepacket.Parse(ack[chacha20.TCPEpochPrefixSize:])
	if !ok || kind != servicepacket.RekeyAck {
		t.Fatalf("response kind=%v ok=%v", kind, ok)
	}
	if got := fsm.SendEpoch(); got != 1 {
		t.Fatalf("send epoch=%d, want 1", got)
	}
}

// receivedFrame stands for the connection's frame buffer after a Read of a
// frame carrying plaintext: its length is that frame, its capacity the whole
// FrameBudget(mtu) buffer the server writes replies into.
func receivedFrame(mtu int, plaintext []byte) []byte {
	return make([]byte, tcptransport.FrameBudget(mtu))[:chacha20.TCPOverhead+len(plaintext)]
}

func TestServer_NoiseRekeySendsAckAndActivatesTCP(t *testing.T) {
	for _, tc := range noiseRekeyCases {
		t.Run(tc.name, func(t *testing.T) {
			init := make([]byte, servicepacket.HeaderLen+len("noise-msg1"))
			if _, err := servicepacket.Put(init, tc.init, []byte("noise-msg1")); err != nil {
				t.Fatal(err)
			}
			var pattern noise.HandshakePattern
			fsm := rekey.NewStateMachine(&epochManager{}, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
			coordinator := tunnelrekey.NewServerRekeyCoordinator(fsm, rekeyResponder{pattern: &pattern})
			writer := newRecordingFrameWriter()
			sender := startSender(t, writer, &plaintextCrypto{}, settings.DefaultEthernetMTU)
			peer := session.NewPeer(&plaintextCrypto{}, coordinator, netip.Addr{}, netip.AddrPort{}, sender)
			server := &Server{mtu: settings.DefaultEthernetMTU}

			handled, err := server.handleService(peer, sender, 0, init, receivedFrame(settings.DefaultEthernetMTU, init))
			if err != nil || !handled {
				t.Fatalf("handled=%v err=%v", handled, err)
			}
			var response []byte
			if tc.ack == servicepacket.RekeyAckV3 {
				// The V3 ack always travels as Fragment service packets.
				response = assembleAck(t, writer.packets, 1, settings.DefaultEthernetMTU)
			} else {
				response = waitPacket(t, writer.packets)[chacha20.TCPEpochPrefixSize:]
			}
			// Close waits for the writer, so the activation scheduled after the ack has run.
			if err := sender.Close(); err != nil {
				t.Fatal(err)
			}
			kind, _, ok := servicepacket.Parse(response)
			if !ok || kind != tc.ack || string(response[3:]) != "noise-msg2" {
				t.Fatalf("unexpected response: kind=%v ok=%v body=%q", kind, ok, response[3:])
			}
			if pattern != tc.pattern {
				t.Fatalf("responder pattern=%d, want %d", pattern, tc.pattern)
			}
			if got := fsm.SendEpoch(); got != 1 {
				t.Fatalf("send epoch=%d, want 1", got)
			}
		})
	}
}

// An ML-KEM RekeyAckV3 (~3.2 KB) goes out as Fragment service packets that
// each fit FrameBudget, all under the old send epoch: the server switches to
// the new epoch only after the last fragment, once the client can rekey.
func TestServer_RekeyAckV3FragmentsFitFrameAndKeepOldEpoch(t *testing.T) {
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
			writer := newRecordingFrameWriter()
			crypto := &sendEpochRecorder{fsm: fsm}
			sender := startSender(t, writer, crypto, mtu)
			peer := session.NewPeer(&plaintextCrypto{}, coordinator, netip.Addr{}, netip.AddrPort{}, sender)
			server := &Server{mtu: mtu}

			// The init frame is small; the reply fragments use the whole frame buffer.
			if handled, err := server.handleService(peer, sender, 0, init, receivedFrame(mtu, init)); err != nil || !handled {
				t.Fatalf("handled=%v err=%v", handled, err)
			}
			count := fragmentCount(servicepacket.HeaderLen+len(msg2), mtu)
			ack := assembleAck(t, writer.packets, count, mtu)
			if err := sender.Close(); err != nil {
				t.Fatal(err)
			}
			if kind, _, ok := servicepacket.Parse(ack); !ok || kind != servicepacket.RekeyAckV3 {
				t.Fatalf("assembled kind=%v ok=%v, want RekeyAckV3", kind, ok)
			}
			if !bytes.Equal(ack[servicepacket.HeaderLen:], msg2) {
				t.Fatal("assembled ack body differs from msg2")
			}
			for i, epoch := range crypto.epochs {
				if epoch != 0 {
					t.Fatalf("fragment %d encrypted under epoch %d, want the old epoch 0", i, epoch)
				}
			}
			if got := fsm.SendEpoch(); got != 1 {
				t.Fatalf("send epoch=%d after the ack, want 1", got)
			}
		})
	}
}

// A RekeyInitV3 split into Fragment service packets is reassembled and
// answered once, after its last fragment.
func TestServer_AssemblesFragmentedRekeyInit(t *testing.T) {
	msg1 := bytes.Repeat([]byte{5}, 4736) // Noise IKnoss+psk2+mlkem msg1 with an empty payload
	init := make([]byte, servicepacket.HeaderLen+len(msg1))
	if _, err := servicepacket.Put(init, servicepacket.RekeyInitV3, msg1); err != nil {
		t.Fatal(err)
	}
	pieces, err := fragment.Split(init, tcptransport.ServicePacketBudget(settings.DefaultMTU))
	if err != nil {
		t.Fatal(err)
	}
	var pattern noise.HandshakePattern
	var msg1s [][]byte
	fsm := rekey.NewStateMachine(&epochManager{}, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	coordinator := tunnelrekey.NewServerRekeyCoordinator(fsm, rekeyResponder{pattern: &pattern, msg1s: &msg1s})
	sender := startSender(t, newRecordingFrameWriter(), &plaintextCrypto{}, settings.DefaultEthernetMTU)
	peer := session.NewPeer(&plaintextCrypto{}, coordinator, netip.Addr{}, netip.AddrPort{}, sender)
	server := &Server{mtu: settings.DefaultMTU}

	for i, piece := range pieces {
		packet := make([]byte, servicepacket.HeaderLen+len(piece))
		if _, err := servicepacket.Put(packet, servicepacket.Fragment, piece); err != nil {
			t.Fatal(err)
		}
		if handled, err := server.handleService(peer, sender, 0, packet, receivedFrame(settings.DefaultMTU, packet)); err != nil || !handled {
			t.Fatalf("fragment %d: handled=%v err=%v", i, handled, err)
		}
		if last := i == len(pieces)-1; (len(msg1s) == 1) != last {
			t.Fatalf("after fragment %d: responder called %d times", i, len(msg1s))
		}
	}
	if !bytes.Equal(msg1s[0], msg1) || pattern != noise.NoiseIKnossPSK {
		t.Fatalf("responder got %d bytes with pattern %d, want the whole msg1 as IKnoss+psk2", len(msg1s[0]), pattern)
	}
}

// activatePeer registers a peer the way the server does: staged at
// registration, promoted by its first authenticated packet.
func activatePeer(t *testing.T, peers *session.Repository, peer *session.Peer) {
	t.Helper()
	peers.Stage(peer)
	peers.Promote(peer)
}

// Every frame that decrypts refreshes the session's activity, so a busy TCP
// session stays protected from a replayed handshake however old it is.
func TestServer_HandleFrameRefreshesActivity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		internal := netip.MustParseAddr("10.0.0.2")
		active := session.NewPeer(
			&plaintextCrypto{plaintext: ipv4Packet(internal, netip.MustParseAddr("1.1.1.1"))},
			nil, internal, netip.MustParseAddrPort("192.0.2.1:1"), nil,
		)
		peers := session.NewRepository()
		activatePeer(t, peers, active)
		server := &Server{tun: &onePacketTun{}, peers: peers}
		sender := tcptransport.NewSender(newRecordingFrameWriter(), &plaintextCrypto{}, settings.DefaultEthernetMTU)

		time.Sleep(settings.StaleSessionAge + 2*time.Second)
		if err := server.handleFrame(active, sender, make([]byte, chacha20.TCPEpochPrefixSize+16)); err != nil {
			t.Fatal(err)
		}
		replayed := session.NewPeer(&plaintextCrypto{}, nil, internal, netip.MustParseAddrPort("192.0.2.2:2"), nil)
		peers.Stage(replayed)

		if replayed.IsPromoted() || active.IsClosed() {
			t.Fatal("a session that just received a frame must not be replaced at registration")
		}
	})
}

var errTooManyOpenFiles = errors.New("accept tcp [::]:8080: accept: too many open files")

// failingListener fails every Accept, as a listener does once the process
// runs out of file descriptors. A loop that spins on it would keep the
// synctest clock from moving, so past spinLimit calls Accept blocks until
// Close and the test fails on the call count instead of hanging.
type failingListener struct {
	accepts   atomic.Int32
	closeOnce sync.Once
	closed    chan struct{}
}

const spinLimit = 100

func newFailingListener() *failingListener {
	return &failingListener{closed: make(chan struct{})}
}

func (l *failingListener) Accept() (net.Conn, error) {
	if l.accepts.Add(1) > spinLimit {
		<-l.closed
		return nil, net.ErrClosed
	}
	return nil, errTooManyOpenFiles
}

func (l *failingListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (*failingListener) Addr() net.Addr { return &net.TCPAddr{} }

// A failing Accept is retried after a pause that starts at 5 ms and doubles up
// to 1 s, so the loop does not spin while file descriptors are out.
func TestRunTransport_BacksOffFailingAccept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		listener := newFailingListener()
		server := &Server{ctx: ctx, listener: listener}
		started := time.Now()
		done := make(chan error, 1)
		go func() { done <- server.runTransport() }()

		// Retries at 0, 5, 15, 35, 75, 155, 315, 635 and 1275 ms, then every
		// second: 2275, 3275, ..., 9275 ms.
		for _, tt := range []struct {
			at    time.Duration
			calls int32
		}{
			{100 * time.Millisecond, 5},
			{time.Second, 8},
			{10 * time.Second, 17},
		} {
			time.Sleep(time.Until(started.Add(tt.at)))
			synctest.Wait()
			if got := listener.accepts.Load(); got != tt.calls {
				t.Fatalf("Accept calls by %v = %d, want %d", tt.at, got, tt.calls)
			}
		}

		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("runTransport() = %v, want nil on shutdown", err)
			}
		default:
			t.Fatal("runTransport did not return on shutdown")
		}
	})
}

// Stopping the server ends a pause at once instead of waiting it out.
func TestRunTransport_ShutdownEndsAcceptPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		server := &Server{ctx: ctx, listener: newFailingListener()}
		done := make(chan error, 1)
		go func() { done <- server.runTransport() }()

		time.Sleep(10 * time.Second) // the pause has grown to 1 s
		synctest.Wait()
		stoppedAt := time.Now()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("runTransport() = %v, want nil on shutdown", err)
		}
		if waited := time.Since(stoppedAt); waited != 0 {
			t.Fatalf("shutdown waited %v for the pause to end, want 0", waited)
		}
	})
}

// silentConn is a client that stays connected and sends nothing: Read blocks
// until the connection is closed.
type silentConn struct {
	tcpRegConn
	done      chan struct{}
	closeOnce sync.Once
}

func newSilentConn() *silentConn {
	return &silentConn{
		tcpRegConn: tcpRegConn{remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 12345}},
		done:       make(chan struct{}),
	}
}

func (c *silentConn) Read([]byte) (int, error) {
	<-c.done
	return 0, net.ErrClosed
}

func (c *silentConn) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return c.tcpRegConn.Close()
}

// Nothing bounds a client read: when the server stops, it has to close the
// session itself, or a silent client keeps its socket and goroutines.
func TestServer_ShutdownClosesSilentClient(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cf := &tcpRegCryptoFactory{
		crypto: tcpRegCrypto{},
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	peers := session.NewRepository()
	server := &Server{
		ctx:   ctx,
		peers: peers,
		mtu:   settings.DefaultEthernetMTU,
		registrar: newRegistrar(
			&tcpRegResponder{clientID: 1}, cf.FromHandshake, peers,
			netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{},
			settings.DefaultEthernetMTU,
		),
	}
	conn := newSilentConn()
	served := make(chan struct{})
	go func() {
		defer close(served)
		server.serveClient(conn)
	}()

	internal := netip.MustParseAddr("10.0.0.2")
	deadline := time.Now().Add(testWaitTimeout)
	for {
		if _, err := peers.FindByDestinationIP(internal); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client was not registered")
		}
		time.Sleep(time.Millisecond)
	}

	cancel()

	select {
	case <-served:
	case <-time.After(testWaitTimeout):
		t.Fatal("serveClient kept reading from a silent client after the server stopped")
	}
	if !conn.closed.Load() {
		t.Error("the client connection was left open")
	}
	if _, err := peers.FindByDestinationIP(internal); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("the session outlived the server: %v", err)
	}
}

// decryptErrCrypto fails every Decrypt with err.
type decryptErrCrypto struct {
	tcpRegCrypto
	err error
}

func (c decryptErrCrypto) Decrypt([]byte) ([]byte, uint16, error) { return nil, 0, c.err }

// serveClientLogs runs serveClient over a connection that delivers data and then EOF,
// and returns what it logged.
func serveClientLogs(t *testing.T, responder *tcpRegResponder, crypto chacha20.Crypto, data []byte) (string, *tcpRegConn, *session.Repository) {
	t.Helper()
	var logs bytes.Buffer
	originalLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(originalLogger) })

	cf := &tcpRegCryptoFactory{
		crypto: crypto,
		ctrl:   rekey.NewStateMachine(tcpRegEpochManager{}, []byte("c2s"), []byte("s2c")),
	}
	peers := session.NewRepository()
	server := &Server{
		ctx:   t.Context(),
		peers: peers,
		mtu:   settings.DefaultEthernetMTU,
		registrar: newRegistrar(
			responder, cf.FromHandshake, peers,
			netip.MustParsePrefix("10.0.0.0/24"), netip.Prefix{},
			settings.DefaultEthernetMTU,
		),
	}
	conn := &tcpRegConn{
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 12345},
		reader:     bytes.NewReader(data),
	}
	server.serveClient(conn)
	return logs.String(), conn, peers
}

// lengthPrefixed frames payload the way the client transport does.
func lengthPrefixed(payload []byte) []byte {
	return append([]byte{byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

func TestServer_ServeClientRegistrationFailure(t *testing.T) {
	logs, _, peers := serveClientLogs(t, &tcpRegResponder{err: errors.New("bad handshake")}, tcpRegCrypto{}, nil)

	if !strings.Contains(logs, "failed to register client") || !strings.Contains(logs, "192.0.2.1:12345") {
		t.Errorf("missing registration warning with the client address:\n%s", logs)
	}
	if strings.Contains(logs, "client disconnected") {
		t.Errorf("logged a disconnect for a client that never registered:\n%s", logs)
	}
	if _, err := peers.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("failed registration left a session: %v", err)
	}
}

// A frame error ends the session; a closed session ends it quietly.
func TestServer_ServeClientFrameErrorEndsSession(t *testing.T) {
	frame := lengthPrefixed(make([]byte, chacha20.TCPOverhead+1))
	for _, tt := range []struct {
		name     string
		err      error
		wantWarn bool
	}{
		{name: "decrypt failure", err: errors.New("auth failed"), wantWarn: true},
		{name: "session closed", err: session.ErrPeerClosed},
		{name: "sender closed", err: tcptransport.ErrSenderClosed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// A second frame shows that the loop stopped at the first one.
			data := append(bytes.Clone(frame), frame...)
			logs, conn, peers := serveClientLogs(t, &tcpRegResponder{clientID: 1}, decryptErrCrypto{err: tt.err}, data)

			if got := strings.Count(logs, "failed to handle client frame"); got != map[bool]int{true: 1}[tt.wantWarn] {
				t.Errorf("frame warnings = %d, want warning %v; logs:\n%s", got, tt.wantWarn, logs)
			}
			if !strings.Contains(logs, "client disconnected") {
				t.Errorf("missing disconnect log:\n%s", logs)
			}
			if !conn.closed.Load() {
				t.Error("connection was not closed")
			}
			if _, err := peers.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); !errors.Is(err, session.ErrNotFound) {
				t.Errorf("session outlived the frame error: %v", err)
			}
		})
	}
}

// A client that keeps pinging but never reads the replies blocks the session's
// writer, then its reader once the control queue is full. Neither has a deadline:
// the idle reaper has to end the session.
func TestServer_ReaperEndsSessionOfClientThatStoppedReading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		// The reaper finds sessions by client key, so the handshake is a real one.
		realClient := newTCPRegRealClient(t, 1)
		peers := session.NewRepository()
		server := &Server{
			ctx:       ctx,
			peers:     peers,
			mtu:       settings.DefaultEthernetMTU,
			registrar: newTCPRegRealRegistrar(realClient, peers, netip.Prefix{}),
		}
		go peers.ReapIdlePeersLoop(ctx)

		// Pipe writes have no buffer, so the first unread reply blocks the server.
		client, serverEnd := net.Pipe()
		defer func() { _ = client.Close() }()
		served := make(chan struct{})
		go func() {
			defer close(served)
			server.serveClient(tcpRegPipeConn{serverEnd})
		}()
		if err := realClient.handshake(client); err != nil {
			t.Fatal(err)
		}

		// The test crypto passes frames through, so a padded ping is a valid frame.
		ping := make([]byte, chacha20.TCPOverhead+servicepacket.HeaderLen)
		if _, err := servicepacket.Put(ping, servicepacket.Ping, nil); err != nil {
			t.Fatal(err)
		}
		var pings atomic.Int32
		go func() {
			for {
				if _, err := client.Write(lengthPrefixed(ping)); err != nil {
					return
				}
				pings.Add(1)
				time.Sleep(100 * time.Millisecond)
			}
		}()

		time.Sleep(2 * time.Second)
		stuckAt := pings.Load()
		time.Sleep(2 * time.Second)
		if got := pings.Load(); stuckAt == 0 || got != stuckAt {
			t.Fatalf("server took %d, then %d pings; want its reader blocked", stuckAt, got)
		}
		select {
		case <-served:
			t.Fatal("session ended before it was idle")
		default:
		}

		time.Sleep(settings.ServerIdleTimeout + settings.IdleReaperInterval)
		synctest.Wait()

		select {
		case <-served:
		default:
			t.Fatal("the session of a client that stopped reading was never released")
		}
		if _, err := peers.FindByDestinationIP(netip.MustParseAddr("10.0.0.2")); !errors.Is(err, session.ErrNotFound) {
			t.Errorf("the session outlived the reaper: %v", err)
		}
	})
}
