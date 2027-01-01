package udp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"tungo/internal/config/settings"

	"golang.org/x/crypto/chacha20poly1305"

	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	tunnelrekey "tungo/internal/protocol/rekey"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/transport/fragment"
	transport "tungo/internal/transport/udp"
)

type testRekeyController interface {
	ReadyForRekey() bool
	SendEpoch() uint16
	CurrentKeys() ([]byte, []byte)
	StartRekey([]byte, []byte) (uint16, error)
	ActivateSendEpoch(uint16)
	ObservePeerEpoch(uint16)
}

// fakeRekeyInitiator stands in for the Noise IKhfs rekey initiator.
// Each StartRekeyV3 returns a distinct msg1, so a restarted handshake is visible.
// msg1Size > 0 pads msg1 to that size, e.g. to a real IKhfs msg1.
type fakeRekeyInitiator struct {
	mu        sync.Mutex
	starts    int
	finishes  int
	startErr  error
	finishErr error
	msg1Size  int
}

var (
	fakeRekeyC2S = bytes.Repeat([]byte{3}, 32)
	fakeRekeyS2C = bytes.Repeat([]byte{4}, 32)
)

func (f *fakeRekeyInitiator) StartRekeyV3([]byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	if f.startErr != nil {
		return nil, f.startErr
	}
	msg1 := fmt.Appendf(nil, "noise-msg1-%d", f.starts)
	for i := 0; len(msg1) < f.msg1Size; i++ {
		msg1 = append(msg1, byte(i))
	}
	return msg1, nil
}

// assembleSentServicePackets turns datagrams written through a passthrough
// crypto back into the service packets the tun handler sent: every datagram
// must carry a Fragment service frame after the route ID and nonce, and the
// fragments are assembled as the server does.
func assembleSentServicePackets(t *testing.T, datagrams [][]byte) [][]byte {
	t.Helper()
	var (
		assembler fragment.Assembler
		packets   [][]byte
	)
	for i, d := range datagrams {
		frame := d[chacha20.UDPPayloadOffset:]
		if kind, _, ok := servicepacket.Parse(frame); !ok || kind != servicepacket.Fragment {
			t.Fatalf("datagram %d is not a Fragment service frame: %x", i, frame[:min(len(frame), 8)])
		}
		packet, done, err := assembler.Assemble(frame[servicepacket.HeaderLen:])
		if err != nil {
			t.Fatalf("Assemble(datagram %d) error = %v", i, err)
		}
		if done {
			packets = append(packets, packet)
		}
	}
	return packets
}

func (f *fakeRekeyInitiator) FinishRekeyV3([]byte) ([]byte, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finishes++
	if f.finishErr != nil {
		return nil, nil, f.finishErr
	}
	return append([]byte(nil), fakeRekeyC2S...), append([]byte(nil), fakeRekeyS2C...), nil
}

func (f *fakeRekeyInitiator) counts() (starts, finishes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.starts, f.finishes
}

func newTestRekeyCoordinator(controller testRekeyController) *tunnelrekey.ClientRekeyCoordinator {
	return tunnelrekey.NewClientRekeyCoordinator(
		controller, time.Hour, time.Now(), &fakeRekeyInitiator{},
	)
}

func newDueTestRekeyCoordinator(controller testRekeyController) *tunnelrekey.ClientRekeyCoordinator {
	return tunnelrekey.NewClientRekeyCoordinator(
		controller, time.Millisecond, time.Now().Add(-time.Second), &fakeRekeyInitiator{},
	)
}

// tunhandlerTestRakeCrypto implements chacha20.Crypto for testing
type tunhandlerTestRakeCrypto struct {
	prefix []byte
	err    error
}

func (f *tunhandlerTestRakeCrypto) Encrypt(p []byte) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	return append(f.prefix, p...), nil
}

func (f *tunhandlerTestRakeCrypto) Decrypt(_ []byte) ([]byte, uint16, error) {
	// Not used in TunHandler tests
	return nil, 0, fmt.Errorf("not implemented")
}

// fakeReader allows custom Read behavior
type fakeReader struct {
	readFunc func(p []byte) (int, error)
}

func (r *fakeReader) Read(p []byte) (int, error) {
	return r.readFunc(p)
}

var errTestTunEmpty = errors.New("no packets")

// testTun is a TUN device without a queue: TryRead always finds it empty.
type testTun struct {
	*fakeReader
	*fakeWriter
}

func newTestTun(read func([]byte) (int, error)) testTun {
	return testTun{&fakeReader{readFunc: read}, &fakeWriter{}}
}

func (testTun) TryRead([]byte) (int, error) { return 0, errTestTunEmpty }
func (testTun) Close() error                { return nil }

// burstTun delivers bursts of packets: Read waits for the next burst, TryRead
// takes only what is left of the current one. After the last burst Read returns EOF.
type burstTun struct {
	testTun
	bursts     [][][]byte
	pending    [][]byte
	beforeWait func()
	emptyReads int
}

func (b *burstTun) Read(p []byte) (int, error) {
	if len(b.pending) == 0 {
		if b.beforeWait != nil {
			b.beforeWait()
		}
		if len(b.bursts) == 0 {
			return 0, io.EOF
		}
		b.pending, b.bursts = b.bursts[0], b.bursts[1:]
	}
	return b.TryRead(p)
}

func (b *burstTun) TryRead(p []byte) (int, error) {
	if len(b.pending) == 0 {
		b.emptyReads++
		if b.emptyReads > 100 {
			panic("the client spins on an empty TUN")
		}
		return 0, errTestTunEmpty
	}
	b.emptyReads = 0
	n := copy(p, b.pending[0])
	b.pending = b.pending[1:]
	return n, nil
}

// writerConn writes every datagram of a batch to writer and records batch sizes.
type writerConn struct {
	writer  io.Writer
	batches []int
}

func (c *writerConn) WriteBatch(batch []byte, segmentSize int) error {
	count := 0
	for datagram := range slices.Chunk(batch, segmentSize) {
		if _, err := c.writer.Write(datagram); err != nil {
			return err
		}
		count++
	}
	c.batches = append(c.batches, count)
	return nil
}
func (*writerConn) Close() error               { return nil }
func (*writerConn) SetAddrPort(netip.AddrPort) {}

func newTestSender(writer io.Writer, crypto interface {
	Encrypt([]byte) ([]byte, error)
}) *transport.Sender {
	return transport.NewSender(&writerConn{writer: writer}, crypto, settings.MaximumMTU)
}

// fakeWriter collects written data and can simulate errors
type fakeWriter struct {
	mu   sync.Mutex
	data [][]byte
	err  error
}

func (w *fakeWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return 0, w.err
	}
	buf := make([]byte, len(p))
	copy(buf, p)
	w.data = append(w.data, buf)
	return len(p), nil
}

func (w *fakeWriter) packetCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.data)
}

type tunHandlerTestCancelOnEncrypt struct {
	cancel context.CancelFunc
	err    error
	prefix []byte
}

func (c *tunHandlerTestCancelOnEncrypt) Encrypt(p []byte) ([]byte, error) {
	if c.cancel != nil {
		c.cancel()
	}
	if c.err != nil {
		return nil, c.err
	}
	return append(c.prefix, p...), nil
}
func (c *tunHandlerTestCancelOnEncrypt) Decrypt(_ []byte) ([]byte, uint16, error) {
	return nil, 0, fmt.Errorf("unused")
}

type tunHandlerTestCancelWriter struct {
	cancel context.CancelFunc
}

func (w *tunHandlerTestCancelWriter) Write(_ []byte) (int, error) {
	if w.cancel != nil {
		w.cancel()
	}
	return 0, errors.New("write fail")
}

// failingAfterFirstWriter accepts the first write and fails every later one.
type failingAfterFirstWriter struct {
	calls int
}

func (w *failingAfterFirstWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls > 1 {
		return 0, errors.New("send control fail")
	}
	return len(p), nil
}

// netErrorWriter simulates a transient network write error (e.g. WSAENOBUFS).
type netErrorWriter struct {
	errCount int // number of errors to return before succeeding
	returned int
}

func (w *netErrorWriter) Write(_ []byte) (int, error) {
	if w.returned < w.errCount {
		w.returned++
		return 0, &net.OpError{Op: "write", Net: "udp", Err: errors.New("send buffer full")}
	}
	return 0, nil
}

func TestHandleTun_ImmediateCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel before calling

	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	w := &fakeWriter{}
	c := &tunhandlerTestRakeCrypto{}
	h := newTunHandler(ctx, newTestTun(func(p []byte) (int, error) {

		t.Fatal("Read called despite context cancelled")
		return 0, nil
	}), newTestSender(w, c), newTestRekeyCoordinator(ctrl),

		nil, settings.DefaultMTU)

	if err := h.HandleTun(); err != nil {
		t.Fatalf("expected nil on immediate cancel, got %v", err)
	}
}

func TestHandleTun_ReadError(t *testing.T) {
	errRead := errors.New("read failure")
	ctx := context.Background()
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(ctx, newTestTun(func(p []byte) (int, error) {
		return 0, errRead
	}), newTestSender(&fakeWriter{}, &tunhandlerTestRakeCrypto{}), newTestRekeyCoordinator(ctrl),

		nil, settings.DefaultMTU)

	if err := h.HandleTun(); err == nil || err.Error() != fmt.Sprintf("could not read a packet from TUN: %v", errRead) {
		t.Fatalf("expected read error wrapped, got %v", err)
	}
}

func TestHandleTun_EncryptError(t *testing.T) {
	ctx := context.Background()
	dummyData := []byte{1, 2, 3}
	reader := &fakeReader{readFunc: func(p []byte) (int, error) {
		copy(p, dummyData)
		return len(dummyData), nil
	}}
	errEnc := errors.New("encrypt fail")
	h := newTunHandler(ctx, newTestTun(reader.readFunc), newTestSender(&fakeWriter{}, &tunhandlerTestRakeCrypto{err: errEnc}), newTestRekeyCoordinator(rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))), nil, settings.DefaultMTU)

	if err := h.HandleTun(); err == nil || !strings.Contains(err.Error(), errEnc.Error()) {
		t.Fatalf("expected encrypt error wrapped, got %v", err)
	}
}

func TestHandleTun_WriteError(t *testing.T) {
	ctx := context.Background()
	dummyData := []byte{4, 5, 6}
	reader := &fakeReader{readFunc: func(p []byte) (int, error) {
		copy(p, dummyData)
		return len(dummyData), nil
	}}
	errWrite := errors.New("write fail")
	writer := &fakeWriter{err: errWrite}
	h := newTunHandler(ctx, newTestTun(reader.readFunc), newTestSender(writer, &tunhandlerTestRakeCrypto{prefix: []byte("x:")}), newTestRekeyCoordinator(rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))), nil, settings.DefaultMTU)

	if err := h.HandleTun(); err == nil || !strings.Contains(err.Error(), errWrite.Error()) {
		t.Fatalf("expected write error wrapped, got %v", err)
	}
}

func TestHandleTun_TransientWriteError_ContinuesLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readCount := 0
	reader := &fakeReader{readFunc: func(p []byte) (int, error) {
		readCount++
		if readCount <= 3 {
			copy(p, []byte{1, 2, 3})
			return 3, nil
		}
		cancel()
		return 0, errors.New("done")
	}}

	// First 2 writes return net.OpError (transient), third succeeds.
	writer := &netErrorWriter{errCount: 2}
	crypto := &tunhandlerTestRakeCrypto{prefix: []byte("e:")}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))

	h := newTunHandler(ctx, newTestTun(reader.readFunc), newTestSender(writer, crypto), newTestRekeyCoordinator(ctrl), nil, settings.DefaultMTU)
	err := h.HandleTun()

	// Handler should return nil (context cancelled), not a write error.
	if err != nil {
		t.Fatalf("expected nil (transient errors skipped, then ctx cancel), got %v", err)
	}
	// All 3 reads should have been processed — transient errors didn't abort.
	if readCount < 3 {
		t.Fatalf("expected at least 3 reads (transient errors continued), got %d", readCount)
	}
}

func TestHandleTun_SuccessThenCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dummyData := []byte{7, 8, 9}
	readCount := 0
	reader := &fakeReader{readFunc: func(p []byte) (int, error) {
		readCount++
		if readCount == 1 {
			copy(p, dummyData)
			return len(dummyData), nil
		}
		// after first, block until context cancelled
		<-ctx.Done()
		// simulate read error after cancel
		return 0, errors.New("blocked read")
	}}
	writer := &fakeWriter{}
	crypto := &tunhandlerTestRakeCrypto{prefix: []byte("pre-")}

	h := newTunHandler(ctx, newTestTun(reader.readFunc), newTestSender(writer, crypto), newTestRekeyCoordinator(rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))), nil, settings.DefaultMTU)

	done := make(chan error)
	go func() {
		done <- h.HandleTun()
	}()

	// wait for first iteration
	time.Sleep(10 * time.Millisecond)
	// cancel to exit loop
	cancel()

	if err := <-done; err != nil {
		t.Fatalf("expected nil after cancel, got %v", err)
	}

	// verify written
	zeros := make([]byte, chacha20.UDPPayloadOffset)
	want := append([]byte("pre-"), append(zeros, dummyData...)...)
	if len(writer.data) != 1 || !bytes.Equal(writer.data[0], want) {
		t.Errorf("expected written %v, got %v", want, writer.data)
	}
}
func TestHandleTun_ReadErrorAfterCancel_ReturnsNil(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// reader cancels context inside Read, then returns an error
	r := &fakeReader{readFunc: func(p []byte) (int, error) {
		cancel()
		return 0, errors.New("read fail")
	}}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(ctx, newTestTun(r.readFunc), newTestSender(&fakeWriter{}, &tunhandlerTestRakeCrypto{}), newTestRekeyCoordinator(ctrl), nil, settings.DefaultMTU)

	if err := h.HandleTun(); err != nil {
		t.Fatalf("expected nil because ctx canceled, got %v", err)
	}
}

func TestHandleTun_EncryptErrorAfterCancel_ReturnsNil(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// first read yields data; Encrypt will cancel ctx and then return error
	r := &fakeReader{readFunc: func(p []byte) (int, error) {
		copy(p, []byte{1, 2, 3})
		return 3, nil
	}}
	crypt := &tunHandlerTestCancelOnEncrypt{cancel: cancel, err: errors.New("enc fail")}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(ctx, newTestTun(r.readFunc), newTestSender(&fakeWriter{}, crypt), newTestRekeyCoordinator(ctrl), nil, settings.DefaultMTU)

	if err := h.HandleTun(); err != nil {
		t.Fatalf("expected nil because ctx canceled before encrypt error handling, got %v", err)
	}
}

func TestHandleTun_WriteErrorAfterCancel_ReturnsNil(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := &fakeReader{readFunc: func(p []byte) (int, error) {
		copy(p, []byte{4, 5, 6})
		return 3, nil
	}}
	w := &tunHandlerTestCancelWriter{cancel: cancel}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(ctx, newTestTun(r.readFunc), newTestSender(w, &tunhandlerTestRakeCrypto{prefix: []byte("x:")}), newTestRekeyCoordinator(ctrl), nil, settings.DefaultMTU)

	if err := h.HandleTun(); err != nil {
		t.Fatalf("expected nil because ctx canceled before write error handling, got %v", err)
	}
}

func TestHandleTun_RetransmitsPendingRekeyInit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reader := &fakeReader{readFunc: func(p []byte) (int, error) { return 0, nil }}
	writer := &fakeWriter{}
	crypto := &tunhandlerTestRakeCrypto{} // passthrough encrypt
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	initiator := &fakeRekeyInitiator{}
	coordinator := tunnelrekey.NewClientRekeyCoordinator(ctrl, 5*time.Millisecond, time.Now(), initiator)

	h := newTunHandler(ctx, newTestTun(reader.readFunc), newTestSender(writer, crypto), coordinator, nil, settings.DefaultMTU)

	done := make(chan struct{})
	go func() {
		_ = h.HandleTun()
		close(done)
	}()

	deadline := time.Now().Add(250 * time.Millisecond)
	for writer.packetCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	inits := assembleSentServicePackets(t, writer.data)
	if len(inits) < 2 {
		t.Fatalf("expected at least two rekey inits, got %d", len(inits))
	}
	// The server answers only a byte-identical retry while its transaction is
	// open. Every send uses a fresh fragment id, so compare assembled packets.
	if !bytes.Equal(inits[0], inits[1]) {
		t.Fatalf("rekey init retry differs: %q vs %q", inits[0], inits[1])
	}
	if starts, _ := initiator.counts(); starts != 1 {
		t.Fatalf("StartRekeyV3 calls=%d, want 1", starts)
	}
}

// A real RekeyInitV3 does not fit one datagram: it goes out as Fragment
// frames that each fit the datagram budget for the MTU once encrypted, and
// assemble back into the original service packet.
func TestHandleTun_SendsLargeRekeyInitAsFragments(t *testing.T) {
	const kemMsg1Size = 4736 // Noise IKnoss+psk2+mlkem msg1 with an empty payload
	for _, mtu := range []int{settings.MinimumIPv4MTU, settings.DefaultMTU, settings.MaximumMTU} {
		t.Run(fmt.Sprintf("mtu_%d", mtu), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			reader := &fakeReader{readFunc: func(p []byte) (int, error) { return 0, nil }}
			writer := &fakeWriter{}
			ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
			initiator := &fakeRekeyInitiator{msg1Size: kemMsg1Size}
			// Due now; the next retry is an hour away, so exactly one send happens.
			coordinator := tunnelrekey.NewClientRekeyCoordinator(ctrl, time.Hour, time.Now().Add(-time.Hour-time.Second), initiator)
			h := newTunHandler(ctx, newTestTun(reader.readFunc), newTestSender(writer, &tunhandlerTestRakeCrypto{}), coordinator, nil, mtu)

			done := make(chan struct{})
			go func() {
				_ = h.HandleTun()
				close(done)
			}()
			budget := transport.FragmentBudget(mtu)
			want := (kemMsg1Size + servicepacket.HeaderLen + transport.ServicePacketBudget(mtu) - fragment.FragmentHeaderSize - 1) /
				(transport.ServicePacketBudget(mtu) - fragment.FragmentHeaderSize)
			deadline := time.Now().Add(time.Second)
			for writer.packetCount() < want && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			cancel()
			<-done

			if len(writer.data) < 2 {
				t.Fatalf("got %d datagrams, want the rekey init split into at least 2", len(writer.data))
			}
			for i, d := range writer.data {
				// d holds route-id, nonce and payload; the passthrough crypto
				// leaves out the AEAD tag the real one appends.
				if size := len(d) + chacha20poly1305.Overhead; size > budget {
					t.Fatalf("datagram %d is %d bytes once encrypted, exceeds budget %d", i, size, budget)
				}
			}
			inits := assembleSentServicePackets(t, writer.data)
			if len(inits) != 1 {
				t.Fatalf("assembled %d rekey inits, want 1", len(inits))
			}
			if kind, _, ok := servicepacket.Parse(inits[0]); !ok || kind != servicepacket.RekeyInitV3 {
				t.Fatalf("assembled packet kind = %v (ok=%v), want RekeyInitV3", kind, ok)
			}
			if got := len(inits[0]) - servicepacket.HeaderLen; got != kemMsg1Size {
				t.Fatalf("assembled msg1 is %d bytes, want %d", got, kemMsg1Size)
			}
		})
	}
}

func TestHandleTun_RekeyInitSendError_DoesNotFail(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reads := 0
	reader := &fakeReader{readFunc: func(p []byte) (int, error) {
		reads++
		if reads == 1 {
			copy(p, []byte{1, 2, 3})
			return 3, nil
		}
		cancel()
		return 0, errors.New("done")
	}}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, make([]byte, 32), make([]byte, 32))
	writer := &failingAfterFirstWriter{}
	coordinator := tunnelrekey.NewClientRekeyCoordinator(
		ctrl, time.Millisecond, time.Now().Add(-time.Second), &fakeRekeyInitiator{},
	)

	h := newTunHandler(ctx, newTestTun(reader.readFunc), newTestSender(writer, &tunhandlerTestRakeCrypto{}), coordinator, nil, settings.DefaultMTU)

	if err := h.HandleTun(); err != nil {
		t.Fatalf("expected nil after rekey init send error and cancel, got %v", err)
	}
	if reads < 2 {
		t.Fatalf("expected loop to continue after rekey init send error, got %d reads", reads)
	}
	if writer.calls < 2 {
		t.Fatalf("expected both data and control send attempts, got %d", writer.calls)
	}
}

// The session still works with its current keys when a rekey cannot start.
func TestHandleTun_RekeyPreparationError_KeepsTraffic(t *testing.T) {
	packet := testIPv4Pkt(netip.MustParseAddr("10.0.0.2"))
	device := &burstTun{bursts: [][][]byte{{packet}, {packet}}}
	writer := &fakeWriter{}
	initiator := &fakeRekeyInitiator{startErr: errors.New("rekey start fail")}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	coordinator := tunnelrekey.NewClientRekeyCoordinator(ctrl, time.Hour, time.Now().Add(-2*time.Hour), initiator)
	h := newTunHandler(t.Context(), device, newTestSender(writer, &tunhandlerTestRakeCrypto{}), coordinator, nil, settings.DefaultMTU)

	if err := h.HandleTun(); !errors.Is(err, io.EOF) {
		t.Fatalf("HandleTun() = %v, want the TUN's EOF", err)
	}
	if starts, _ := initiator.counts(); starts != 1 {
		t.Fatalf("rekey started %d times, want 1", starts)
	}
	if got := writer.packetCount(); got != 2 {
		t.Fatalf("sent %d packets, want 2", got)
	}
}

func testIPv4Pkt(srcIP netip.Addr) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	src := srcIP.As4()
	copy(pkt[12:16], src[:])
	return pkt
}

func TestHandleTun_SourceFilter_DropsNonVPN(t *testing.T) {
	vpnPacket := testIPv4Pkt(netip.MustParseAddr("10.0.0.2"))
	lanPacket := testIPv4Pkt(netip.MustParseAddr("192.168.64.5"))

	callIdx := 0
	packets := [][]byte{lanPacket, vpnPacket}
	reader := &fakeReader{readFunc: func(p []byte) (int, error) {
		if callIdx >= len(packets) {
			return 0, io.EOF
		}
		pkt := packets[callIdx]
		callIdx++
		return copy(p, pkt), nil
	}}

	writer := &fakeWriter{}
	crypto := &tunhandlerTestRakeCrypto{prefix: []byte("e:")}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	allowed := map[netip.Addr]struct{}{netip.MustParseAddr("10.0.0.2"): {}}

	h := newTunHandler(context.Background(), newTestTun(reader.readFunc), newTestSender(writer, crypto), newTestRekeyCoordinator(ctrl), allowed, settings.DefaultMTU)
	if err := h.HandleTun(); err == nil || err.Error() != fmt.Sprintf("could not read a packet from TUN: %v", io.EOF) {
		t.Fatalf("want wrapped EOF, got %v", err)
	}

	if len(writer.data) != 1 {
		t.Fatalf("writes=%d, want 1 (LAN packet should be dropped)", len(writer.data))
	}
}

func TestHandleTun_SendsBatchBeforeWaiting(t *testing.T) {
	packet := testIPv4Pkt(netip.MustParseAddr("10.0.0.2"))
	conn := &writerConn{writer: &fakeWriter{}}
	device := &burstTun{bursts: [][][]byte{slices.Repeat([][]byte{packet}, 5), {packet}, slices.Repeat([][]byte{packet}, 3)}}
	var sentBeforeWait []int
	device.beforeWait = func() { sentBeforeWait = append(sentBeforeWait, len(conn.batches)) }
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(t.Context(), device, transport.NewSender(conn, &tunhandlerTestRakeCrypto{}, settings.DefaultMTU), newTestRekeyCoordinator(ctrl), nil, settings.DefaultMTU)

	if err := h.HandleTun(); err == nil {
		t.Fatal("HandleTun must report the TUN failure")
	}
	if want := []int{5, 1, 3}; !slices.Equal(conn.batches, want) {
		t.Fatalf("batches = %v, want %v", conn.batches, want)
	}
	if want := []int{0, 1, 2, 3}; !slices.Equal(sentBeforeWait, want) {
		t.Fatalf("batches sent before each wait = %v, want %v", sentBeforeWait, want)
	}
}

// Under constant load the TUN may never become empty, also when most packets
// are dropped: an accepted packet must not wait for that.
func TestHandleTun_LimitsWaitUnderLoad(t *testing.T) {
	const load = 1000
	accepted := testIPv4Pkt(netip.MustParseAddr("10.0.0.2"))
	dropped := testIPv4Pkt(netip.MustParseAddr("192.168.64.5"))
	burst := append([][]byte{accepted}, slices.Repeat([][]byte{dropped}, load)...)
	device := &burstTun{bursts: [][][]byte{burst}}
	waited := -1
	writer := writerFunc(func(p []byte) (int, error) {
		waited = load - len(device.pending)
		return len(p), nil
	})
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	allowed := map[netip.Addr]struct{}{netip.MustParseAddr("10.0.0.2"): {}}
	h := newTunHandler(t.Context(), device, newTestSender(writer, &tunhandlerTestRakeCrypto{}), newTestRekeyCoordinator(ctrl), allowed, settings.DefaultMTU)

	_ = h.HandleTun()
	if waited < 0 || waited > 256 {
		t.Fatalf("the accepted packet waited for %d others", waited)
	}
}

// A broken connection must be reported under constant load too, when only the
// read limit flushes the batch.
func TestHandleTun_ReportsWriteErrorUnderLoad(t *testing.T) {
	accepted := testIPv4Pkt(netip.MustParseAddr("10.0.0.2"))
	dropped := testIPv4Pkt(netip.MustParseAddr("192.168.64.5"))
	burst := append([][]byte{accepted}, slices.Repeat([][]byte{dropped}, 1000)...)
	device := &burstTun{bursts: [][][]byte{burst}}
	errWrite := errors.New("write fail")
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	allowed := map[netip.Addr]struct{}{netip.MustParseAddr("10.0.0.2"): {}}
	h := newTunHandler(t.Context(), device, newTestSender(&fakeWriter{err: errWrite}, &tunhandlerTestRakeCrypto{}), newTestRekeyCoordinator(ctrl), allowed, settings.DefaultMTU)

	if err := h.HandleTun(); !errors.Is(err, errWrite) {
		t.Fatalf("HandleTun() = %v, want the write error", err)
	}
	if len(device.pending) == 0 {
		t.Fatal("the error was reported only after the load stopped")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
