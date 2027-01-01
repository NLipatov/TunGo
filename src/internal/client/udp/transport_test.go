package udp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
	"tungo/internal/client/control"
	"tungo/internal/transport/fragment"

	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	udpcrypto "tungo/internal/protocol/chacha20/udp"
	tunnelrekey "tungo/internal/protocol/rekey"
	"tungo/internal/protocol/servicepacket"
)

// testRekeyPacketLen is large enough for a service header plus the fake msg1.
const testRekeyPacketLen = 64

type dummyEpochManager struct{}

func (dummyEpochManager) StageEpoch(_, _ []byte) (uint16, error) { return 0, nil }
func (dummyEpochManager) PromoteSendEpoch(uint16)                {}
func (dummyEpochManager) RetirePreviousEpoch() bool              { return true }

type testEpochController interface {
	ObservePeerEpoch(uint16)
	ActivateSendEpoch(uint16)
}

type testRekeyAckHandler interface {
	HandleRekeyAck(uint16, []byte) (bool, error)
}

type testTransportRekey struct {
	epoch testEpochController
	ack   testRekeyAckHandler
}

func (r testTransportRekey) ObservePeerEpoch(epoch uint16) {
	if r.epoch != nil {
		r.epoch.ObservePeerEpoch(epoch)
	}
}

func (r testTransportRekey) ActivateSendEpoch(epoch uint16) {
	if r.epoch != nil {
		r.epoch.ActivateSendEpoch(epoch)
	}
}

// MaybeBuildRekeyInit never starts a rekey: transport tests drive only the
// receive path.
func (testTransportRekey) MaybeBuildRekeyInit(time.Time, []byte) ([]byte, bool, error) {
	return nil, false, nil
}

// newTestTransportHandlerWith wires a transport handler with the service
// handler the client builds, over rekey.
func newTestTransportHandlerWith(
	ctx context.Context,
	reader io.Reader,
	writer io.Writer,
	crypto chacha20.Crypto,
	rekey rekeySession,
) *transportHandler {
	return newActivityTestTransportHandler(ctx, reader, writer, crypto, rekey, &activityCounter{})
}

func newActivityTestTransportHandler(
	ctx context.Context,
	reader io.Reader,
	writer io.Writer,
	crypto chacha20.Crypto,
	rekey rekeySession,
	activity activityTracker,
) *transportHandler {
	conn := singleDatagramConn{reader}
	return newTransportHandler(ctx, conn, writer, crypto, rekey, control.NewHandler(&fragment.Assembler{}, rekey), activity)
}

// singleDatagramConn returns every read of the reader as one datagram.
type singleDatagramConn struct{ io.Reader }

func (c singleDatagramConn) Datagrams() ([][]byte, error) {
	buffer := make([]byte, settings.DefaultMTU)
	n, err := c.Read(buffer)
	if err != nil {
		return nil, err
	}
	return [][]byte{buffer[:n]}, nil
}

// batchConn returns one batch of datagrams per call, then io.EOF.
type batchConn struct{ batches [][][]byte }

func (c *batchConn) Datagrams() ([][]byte, error) {
	if len(c.batches) == 0 {
		return nil, io.EOF
	}
	batch := c.batches[0]
	c.batches = c.batches[1:]
	return batch, nil
}

// activityCounter counts packets the transport reports as peer activity.
type activityCounter struct {
	mu    sync.Mutex
	marks int
}

func (a *activityCounter) MarkActive() {
	a.mu.Lock()
	a.marks++
	a.mu.Unlock()
}

func (a *activityCounter) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.marks
}

func (r testTransportRekey) HandleRekeyAck(epoch uint16, packet []byte) (bool, error) {
	if r.ack == nil {
		return false, nil
	}
	return r.ack.HandleRekeyAck(epoch, packet)
}

func newTestTransportHandler(
	ctx context.Context,
	reader io.Reader,
	writer io.Writer,
	crypto chacha20.Crypto,
	epoch testEpochController,
	ack testRekeyAckHandler,
) *transportHandler {
	// The rekey session is a required dependency; the fake ignores whatever a test leaves unset.
	return newTestTransportHandlerWith(ctx, reader, writer, crypto, testTransportRekey{epoch: epoch, ack: ack})
}

// thTestCrypto implements chacha20.Crypto for testing TransportHandler
// Only Decrypt is used in tests.
type thTestCrypto struct {
	output []byte
	err    error
}

func (m *thTestCrypto) Encrypt([]byte) ([]byte, error) {
	return nil, fmt.Errorf("not used")
}
func (m *thTestCrypto) Decrypt([]byte) ([]byte, uint16, error) {
	if m.err != nil {
		return nil, 0, m.err
	}
	return m.output, 0, nil
}

// thAckCrypto returns payload without the UDP route ID and nonce,
// and the epoch carried in the nonce.
type thAckCrypto struct{}

func (thAckCrypto) Encrypt(b []byte) ([]byte, error) { return b, nil }
func (thAckCrypto) Decrypt(b []byte) ([]byte, uint16, error) {
	payloadOffset := chacha20.UDPPayloadOffset
	if len(b) <= payloadOffset {
		return nil, 0, fmt.Errorf("cipher too short")
	}
	out := make([]byte, len(b)-payloadOffset)
	copy(out, b[payloadOffset:])
	return out, binary.BigEndian.Uint16(b[payloadOffset-2 : payloadOffset]), nil
}

func buildTestUDPPacket(epoch uint16, payload []byte) []byte {
	payloadOffset := chacha20.UDPPayloadOffset
	packet := make([]byte, payloadOffset+len(payload))
	binary.BigEndian.PutUint16(packet[payloadOffset-2:payloadOffset], epoch)
	copy(packet[payloadOffset:], payload)
	return packet
}

func buildTestRekeyAck(t *testing.T) []byte {
	t.Helper()
	payload := make([]byte, servicepacket.HeaderLen+len("noise-msg2"))
	if _, err := servicepacket.Put(payload, servicepacket.RekeyAckV3, []byte("noise-msg2")); err != nil {
		t.Fatal(err)
	}
	return payload
}

// incEpochManager yields monotonically increasing epochs for rekey tests.
type incEpochManager struct {
	next uint16
	err  error
}

func (r *incEpochManager) StageEpoch(_, _ []byte) (uint16, error) {
	if r.err != nil {
		return 0, r.err
	}
	r.next++
	return r.next, nil
}
func (r *incEpochManager) PromoteSendEpoch(uint16)   {}
func (r *incEpochManager) RetirePreviousEpoch() bool { return true }

// thTestReader simulates a sequence of Read calls for TransportHandler
type thTestReader struct {
	reads []func(p []byte) (int, error)
	idx   int
}

func (r *thTestReader) Read(p []byte) (int, error) {
	if r.idx >= len(r.reads) {
		return 0, io.EOF
	}
	fn := r.reads[r.idx]
	r.idx++
	return fn(p)
}

// thTestWriter captures Write calls and can simulate an error
type thTestWriter struct {
	data [][]byte
	err  error
}

func (w *thTestWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	buf := make([]byte, len(p))
	copy(buf, p)
	w.data = append(w.data, buf)
	return len(p), nil
}

func TestHandleTransport_ImmediateCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { t.Fatal("Read called despite cancel"); return 0, nil },
	}}
	w := &thTestWriter{}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(ctx, r, w, &thTestCrypto{}, ctrl, nil)
	if err := h.HandleTransport(); err != nil {
		t.Errorf("expected nil on immediate cancel, got %v", err)
	}
}

func TestHandleTransport_ReadErrorOther(t *testing.T) {
	errRead := errors.New("read fail")
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { return 0, errRead },
	}}
	w := &thTestWriter{}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(context.Background(), r, w, &thTestCrypto{}, ctrl, nil)
	if err := h.HandleTransport(); !errors.Is(err, errRead) {
		t.Errorf("HandleTransport() = %v, want %v", err, errRead)
	}
}

// One read may return several datagrams or none. An undecryptable datagram
// must not drop the rest of its batch.
func TestHandleTransport_HandlesEveryDatagramOfBatch(t *testing.T) {
	packet := func(payload string) []byte { return buildTestUDPPacket(0, []byte(payload)) }
	conn := &batchConn{batches: [][][]byte{
		{packet("one"), {1, 2, 3}, packet("two")},
		nil,
		{packet("three")},
	}}
	w := &thTestWriter{}
	rekey := testTransportRekey{}
	h := newTransportHandler(
		t.Context(), conn, w, thAckCrypto{}, rekey,
		control.NewHandler(&fragment.Assembler{}, rekey), &activityCounter{},
	)
	if err := h.HandleTransport(); !errors.Is(err, io.EOF) {
		t.Fatalf("HandleTransport() = %v, want io.EOF", err)
	}
	if got := string(bytes.Join(w.data, []byte(","))); got != "one,two,three" {
		t.Fatalf("TUN received %q, want %q", got, "one,two,three")
	}
}

func TestHandleTransport_DecryptNonUniqueNonceSkip(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1) read 1 byte
	// 2) decrypt returns ErrNonUniqueNonce -> skip
	// 3) next read returns any error after cancel to exit
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { p[0] = 0; return 1, nil },
		func(p []byte) (int, error) { <-ctx.Done(); return 0, errors.New("stop") },
	}}
	w := &thTestWriter{}
	crypto := &thTestCrypto{err: udpcrypto.ErrNonUniqueNonce}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil)

	done := make(chan error)
	go func() { done <- h.HandleTransport() }()

	time.Sleep(10 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Errorf("expected nil after nonce skip and cancel, got %v", err)
	}
}

func TestHandleTransport_DecryptErrorDropped(t *testing.T) {
	errDec := errors.New("decrypt fail")
	// reader returns bad packet, then EOF
	// decrypt error should be dropped, not terminate session
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { p[0] = 9; p[1] = 9; return 2, nil },
		func(p []byte) (int, error) { return 0, io.EOF },
	}}
	w := &thTestWriter{}
	crypto := &thTestCrypto{err: errDec}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(context.Background(), r, w, crypto, ctrl, nil)
	// Should exit with read error (EOF), not decrypt error
	err := h.HandleTransport()
	if err == nil || !strings.Contains(err.Error(), "EOF") {
		t.Errorf("expected EOF error after dropped decrypt, got %v", err)
	}
}

func TestHandleTransport_WriteError(t *testing.T) {
	d := []byte{0, 9} // epoch + payload
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { copy(p, d); return len(d), nil },
	}}
	errWrite := errors.New("write fail")
	w := &thTestWriter{err: errWrite}
	crypto := &thTestCrypto{output: d[1:]} // decrypted payload
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(context.Background(), r, w, crypto, ctrl, nil)
	exp := fmt.Sprintf("failed to write to TUN: %v", errWrite)
	if err := h.HandleTransport(); err == nil || err.Error() != exp {
		t.Errorf("expected %q, got %v", exp, err)
	}
}

func TestHandleTransport_SuccessThenCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	encrypted := []byte{0, 42} // epoch + payload
	decrypted := []byte{100}
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { copy(p, encrypted); return len(encrypted), nil },
		func(p []byte) (int, error) { <-ctx.Done(); return 0, errors.New("stop") },
	}}
	w := &thTestWriter{}
	crypto := &thTestCrypto{output: decrypted}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil)

	done := make(chan error)
	go func() { done <- h.HandleTransport() }()

	time.Sleep(10 * time.Millisecond)
	cancel()

	if err := <-done; err != nil {
		t.Fatalf("expected nil after success and cancel, got %v", err)
	}

	if len(w.data) != 1 || !bytes.Equal(w.data[0], decrypted) {
		t.Errorf("expected decrypted data %v, got %v", decrypted, w.data)
	}
}

// Regression test for repeated RekeyInit before Ack: the retry must carry the same
// msg1, so the Ack for the first send completes the one in-flight handshake.
func TestHandleTransport_RekeyAckAfterDoubleInit_CompletesOriginalHandshake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Shared controller for TunHandler and TransportHandler.
	epochManager := &incEpochManager{}
	ctrl := rekey.NewStateMachine(epochManager, []byte("c2s0"), []byte("s2c0"))

	// --- Step 1: fire two RekeyInit sends without ACK in between.
	reader := &fakeReader{readFunc: func(p []byte) (int, error) {
		return 0, nil // no payload needed; just spin the loop
	}}
	writer := &fakeWriter{}
	crypto := &tunhandlerTestRakeCrypto{} // passthrough
	initiator := &fakeRekeyInitiator{}
	coordinator := tunnelrekey.NewClientRekeyCoordinator(ctrl, 5*time.Millisecond, time.Now(), initiator)
	tunHandler := newTunHandler(ctx, newTestTun(reader.readFunc), newTestSender(writer, crypto), coordinator, nil, settings.DefaultMTU)

	doneTun := make(chan struct{})
	go func() {
		_ = tunHandler.HandleTun()
		close(doneTun)
	}()

	deadline := time.Now().Add(300 * time.Millisecond)
	for writer.packetCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()  // stop tun handler loop
	<-doneTun // ensure exit
	inits := assembleSentServicePackets(t, writer.data)
	if len(inits) < 2 {
		t.Fatalf("expected at least two RekeyInit packets, got %d", len(inits))
	}
	if !bytes.Equal(inits[0], inits[1]) {
		t.Fatal("msg1 differs across RekeyInit retries")
	}

	// --- Step 2: the server sends the ACK under the epoch that carried the Init.
	cipherAck := buildTestUDPPacket(0, buildTestRekeyAck(t))
	transportCtx, transportCancel := context.WithCancel(context.Background())
	defer transportCancel()
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { copy(p, cipherAck); return len(cipherAck), nil },
		func(p []byte) (int, error) { <-transportCtx.Done(); return 0, errors.New("stop") },
	}}
	h := newTestTransportHandler(transportCtx, r, &thTestWriter{}, &thAckCrypto{}, ctrl, coordinator)

	errCh := make(chan error, 1)
	go func() { errCh <- h.HandleTransport() }()

	deadline = time.Now().Add(300 * time.Millisecond)
	for {
		gotC2S, gotS2C := ctrl.CurrentKeys()
		if bytes.Equal(gotC2S, fakeRekeyC2S) && bytes.Equal(gotS2C, fakeRekeyS2C) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for rekey apply; c2s=%x s2c=%x", gotC2S, gotS2C)
		}
		time.Sleep(5 * time.Millisecond)
	}
	transportCancel()
	<-errCh //nolint: errcheck

	if starts, finishes := initiator.counts(); starts != 1 || finishes != 1 {
		t.Fatalf("starts=%d finishes=%d, want 1 and 1", starts, finishes)
	}
}

func TestHandleDatagram_RejectsStaleRekeyAckAcrossTransactions(t *testing.T) {
	epochManager := &incEpochManager{}
	controller := rekey.NewStateMachine(epochManager, make([]byte, 32), make([]byte, 32))
	now := time.Now()
	initiator := &fakeRekeyInitiator{}
	coordinator := tunnelrekey.NewClientRekeyCoordinator(controller, time.Millisecond, now, initiator)
	handler := newTestTransportHandler(
		context.Background(),
		&thTestReader{},
		&thTestWriter{},
		&thAckCrypto{},
		controller,
		coordinator,
	)

	if _, ok, err := coordinator.MaybeBuildRekeyInit(
		now.Add(time.Second), make([]byte, testRekeyPacketLen),
	); err != nil || !ok {
		t.Fatalf("first init: ok=%v err=%v", ok, err)
	}
	firstAck := buildTestRekeyAck(t)
	if _, err := handler.handleDatagram(buildTestUDPPacket(0, firstAck)); err != nil {
		t.Fatalf("first ack: %v", err)
	}
	if got := controller.SendEpoch(); got != 1 {
		t.Fatalf("first send epoch = %d, want 1", got)
	}
	if _, err := handler.handleDatagram(buildTestUDPPacket(1, []byte{0xff})); err != nil {
		t.Fatalf("peer confirmation for first rekey: %v", err)
	}

	if _, ok, err := coordinator.MaybeBuildRekeyInit(
		now.Add(2*time.Second), make([]byte, testRekeyPacketLen),
	); err != nil || !ok {
		t.Fatalf("second init: ok=%v err=%v", ok, err)
	}
	if _, err := handler.handleDatagram(buildTestUDPPacket(0, firstAck)); err != nil {
		t.Fatalf("stale first ack: %v", err)
	}
	if got := controller.SendEpoch(); got != 1 {
		t.Fatalf("stale ack changed send epoch to %d, want 1", got)
	}
	if _, finishes := initiator.counts(); finishes != 1 {
		t.Fatalf("stale ack reached FinishRekeyV3: finishes=%d, want 1", finishes)
	}

	secondAck := buildTestRekeyAck(t)
	if _, err := handler.handleDatagram(buildTestUDPPacket(1, secondAck)); err != nil {
		t.Fatalf("second ack: %v", err)
	}
	if got := controller.SendEpoch(); got != 2 {
		t.Fatalf("second send epoch = %d, want 2", got)
	}
}

func TestHandleDatagram_AuthenticatedPacketMarksActivity(t *testing.T) {
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	activity := &activityCounter{}
	h := newActivityTestTransportHandler(
		context.Background(), &thTestReader{}, &thTestWriter{}, &thTestCrypto{output: []byte{100}}, testTransportRekey{epoch: ctrl}, activity,
	)

	if _, err := h.handleDatagram([]byte{0, 42}); err != nil {
		t.Fatalf("handleDatagram() error = %v", err)
	}
	if got := activity.count(); got != 1 {
		t.Fatalf("marked activity %d times for an authenticated packet, want once", got)
	}
}

// Undecryptable datagrams are dropped without ending the session, so they
// must not count as activity either: garbage must not keep a dead session alive.
func TestHandleDatagram_DecryptErrorDoesNotMarkActivity(t *testing.T) {
	activity := &activityCounter{}
	h := newActivityTestTransportHandler(
		context.Background(), nil, nil, &thTestCrypto{err: errors.New("decrypt failed")}, testTransportRekey{}, activity,
	)

	if _, err := h.handleDatagram([]byte{0, 42}); err != nil {
		t.Fatalf("handleDatagram() error = %v", err)
	}
	if got := activity.count(); got != 0 {
		t.Fatalf("marked activity %d times for an undecryptable packet, want none", got)
	}
}

func TestHandleTransport_ShortPacket_SkippedAfterServiceCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// A 1-byte packet with len<2 — should be silently skipped.
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { p[0] = 0x45; return 1, nil },
		func(p []byte) (int, error) { <-ctx.Done(); return 0, errors.New("stop") },
	}}
	w := &thTestWriter{}
	crypto := &thTestCrypto{output: []byte{42}} // should not be reached
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil)

	done := make(chan error)
	go func() { done <- h.HandleTransport() }()

	time.Sleep(10 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("expected nil for short packet skip, got %v", err)
	}
}

func TestHandleTransport_EpochExhausted_ReturnsError(t *testing.T) {

	rk := &incEpochManager{err: chacha20.ErrEpochExhausted}
	ctrl := rekey.NewStateMachine(rk, make([]byte, 32), make([]byte, 32))
	coordinator := newDueTestRekeyCoordinator(ctrl)
	if _, ok, buildErr := coordinator.MaybeBuildRekeyInit(
		time.Now(), make([]byte, testRekeyPacketLen),
	); buildErr != nil || !ok {
		t.Fatalf("seed pending rekey: ok=%v err=%v", ok, buildErr)
	}

	cipher := buildTestUDPPacket(0, buildTestRekeyAck(t))
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { copy(p, cipher); return len(cipher), nil },
	}}
	w := &thTestWriter{}
	crypto := &thAckCrypto{}
	h := newTestTransportHandler(context.Background(), r, w, crypto, ctrl, coordinator)

	err := h.HandleTransport()
	if err == nil {
		t.Fatal("expected epoch exhaustion error")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("epoch exhausted")) {
		t.Fatalf("expected 'epoch exhausted' in error, got: %v", err)
	}
}

func TestHandleTransport_DecryptErrorAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errDec := errors.New("decrypt fail")
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) {
			cancel() // cancel before decrypt processes
			p[0] = 9
			p[1] = 9
			return 2, nil
		},
	}}
	w := &thTestWriter{}
	crypto := &thTestCrypto{err: errDec}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil)

	err := h.HandleTransport()
	if err != nil {
		t.Fatalf("expected nil after cancel during decrypt error, got %v", err)
	}
}

func TestHandleTransport_ShortRekeyAck_IgnoredAndContinues(t *testing.T) {
	// A malformed ACK is consumed without terminating the transport loop.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// An ACK without a rekey in flight is stale and must be ignored.
	ackPayload := make([]byte, 3)
	_, _ = servicepacket.Put(ackPayload, servicepacket.RekeyAckV3, nil)

	cipher := buildTestUDPPacket(0, ackPayload)
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { copy(p, cipher); return len(cipher), nil },
		func(p []byte) (int, error) { <-ctx.Done(); return 0, errors.New("stop") },
	}}
	w := &thTestWriter{}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, make([]byte, 32), make([]byte, 32))
	coordinator := newTestRekeyCoordinator(ctrl)
	h := newTestTransportHandler(ctx, r, w, &thAckCrypto{}, ctrl, coordinator)

	done := make(chan error)
	go func() { done <- h.HandleTransport() }()

	time.Sleep(20 * time.Millisecond)
	cancel()
	err := <-done
	if err != nil {
		t.Fatalf("expected nil after malformed ack, got %v", err)
	}
}

func TestHandleDatagram_TooShortPacket_Ignored(t *testing.T) {
	h := newTestTransportHandler(context.Background(), &thTestReader{}, &thTestWriter{}, &thTestCrypto{}, nil, nil)
	n, err := h.handleDatagram([]byte{0x01})
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if n != 0 {
		t.Fatalf("expected 0 written bytes, got %d", n)
	}
}

func TestHandleDatagram_WriteErrorAfterCancel_IsSuppressed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	h := newTestTransportHandler(ctx, &thTestReader{}, &thTestWriter{err: errors.New("write fail")}, &thTestCrypto{output: []byte{1, 2}}, nil, nil)
	n, err := h.handleDatagram([]byte{0x00, 0x01})
	if err != nil {
		t.Fatalf("expected nil error after cancel, got %v", err)
	}
	if n != 0 {
		t.Fatalf("expected 0 written bytes, got %d", n)
	}
}

func TestHandleTransport_NilRekeyController(t *testing.T) {
	// With nil rekeyController, handleDatagram should skip epoch/rekey logic.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	encrypted := []byte{0, 42}
	decrypted := []byte{100}
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { copy(p, encrypted); return len(encrypted), nil },
		func(p []byte) (int, error) { <-ctx.Done(); return 0, errors.New("stop") },
	}}
	w := &thTestWriter{}
	crypto := &thTestCrypto{output: decrypted}
	h := newTestTransportHandler(ctx, r, w, crypto, nil, nil)

	done := make(chan error)
	go func() { done <- h.HandleTransport() }()

	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
	if len(w.data) != 1 || !bytes.Equal(w.data[0], decrypted) {
		t.Fatalf("expected decrypted data written, got %v", w.data)
	}
}

func TestHandleTransport_EncryptedPong_ConsumedSilently(t *testing.T) {
	// A Pong is a service packet: the service handler consumes it and the
	// transport must not write it to TUN.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pongSP := []byte{0xFF, 0x01, byte(servicepacket.Pong)}
	cipher := buildTestUDPPacket(0, pongSP)
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { copy(p, cipher); return len(cipher), nil },
		func(p []byte) (int, error) { <-ctx.Done(); return 0, errors.New("stop") },
	}}
	w := &thTestWriter{}
	crypto := &thTestCrypto{output: pongSP}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil)

	done := make(chan error)
	go func() { done <- h.HandleTransport() }()

	time.Sleep(10 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("expected nil, got %v", err)
	}
	// Pong should be consumed; no TUN write.
	if len(w.data) != 0 {
		t.Fatalf("expected no TUN writes for Pong, got %d", len(w.data))
	}
}

func TestHandleTransport_WriteErrorAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	encrypted := []byte{0, 42}
	decrypted := []byte{100}
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { copy(p, encrypted); return len(encrypted), nil },
	}}
	errWrite := errors.New("write fail")
	w := &thTestWriter{err: errWrite}
	crypto := &thTestCrypto{output: decrypted}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))

	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil)
	// Force context done before write error check.
	cancel()

	err := h.HandleTransport()
	// With ctx cancelled, the write error should be suppressed.
	if err != nil {
		t.Fatalf("expected nil after cancel, got %v", err)
	}
}
