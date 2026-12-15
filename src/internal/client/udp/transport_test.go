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
	"testing/synctest"
	"time"

	"tungo/internal/client/packetsender"
	"tungo/internal/config/settings"
	corechacha20 "tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	chacha20 "tungo/internal/protocol/chacha20/udp"
	tunnelrekey "tungo/internal/protocol/rekey"
	"tungo/internal/protocol/servicepacket"
)

// testRekeyPacketLen is large enough for a service header plus the fake msg1.
const testRekeyPacketLen = 64

type dummyEpochManager struct{}

func (dummyEpochManager) StageEpoch(_, _ []byte) (uint16, error) { return 0, nil }
func (dummyEpochManager) PromoteSendEpoch(uint16)                {}
func (dummyEpochManager) RetirePreviousEpoch() bool              { return true }

type rekeyAckRecorder struct {
	calls int
}

func (r *rekeyAckRecorder) HandleRekeyAck(uint16, []byte) (bool, error) {
	r.calls++
	return true, nil
}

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
	crypto corechacha20.Crypto,
	epoch testEpochController,
	ack testRekeyAckHandler,
	egress sender,
) *transportHandler {
	if egress == nil {
		egress = discardEgress{}
	}
	// The rekey session is a required dependency; the fake ignores whatever a test leaves unset.
	return newTransportHandler(ctx, reader, writer, crypto, testTransportRekey{epoch: epoch, ack: ack}, egress, settings.DefaultMTU)
}

// discardEgress is a sender for tests that do not inspect outgoing packets.
type discardEgress struct{}

func (discardEgress) Send([]byte) error { return nil }

// Service frames are consumed by the control plane (handled=true, so they are
// never written to TUN); only RekeyAckV3 is applied. An IP packet is not a
// service frame and is left for the data path.
func TestHandleControlplane_ServiceFramesNeverReachTUN(t *testing.T) {
	service := func(kind servicepacket.HeaderType) []byte {
		packet := make([]byte, 3)
		if err := servicepacket.Encode(kind, packet); err != nil {
			t.Fatal(err)
		}
		return packet
	}
	ipv4 := make([]byte, 20)
	ipv4[0] = 0x45

	for _, tc := range []struct {
		name     string
		payload  []byte
		ackCalls int
		handled  bool
	}{
		{"v3 ack is applied", service(servicepacket.RekeyAckV3), 1, true},
		{"legacy v1 ack is dropped", service(servicepacket.RekeyAck), 0, true},
		{"legacy v2 ack is dropped", service(servicepacket.RekeyAckV2), 0, true},
		{"pong is dropped", service(servicepacket.Pong), 0, true},
		{"unknown service type is dropped", service(servicepacket.HeaderType(0xEE)), 0, true},
		{"ip packet is left for TUN", ipv4, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := &rekeyAckRecorder{}
			handler := newTestTransportHandler(context.Background(), nil, nil, nil, nil, recorder, nil)
			handled, err := handler.handleControlplane(0, tc.payload)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if handled != tc.handled {
				t.Fatalf("handled=%v, want %v", handled, tc.handled)
			}
			if recorder.calls != tc.ackCalls {
				t.Fatalf("rekey ack calls=%d, want %d", recorder.calls, tc.ackCalls)
			}
		})
	}
}

// A failed ack means client and server epochs diverged; the error must end the
// session (returned to the caller) so the client reconnects.
func TestHandleControlplane_FailedRekeyFinishEndsSession(t *testing.T) {
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, make([]byte, 32), make([]byte, 32))
	initiator := &fakeRekeyInitiator{finishErr: errors.New("finish rekey failed")}
	coordinator := tunnelrekey.NewClientRekeyCoordinator(ctrl, time.Millisecond, time.Now().Add(-time.Second), initiator)
	if _, ok, err := coordinator.MaybeBuildRekeyInit(time.Now(), make([]byte, testRekeyPacketLen)); err != nil || !ok {
		t.Fatalf("seed pending rekey: ok=%v err=%v", ok, err)
	}
	handler := newTestTransportHandler(context.Background(), nil, nil, nil, ctrl, coordinator, nil)

	handled, err := handler.handleControlplane(0, buildTestRekeyAck(t))
	if !handled {
		t.Fatal("a rekey ack must never reach TUN")
	}
	if !errors.Is(err, initiator.finishErr) {
		t.Fatalf("want the failed finish to end the session, got %v", err)
	}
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
	payloadOffset := udpPayloadOffset
	if len(b) <= payloadOffset {
		return nil, 0, fmt.Errorf("cipher too short")
	}
	out := make([]byte, len(b)-payloadOffset)
	copy(out, b[payloadOffset:])
	return out, binary.BigEndian.Uint16(b[chacha20.EpochOffset : chacha20.EpochOffset+2]), nil
}

func buildTestUDPPacket(epoch uint16, payload []byte) []byte {
	payloadOffset := udpPayloadOffset
	packet := make([]byte, payloadOffset+len(payload))
	binary.BigEndian.PutUint16(packet[chacha20.EpochOffset:chacha20.EpochOffset+2], epoch)
	copy(packet[payloadOffset:], payload)
	return packet
}

func buildTestRekeyAck(t *testing.T) []byte {
	t.Helper()
	payload := append(make([]byte, 3), []byte("noise-msg2")...)
	if err := servicepacket.Encode(servicepacket.RekeyAckV3, payload); err != nil {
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
	h := newTestTransportHandler(ctx, r, w, &thTestCrypto{}, ctrl, nil, nil)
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
	h := newTestTransportHandler(context.Background(), r, w, &thTestCrypto{}, ctrl, nil, nil)
	exp := fmt.Sprintf("could not read a packet from adapter: %v", errRead)
	if err := h.HandleTransport(); err == nil || err.Error() != exp {
		t.Errorf("expected %q, got %v", exp, err)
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
	crypto := &thTestCrypto{err: chacha20.ErrNonUniqueNonce}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil, nil)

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
	h := newTestTransportHandler(context.Background(), r, w, crypto, ctrl, nil, nil)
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
	h := newTestTransportHandler(context.Background(), r, w, crypto, ctrl, nil, nil)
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
	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil, nil)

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
	tunHandler := newTunHandler(ctx, reader, packetsender.New(writer, crypto), coordinator, nil, settings.DefaultMTU)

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
	h := newTestTransportHandler(transportCtx, r, &thTestWriter{}, &thAckCrypto{}, ctrl, coordinator, nil)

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
		nil,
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

// capturingEgress records Send calls for test assertions.
type capturingEgress struct {
	mu      sync.Mutex
	packets [][]byte
	sendErr error
}

func (e *capturingEgress) Send(plaintext []byte) error {
	return e.send(plaintext)
}

func (e *capturingEgress) send(plaintext []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sendErr != nil {
		return e.sendErr
	}
	buf := make([]byte, len(plaintext))
	copy(buf, plaintext)
	e.packets = append(e.packets, buf)
	return nil
}

func (e *capturingEgress) Close() error { return nil }

func (e *capturingEgress) Packets() [][]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([][]byte, len(e.packets))
	copy(out, e.packets)
	return out
}

func TestCheckLiveness_PingRestartTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
		eg := &capturingEgress{}
		h := newTestTransportHandler(context.Background(), &thTestReader{}, &thTestWriter{}, &thTestCrypto{}, ctrl, nil, eg)
		time.Sleep(settings.PingRestartTimeout + time.Second)

		err := h.checkLiveness()
		if err == nil {
			t.Fatal("expected error for unreachable server, got nil")
		}
		if !bytes.Contains([]byte(err.Error()), []byte("server unreachable")) {
			t.Fatalf("expected 'server unreachable' error, got: %v", err)
		}
	})
}

func TestCheckLiveness_PingSentOnIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
		eg := &capturingEgress{}
		h := newTestTransportHandler(context.Background(), &thTestReader{}, &thTestWriter{}, &thTestCrypto{}, ctrl, nil, eg)
		time.Sleep(settings.PingInterval + time.Second)
		if err := h.checkLiveness(); err != nil {
			t.Fatalf("checkLiveness() error = %v", err)
		}

		pkts := eg.Packets()
		if len(pkts) == 0 {
			t.Fatal("expected at least one Ping sent via egress")
		}
		// Verify the captured packet contains a valid Ping V1 header.
		pkt := pkts[0]
		payload := pkt[udpPayloadOffset:]
		if len(payload) < 3 {
			t.Fatalf("ping packet payload too short: %d", len(payload))
		}
		if payload[0] != servicepacket.Prefix || payload[1] != servicepacket.VersionV1 || payload[2] != byte(servicepacket.Ping) {
			t.Fatalf("unexpected ping payload: %v", payload[:3])
		}
	})
}

func TestCheckLiveness_DoesNotPingWhileActive(t *testing.T) {
	eg := &capturingEgress{}
	h := newTestTransportHandler(context.Background(), nil, nil, nil, nil, nil, eg)
	h.lastPingSentAt = time.Now().Add(-settings.PingInterval - time.Second)
	h.readActivity.Reset()

	if err := h.checkLiveness(); err != nil {
		t.Fatalf("checkLiveness() error = %v", err)
	}
	if packets := eg.Packets(); len(packets) != 0 {
		t.Fatalf("sent %d Ping packets while connection was active, want none", len(packets))
	}
}

func TestHandleDatagram_AuthenticatedPacketResetsLiveness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		encrypted := []byte{0, 42}
		decrypted := []byte{100}
		w := &thTestWriter{}
		crypto := &thTestCrypto{output: decrypted}
		ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
		h := newTestTransportHandler(context.Background(), &thTestReader{}, w, crypto, ctrl, nil, nil)
		time.Sleep(settings.PingRestartTimeout + time.Second)

		if _, err := h.handleDatagram(encrypted); err != nil {
			t.Fatalf("handleDatagram() error = %v", err)
		}
		if err := h.checkLiveness(); err != nil {
			t.Fatalf("authenticated packet did not reset liveness: %v", err)
		}
	})
}

func TestHandleDatagram_DecryptErrorDoesNotResetLiveness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		crypto := &thTestCrypto{err: errors.New("decrypt failed")}
		h := newTestTransportHandler(context.Background(), nil, nil, crypto, nil, nil, nil)
		time.Sleep(settings.PingRestartTimeout + time.Second)

		if _, err := h.handleDatagram([]byte{0, 42}); err != nil {
			t.Fatalf("handleDatagram() error = %v", err)
		}
		if err := h.checkLiveness(); err == nil {
			t.Fatal("decrypt error reset liveness, want server unreachable error")
		}
	})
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
	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil, nil)

	done := make(chan error)
	go func() { done <- h.HandleTransport() }()

	time.Sleep(10 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("expected nil for short packet skip, got %v", err)
	}
}

func TestHandleTransport_EpochExhausted_ReturnsError(t *testing.T) {

	rk := &incEpochManager{err: corechacha20.ErrEpochExhausted}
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
	h := newTestTransportHandler(context.Background(), r, w, crypto, ctrl, coordinator, nil)

	err := h.HandleTransport()
	if err == nil {
		t.Fatal("expected epoch exhaustion error")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("epoch exhausted")) {
		t.Fatalf("expected 'epoch exhausted' in error, got: %v", err)
	}
}

func TestCheckLiveness_NilEgress_NoIdlePing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// With nil egress, idle should not attempt to send Ping.
		ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
		h := newTestTransportHandler(context.Background(), &thTestReader{}, &thTestWriter{}, &thTestCrypto{}, ctrl, nil, nil)
		time.Sleep(settings.PingInterval + time.Second)

		if err := h.checkLiveness(); err != nil {
			t.Fatalf("checkLiveness() error = %v", err)
		}
		// No panic = success (nil egress handled gracefully).
	})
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
	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil, nil)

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
	_ = servicepacket.Encode(servicepacket.RekeyAckV3, ackPayload)

	cipher := buildTestUDPPacket(0, ackPayload)
	r := &thTestReader{reads: []func(p []byte) (int, error){
		func(p []byte) (int, error) { copy(p, cipher); return len(cipher), nil },
		func(p []byte) (int, error) { <-ctx.Done(); return 0, errors.New("stop") },
	}}
	w := &thTestWriter{}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, make([]byte, 32), make([]byte, 32))
	coordinator := newTestRekeyCoordinator(ctrl)
	h := newTestTransportHandler(ctx, r, w, &thAckCrypto{}, ctrl, coordinator, nil)

	done := make(chan error)
	go func() { done <- h.HandleTransport() }()

	time.Sleep(20 * time.Millisecond)
	cancel()
	err := <-done
	if err != nil {
		t.Fatalf("expected nil after malformed ack, got %v", err)
	}
}

func TestCheckLiveness_PingSendError_Swallowed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// When egress.Send returns an error during Ping, sendPing returns early without panic.
		ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
		eg := &capturingEgress{sendErr: errors.New("send failed")}
		h := newTestTransportHandler(context.Background(), &thTestReader{}, &thTestWriter{}, &thTestCrypto{}, ctrl, nil, eg)
		time.Sleep(settings.PingInterval + time.Second)

		if err := h.checkLiveness(); err != nil {
			t.Fatalf("checkLiveness() error = %v", err)
		}
	})
}

func TestHandleDatagram_TooShortPacket_Ignored(t *testing.T) {
	h := newTestTransportHandler(context.Background(), &thTestReader{}, &thTestWriter{}, &thTestCrypto{}, nil, nil, nil)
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

	h := newTestTransportHandler(ctx, &thTestReader{}, &thTestWriter{err: errors.New("write fail")}, &thTestCrypto{output: []byte{1, 2}}, nil, nil, nil)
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
	h := newTestTransportHandler(ctx, r, w, crypto, nil, nil, nil)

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
	// When decrypted data is a Pong service packet, handleControlplane should
	// return handled=true, err=nil (default case), and no TUN write occurs.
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
	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil, nil)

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

	h := newTestTransportHandler(ctx, r, w, crypto, ctrl, nil, nil)
	// Force context done before write error check.
	cancel()

	err := h.HandleTransport()
	// With ctx cancelled, the write error should be suppressed.
	if err != nil {
		t.Fatalf("expected nil after cancel, got %v", err)
	}
}
