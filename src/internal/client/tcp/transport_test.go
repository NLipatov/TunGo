package tcp

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
	"tungo/internal/client/control"
	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	tunnelrekey "tungo/internal/protocol/rekey"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/transport/fragment"

	"golang.org/x/crypto/chacha20poly1305"
)

const testRekeyPacketLen = 3 + 32

/* --- Mocks (prefixed with the struct under test: TransportHandler*) --- */

type TransportHandlerMockWriter struct {
	writes int
	err    error
}

func (w *TransportHandlerMockWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.err != nil {
		return 0, w.err
	}
	return len(p), nil
}

type TransportHandlerMockCrypto struct {
	decOut []byte
	decErr error
}

func (m *TransportHandlerMockCrypto) Encrypt(b []byte) ([]byte, error) { return b, nil }
func (m *TransportHandlerMockCrypto) Decrypt(_ []byte) ([]byte, uint16, error) {
	return m.decOut, 0, m.decErr
}

type TransportHandlerMockRekeyAck struct {
	calls int
}

func (m *TransportHandlerMockRekeyAck) HandleRekeyAck(uint16, []byte) (bool, error) {
	m.calls++
	return true, nil
}

type testEpochObserver interface {
	ObservePeerEpoch(uint16)
}

type testRekeyAckHandler interface {
	HandleRekeyAck(uint16, []byte) (bool, error)
}

type testTransportRekey struct {
	epoch testEpochObserver
	ack   testRekeyAckHandler
}

func (r testTransportRekey) ObservePeerEpoch(epoch uint16) {
	if r.epoch != nil {
		r.epoch.ObservePeerEpoch(epoch)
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
	egress sender,
	rekey rekeySession,
	mtu int,
) *transportHandler {
	return newTransportHandler(ctx, reader, writer, crypto, egress, rekey, control.NewHandler(&fragment.Assembler{}, rekey), mtu, &activityCounter{})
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
	epoch testEpochObserver,
	ack testRekeyAckHandler,
	egress sender,
) *transportHandler {
	if egress == nil {
		egress = discardEgress{}
	}
	// The rekey session is a required dependency; the fake ignores whatever a test leaves unset.
	return newTestTransportHandlerWith(ctx, reader, writer, crypto, egress, testTransportRekey{epoch: epoch, ack: ack}, settings.DefaultEthernetMTU)
}

// discardEgress is a sender for tests that do not inspect outgoing packets.
type discardEgress struct{}

func (discardEgress) Send([]byte) error { return nil }

type dummyEpochManager struct {
	epoch uint16
	err   error
}

func (d dummyEpochManager) StageEpoch(_, _ []byte) (uint16, error) { return d.epoch, d.err }
func (dummyEpochManager) PromoteSendEpoch(uint16)                  {}
func (dummyEpochManager) RetirePreviousEpoch() bool                { return true }

/* --- Tests --- */

func TestTransportHandler_ContextDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(ctx, rdr(), io.Discard, &TransportHandlerMockCrypto{}, ctrl, nil, nil)
	if err := h.HandleTransport(); err != nil {
		t.Fatalf("want nil, got %v", err)
	}
}

func TestTransportHandler_ReadError(t *testing.T) {
	readErr := errors.New("read fail")
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(context.Background(),
		rdr(struct {
			data []byte
			err  error
		}{nil, readErr}),
		io.Discard,
		&TransportHandlerMockCrypto{}, ctrl, nil, nil)

	if err := h.HandleTransport(); !errors.Is(err, readErr) {
		t.Fatalf("want read error, got %v", err)
	}
}

func TestTransportHandler_ReadErrorAfterCancel_ReturnsNil(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(ctx,
		rdr(struct {
			data []byte
			err  error
		}{nil, errors.New("any")}),
		io.Discard,
		&TransportHandlerMockCrypto{}, ctrl, nil, nil)

	if err := h.HandleTransport(); err != nil {
		t.Fatalf("want nil when ctx canceled, got %v", err)
	}
}

func TestTransportHandler_InvalidTooShort_ThenEOF(t *testing.T) {
	short := make([]byte, chacha20poly1305.Overhead-1) // triggers "invalid length"
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{short, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		io.Discard,
		&TransportHandlerMockCrypto{}, ctrl, nil, nil)

	if err := h.HandleTransport(); err != io.EOF {
		t.Fatalf("want io.EOF after invalid short frame, got %v", err)
	}
}

func TestTransportHandler_DecryptError(t *testing.T) {
	cipher := make([]byte, chacha20poly1305.Overhead+8)
	decErr := errors.New("decrypt fail")
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(context.Background(),
		rdr(struct {
			data []byte
			err  error
		}{cipher, nil}),
		io.Discard,
		&TransportHandlerMockCrypto{decErr: decErr}, ctrl, nil, nil)

	if err := h.HandleTransport(); !errors.Is(err, decErr) {
		t.Fatalf("want decrypt error, got %v", err)
	}
}

func TestTransportHandler_WriteError(t *testing.T) {
	cipher := make([]byte, chacha20poly1305.Overhead+4)
	wErr := errors.New("write fail")
	w := &TransportHandlerMockWriter{err: wErr}
	plain := []byte{1, 2, 3, 4}

	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(context.Background(),
		rdr(struct {
			data []byte
			err  error
		}{cipher, nil}),
		w,
		&TransportHandlerMockCrypto{decOut: plain}, ctrl, nil, nil)

	if err := h.HandleTransport(); !errors.Is(err, wErr) {
		t.Fatalf("want write error, got %v", err)
	}
	if w.writes != 1 {
		t.Fatalf("writes=%d, want 1", w.writes)
	}
}

func TestTransportHandler_Happy_ThenEOF(t *testing.T) {
	cipher := make([]byte, chacha20poly1305.Overhead+6)
	w := &TransportHandlerMockWriter{}
	plain := []byte{9, 9, 9, 9, 9, 9}

	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{cipher, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		w,
		&TransportHandlerMockCrypto{decOut: plain}, ctrl, nil, nil)

	if err := h.HandleTransport(); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
	if w.writes != 1 {
		t.Fatalf("writes=%d, want 1", w.writes)
	}
}

func testServicePacket(kind servicepacket.HeaderType) []byte {
	packet := make([]byte, testRekeyPacketLen)
	_, _ = servicepacket.Put(packet, kind, nil)
	return packet
}

// Service frames are consumed by the control plane and never reach TUN; only
// RekeyAckV3 is applied. A regular IP packet is the control case.
func TestTransportHandler_ServiceFramesNeverReachTUN(t *testing.T) {
	ipv4 := make([]byte, 20)
	ipv4[0] = 0x45

	for _, tc := range []struct {
		name      string
		payload   []byte
		ackCalls  int
		tunWrites int
	}{
		{"v3 ack is applied", testServicePacket(servicepacket.RekeyAckV3), 1, 0},
		{"legacy v1 ack is dropped", testServicePacket(servicepacket.RekeyAck), 0, 0},
		{"legacy v2 ack is dropped", testServicePacket(servicepacket.RekeyAckV2), 0, 0},
		{"pong is dropped", testServicePacket(servicepacket.Pong), 0, 0},
		{"unknown service type is dropped", testServicePacket(servicepacket.HeaderType(0xEE)), 0, 0},
		{"ip packet goes to TUN", ipv4, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cipher := make([]byte, chacha20poly1305.Overhead+len(tc.payload))
			ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
			rekeyAck := &TransportHandlerMockRekeyAck{}
			tun := &TransportHandlerMockWriter{}
			h := newTestTransportHandler(context.Background(),
				rdr(
					struct {
						data []byte
						err  error
					}{cipher, nil},
					struct {
						data []byte
						err  error
					}{nil, io.EOF},
				),
				tun,
				&TransportHandlerMockCrypto{decOut: tc.payload}, ctrl, rekeyAck, nil)

			if err := h.HandleTransport(); err != io.EOF {
				t.Fatalf("want io.EOF, got %v", err)
			}
			if rekeyAck.calls != tc.ackCalls {
				t.Fatalf("rekey ack calls=%d, want %d", rekeyAck.calls, tc.ackCalls)
			}
			if tun.writes != tc.tunWrites {
				t.Fatalf("TUN writes=%d, want %d", tun.writes, tc.tunWrites)
			}
		})
	}
}

func TestTransportHandler_RekeyAck_NilHandler(t *testing.T) {
	ackPayload := make([]byte, testRekeyPacketLen)
	_, _ = servicepacket.Put(ackPayload, servicepacket.RekeyAckV3, nil)

	cipher := make([]byte, chacha20poly1305.Overhead+len(ackPayload))

	h := newTestTransportHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{cipher, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		io.Discard,
		&TransportHandlerMockCrypto{decOut: ackPayload}, nil, nil,

		nil)

	// With no ACK handler, the control packet is consumed and processing continues.
	if err := h.HandleTransport(); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
}

func TestTransportHandler_TCPDecryptErrorAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	decErr := errors.New("decrypt fail")
	cipher := make([]byte, chacha20poly1305.Overhead+8)
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(ctx,
		rdr(struct {
			data []byte
			err  error
		}{cipher, nil}),
		io.Discard,
		&TransportHandlerMockCrypto{decErr: decErr}, ctrl, nil, nil)

	// ctx already canceled -> decrypt error is suppressed, returns nil.
	if err := h.HandleTransport(); err != nil {
		t.Fatalf("want nil when ctx canceled, got %v", err)
	}
}

func TestTransportHandler_EpochExhausted_ReturnsError(t *testing.T) {
	epochPayload := make([]byte, 3)
	_, _ = servicepacket.Put(epochPayload, servicepacket.EpochExhausted, nil)

	cipher := make([]byte, chacha20poly1305.Overhead+len(epochPayload))

	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(context.Background(),
		rdr(struct {
			data []byte
			err  error
		}{cipher, nil}),
		io.Discard,
		&TransportHandlerMockCrypto{decOut: epochPayload}, ctrl, nil, nil)

	err := h.HandleTransport()
	if !errors.Is(err, chacha20.ErrEpochExhausted) {
		t.Fatalf("want ErrEpochExhausted, got %v", err)
	}
}

func TestTransportHandler_HandleRekeyAck_EpochExhausted(t *testing.T) {
	ackPayload := make([]byte, servicepacket.HeaderLen+len("noise-msg2"))
	_, _ = servicepacket.Put(ackPayload, servicepacket.RekeyAckV3, []byte("noise-msg2"))

	cipher := make([]byte, chacha20poly1305.Overhead+len(ackPayload))

	ctrl := rekey.NewStateMachine(dummyEpochManager{err: chacha20.ErrEpochExhausted}, []byte("c2s"), []byte("s2c"))
	coordinator := newDueTestRekeyCoordinator(ctrl)
	if _, ok, buildErr := coordinator.MaybeBuildRekeyInit(
		time.Now(), make([]byte, testRekeyPacketLen),
	); buildErr != nil || !ok {
		t.Fatalf("seed pending rekey: ok=%v err=%v", ok, buildErr)
	}

	h := newTestTransportHandler(context.Background(),
		rdr(struct {
			data []byte
			err  error
		}{cipher, nil}),
		io.Discard,
		&TransportHandlerMockCrypto{decOut: ackPayload}, ctrl, coordinator,

		nil)

	// Applying the ack hits epoch exhaustion: the error ends the session as is.
	err := h.HandleTransport()
	if !errors.Is(err, chacha20.ErrEpochExhausted) {
		t.Fatalf("want ErrEpochExhausted on epoch exhaustion, got %v", err)
	}
}

func newActivityTestTransportHandler(reader io.Reader, crypto chacha20.Crypto, activity activityTracker) *transportHandler {
	rekey := testTransportRekey{}
	return newTransportHandler(
		context.Background(), reader, io.Discard, crypto, discardEgress{}, rekey,
		control.NewHandler(&fragment.Assembler{}, rekey), settings.DefaultEthernetMTU, activity,
	)
}

// Keepalive relies on activity meaning "the peer sent an authenticated
// frame": a frame the transport drops must not keep a dead session alive.
func TestTransportHandler_MarksActivityOnlyForAuthenticatedFrames(t *testing.T) {
	valid := make([]byte, chacha20.TCPOverhead+1)
	truncated := make([]byte, chacha20.TCPOverhead-1)
	activity := &activityCounter{}
	h := newActivityTestTransportHandler(
		rdr(
			struct {
				data []byte
				err  error
			}{valid, nil},
			struct {
				data []byte
				err  error
			}{truncated, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		&TransportHandlerMockCrypto{decOut: []byte{0x45}},
		activity,
	)

	if err := h.HandleTransport(); err != io.EOF {
		t.Fatalf("HandleTransport() error = %v, want io.EOF", err)
	}
	if got := activity.count(); got != 1 {
		t.Fatalf("marked activity %d times, want once for the single authenticated frame", got)
	}
}

func TestTransportHandler_DecryptErrorDoesNotMarkActivity(t *testing.T) {
	decryptErr := errors.New("authentication failed")
	activity := &activityCounter{}
	h := newActivityTestTransportHandler(
		rdr(struct {
			data []byte
			err  error
		}{make([]byte, chacha20.TCPOverhead+1), nil}),
		&TransportHandlerMockCrypto{decErr: decryptErr},
		activity,
	)

	if err := h.HandleTransport(); !errors.Is(err, decryptErr) {
		t.Fatalf("HandleTransport() error = %v, want the decrypt error", err)
	}
	if got := activity.count(); got != 0 {
		t.Fatalf("marked activity %d times for an unauthenticated frame, want none", got)
	}
}

// A failed ack means client and server epochs diverged: the server already
// staged the epoch, the client cannot install it. The transport ends the
// session and the client reconnects with a fresh handshake.
func TestTransportHandler_FailedRekeyFinishEndsSession(t *testing.T) {
	finishErr := errors.New("finish rekey failed")
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, make([]byte, 32), make([]byte, 32))
	coordinator := tunnelrekey.NewClientRekeyCoordinator(
		ctrl, time.Millisecond, time.Now().Add(-time.Second), &fakeRekeyInitiator{finishErr: finishErr},
	)
	if _, ok, err := coordinator.MaybeBuildRekeyInit(time.Now(), make([]byte, testRekeyPacketLen)); err != nil || !ok {
		t.Fatalf("seed pending rekey: ok=%v err=%v", ok, err)
	}

	ack := testServicePacket(servicepacket.RekeyAckV3)
	cipher := make([]byte, chacha20poly1305.Overhead+len(ack))
	tun := &TransportHandlerMockWriter{}
	h := newTestTransportHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{cipher, nil},
			struct {
				data []byte
				err  error
			}{cipher, nil},
		),
		tun,
		&TransportHandlerMockCrypto{decOut: ack}, ctrl, coordinator, nil)

	if err := h.HandleTransport(); !errors.Is(err, finishErr) {
		t.Fatalf("want the failed finish to end the session, got %v", err)
	}
	if tun.writes != 0 {
		t.Fatalf("failed ack must not reach TUN, got %d writes", tun.writes)
	}
}

func TestTransportHandler_InvalidTooLong_ThenEOF(t *testing.T) {
	long := make([]byte, settings.DefaultEthernetMTU+chacha20.TCPOverhead+1)
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{long, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		io.Discard,
		&TransportHandlerMockCrypto{}, ctrl, nil, nil)

	if err := h.HandleTransport(); err != io.EOF {
		t.Fatalf("want io.EOF after invalid long frame, got %v", err)
	}
}

// blockingReader blocks until ctx is canceled, then returns an error.
// This simulates a real TCP read that's interrupted by context cancellation.
type blockingReader struct {
	ctx context.Context
}

func (r *blockingReader) Read(_ []byte) (int, error) {
	<-r.ctx.Done()
	return 0, r.ctx.Err()
}

func TestTransportHandler_ReadError_ContextCanceledDuringRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(ctx,
		&blockingReader{ctx: ctx},
		io.Discard,
		&TransportHandlerMockCrypto{}, ctrl, nil, nil)

	done := make(chan error, 1)
	go func() { done <- h.HandleTransport() }()

	// Give goroutine time to enter Read, then cancel
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("want nil (ctx canceled during read), got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HandleTransport to return")
	}
}

func TestTransportHandler_Pong_Consumed(t *testing.T) {
	pongPayload := make([]byte, 3)
	_, _ = servicepacket.Put(pongPayload, servicepacket.Pong, nil)

	cipher := make([]byte, chacha20poly1305.Overhead+len(pongPayload))

	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTestTransportHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{cipher, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		io.Discard,
		&TransportHandlerMockCrypto{decOut: pongPayload}, ctrl, nil, nil)

	// Pong is consumed silently; handler continues to next read which is EOF.
	if err := h.HandleTransport(); err != io.EOF {
		t.Fatalf("want io.EOF after Pong, got %v", err)
	}
}

// transportDecryptRecorder records the frame sizes passed to Decrypt.
type transportDecryptRecorder struct {
	TransportHandlerMockCrypto
	sizes []int
}

func (m *transportDecryptRecorder) Decrypt(frame []byte) ([]byte, uint16, error) {
	m.sizes = append(m.sizes, len(frame))
	return m.TransportHandlerMockCrypto.Decrypt(frame)
}

// A full-size frame for the configured MTU reaches Decrypt whole: the read
// buffer follows the MTU instead of a fixed constant.
func TestTransportHandler_FullSizeFrameFollowsMTU(t *testing.T) {
	const mtu = settings.MaximumMTU
	frame := make([]byte, mtu+chacha20.TCPOverhead)
	crypto := &transportDecryptRecorder{TransportHandlerMockCrypto: TransportHandlerMockCrypto{decOut: []byte{9}}}
	h := newTestTransportHandlerWith(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{frame, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		&TransportHandlerMockWriter{}, crypto, discardEgress{}, testTransportRekey{}, mtu)

	if err := h.HandleTransport(); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
	if len(crypto.sizes) != 1 || crypto.sizes[0] != len(frame) {
		t.Fatalf("decrypted frame sizes = %v, want [%d]", crypto.sizes, len(frame))
	}
}
