package tcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"testing"
	"time"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/transport/fragment"
	transport "tungo/internal/transport/tcp"

	"golang.org/x/crypto/chacha20poly1305"

	"tungo/internal/config/settings"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/chacha20/rekey"
	tunnelrekey "tungo/internal/protocol/rekey"
)

type testRekeyController interface {
	ReadyForRekey() bool
	SendEpoch() uint16
	CurrentKeys() ([]byte, []byte)
	StartRekey([]byte, []byte) (uint16, error)
	ActivateSendEpoch(uint16)
	ObservePeerEpoch(uint16)
}

// fakeRekeyInitiator stands in for the Noise IKnoss+psk2 rekey initiator.
// msg1Size > 0 pads msg1 to that size, e.g. to a real ML-KEM msg1.
type fakeRekeyInitiator struct {
	startErr  error
	finishErr error
	msg1Size  int
}

func (f *fakeRekeyInitiator) StartRekeyV3([]byte) ([]byte, error) {
	if f.startErr != nil {
		return nil, f.startErr
	}
	msg1 := []byte("noise-msg1")
	for i := 0; len(msg1) < f.msg1Size; i++ {
		msg1 = append(msg1, byte(i))
	}
	return msg1, nil
}

func (f *fakeRekeyInitiator) FinishRekeyV3([]byte) ([]byte, []byte, error) {
	if f.finishErr != nil {
		return nil, nil, f.finishErr
	}
	return bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32), nil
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

// ---- Mocks (prefixed with TunHandler*) ----

type TunHandlerMockReader struct {
	seq []struct {
		data []byte
		err  error
	}
	i int
}

func (r *TunHandlerMockReader) Read(p []byte) (int, error) {
	if r.i >= len(r.seq) {
		return 0, io.EOF
	}
	rec := r.seq[r.i]
	r.i++
	n := copy(p, rec.data)
	return n, rec.err
}

type TunHandlerMockWriter struct {
	writes int
	err    error
}

func (w *TunHandlerMockWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.err != nil {
		return 0, w.err
	}
	return len(p), nil
}

type TunHandlerMockCrypto struct{ err error }

func (m *TunHandlerMockCrypto) Encrypt(b []byte) ([]byte, error) {
	return append([]byte(nil), b...), m.err
}
func (m *TunHandlerMockCrypto) Decrypt([]byte) ([]byte, uint16, error) { return nil, 0, nil }

// helper
func rdr(seq ...struct {
	data []byte
	err  error
}) *TunHandlerMockReader {
	return &TunHandlerMockReader{seq: seq}
}

// syncSender frames like the real sender, reserving the epoch prefix before
// encryption, but writes synchronously so tests can inspect w right away.
// It counts SendControl calls in controls.
type syncSender struct {
	w        io.Writer
	crypto   chacha20.Crypto
	controls int
}

func (s *syncSender) Send(plaintext []byte) error {
	frame, err := s.crypto.Encrypt(append(make([]byte, chacha20.TCPEpochPrefixSize), plaintext...))
	if err != nil {
		return err
	}
	_, err = s.w.Write(frame)
	return err
}

func (s *syncSender) SendControl(plaintext []byte, after func()) error {
	s.controls++
	if err := s.Send(plaintext); err != nil {
		return err
	}
	if after != nil {
		after()
	}
	return nil
}

func newSyncSender(w io.Writer, c chacha20.Crypto) *syncSender {
	return &syncSender{w: w, crypto: c}
}

// ---- Tests ----

func TestTunHandler_ContextDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // canceled before entering the loop

	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(ctx, rdr(), newSyncSender(io.Discard, &TunHandlerMockCrypto{}), newTestRekeyCoordinator(ctrl), nil, settings.DefaultEthernetMTU)
	if err := h.HandleTun(); err != nil {
		t.Fatalf("want nil, got %v", err)
	}
}

func TestTunHandler_EOF(t *testing.T) {
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(context.Background(),
		rdr(struct {
			data []byte
			err  error
		}{nil, io.EOF}),
		newSyncSender(io.Discard, &TunHandlerMockCrypto{}), newTestRekeyCoordinator(ctrl),

		nil, settings.DefaultEthernetMTU)

	if err := h.HandleTun(); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
}

func TestTunHandler_ReadError(t *testing.T) {
	readErr := errors.New("read fail")
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(context.Background(),
		rdr(struct {
			data []byte
			err  error
		}{nil, readErr}),
		newSyncSender(io.Discard, &TunHandlerMockCrypto{}), newTestRekeyCoordinator(ctrl),

		nil, settings.DefaultEthernetMTU)

	if err := h.HandleTun(); !errors.Is(err, readErr) {
		t.Fatalf("want read error, got %v", err)
	}
}

func TestTunHandler_EncryptError(t *testing.T) {
	encErr := errors.New("encrypt fail")
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{[]byte{1, 2, 3}, nil},
		),
		newSyncSender(io.Discard, &TunHandlerMockCrypto{err: encErr}), newTestRekeyCoordinator(ctrl),

		nil, settings.DefaultEthernetMTU)

	if err := h.HandleTun(); !errors.Is(err, encErr) {
		t.Fatalf("want encrypt error, got %v", err)
	}
}

func TestTunHandler_WriteError(t *testing.T) {
	wErr := errors.New("write fail")
	w := &TunHandlerMockWriter{err: wErr}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(context.Background(),
		rdr(struct {
			data []byte
			err  error
		}{[]byte{9, 9}, nil}),
		newSyncSender(w, &TunHandlerMockCrypto{}), newTestRekeyCoordinator(ctrl),

		nil, settings.DefaultEthernetMTU)

	if err := h.HandleTun(); !errors.Is(err, wErr) {
		t.Fatalf("want write error, got %v", err)
	}
	// writer should be called exactly once
	if w.writes != 1 {
		t.Fatalf("writes=%d, want 1", w.writes)
	}
}

func TestTunHandler_HappyPath_SinglePacket_ThenEOF(t *testing.T) {
	w := &TunHandlerMockWriter{}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{[]byte{0xAA, 0xBB}, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		newSyncSender(w, &TunHandlerMockCrypto{}), newTestRekeyCoordinator(ctrl),

		nil, settings.DefaultEthernetMTU)

	if err := h.HandleTun(); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
	if w.writes != 1 {
		t.Fatalf("writes=%d, want 1", w.writes)
	}
}

func TestTunHandler_ReadError_WhenContextCanceled_ReturnsNil(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // context already canceled before read

	readErr := errors.New("any read error")
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(
		ctx,
		rdr(struct {
			data []byte
			err  error
		}{nil, readErr}),
		newSyncSender(io.Discard, &TunHandlerMockCrypto{}), newTestRekeyCoordinator(ctrl),

		nil, settings.DefaultEthernetMTU)

	// When ctx is canceled, the read error path should return nil.
	if err := h.HandleTun(); err != nil {
		t.Fatalf("want nil, got %v", err)
	}
}

func TestTunHandler_RekeyInitSentAfterPayload(t *testing.T) {
	w := &TunHandlerMockWriter{}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, make([]byte, 32), make([]byte, 32))
	h := newTunHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{[]byte{0xAA, 0xBB}, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		newSyncSender(w, &TunHandlerMockCrypto{}), newDueTestRekeyCoordinator(ctrl),

		nil, settings.DefaultEthernetMTU)

	th := h

	if err := th.HandleTun(); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
	// At least 2 writes: one for data, one for rekeyInit control packet.
	if w.writes < 2 {
		t.Fatalf("expected at least 2 writes (data + rekeyInit), got %d", w.writes)
	}
}

func TestTunHandler_RekeyInitSendError_Continues(t *testing.T) {
	// When sending a rekey init through the sender fails, the handler should log and continue.
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, make([]byte, 32), make([]byte, 32))
	h := newTunHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{[]byte{0xAA}, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		newSyncSender(io.Discard, &TunHandlerMockCrypto{}), newDueTestRekeyCoordinator(ctrl),

		nil, settings.DefaultEthernetMTU)

	th := h

	// Replace the sender with one whose control sends fail.
	th.sender = &failingControlSender{err: errors.New("send fail")}

	if err := th.HandleTun(); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
}

// failingControlSender accepts data and fails every control send.
type failingControlSender struct {
	err error
}

func (e *failingControlSender) Send([]byte) error                { return nil }
func (e *failingControlSender) SendControl([]byte, func()) error { return e.err }

func TestTunHandler_RekeyInitPrepareError_Continues(t *testing.T) {
	// When MaybeBuildRekeyInit returns an error, the handler should log and continue (not exit).
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, make([]byte, 32), make([]byte, 32))
	mockW := &TunHandlerMockWriter{}
	h := newTunHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{[]byte{0xAA}, nil},
			struct {
				data []byte
				err  error
			}{[]byte{0xBB}, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		newSyncSender(mockW, &TunHandlerMockCrypto{}), newTestRekeyCoordinator(ctrl),

		nil, settings.DefaultEthernetMTU)

	th := h
	th.rekeyInit = tunnelrekey.NewClientRekeyCoordinator(
		ctrl,
		time.Millisecond,
		time.Now().Add(-2*time.Second),
		&fakeRekeyInitiator{startErr: errors.New("start rekey fail")},
	)

	if err := th.HandleTun(); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
	// Both data packets should still have been sent.
	if mockW.writes < 2 {
		t.Fatalf("expected at least 2 writes, got %d", mockW.writes)
	}
}

func TestTunHandler_ZeroLengthPayload_ThenEOF(t *testing.T) {
	w := &TunHandlerMockWriter{}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(
		context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{[]byte{}, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		newSyncSender(w, &TunHandlerMockCrypto{}), newTestRekeyCoordinator(ctrl),

		nil, settings.DefaultEthernetMTU)

	if err := h.HandleTun(); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
	// Writer should be called once even for zero-length payload (Encrypt returns empty slice).
	if w.writes != 1 {
		t.Fatalf("writes=%d, want 1", w.writes)
	}
}

func testIPv4Pkt(srcIP netip.Addr) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	src := srcIP.As4()
	copy(pkt[12:16], src[:])
	return pkt
}

// tunBlockingReader blocks until ctx is canceled, then returns an error.
type tunBlockingReader struct {
	ctx context.Context
}

func (r *tunBlockingReader) Read(_ []byte) (int, error) {
	<-r.ctx.Done()
	return 0, r.ctx.Err()
}

func TestTunHandler_ReadError_ContextCanceledDuringRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(ctx,
		&tunBlockingReader{ctx: ctx},
		newSyncSender(io.Discard, &TunHandlerMockCrypto{}), newTestRekeyCoordinator(ctrl),

		nil, settings.DefaultEthernetMTU)

	done := make(chan error, 1)
	go func() { done <- h.HandleTun() }()

	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("want nil (ctx canceled during TUN read), got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HandleTun to return")
	}
}

func TestTunHandler_SourceFilter_DropsNonVPN(t *testing.T) {
	vpnPacket := testIPv4Pkt(netip.MustParseAddr("10.0.0.2"))
	lanPacket := testIPv4Pkt(netip.MustParseAddr("192.168.64.5"))

	w := &TunHandlerMockWriter{}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	allowed := map[netip.Addr]struct{}{netip.MustParseAddr("10.0.0.2"): {}}

	h := newTunHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{lanPacket, nil},
			struct {
				data []byte
				err  error
			}{vpnPacket, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		newSyncSender(w, &TunHandlerMockCrypto{}), newTestRekeyCoordinator(ctrl),

		allowed, settings.DefaultEthernetMTU)

	if err := h.HandleTun(); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
	if w.writes != 1 {
		t.Fatalf("writes=%d, want 1 (LAN packet should be dropped)", w.writes)
	}
}

// tunReadSizeRecorder records the size of the buffer HandleTun reads into.
type tunReadSizeRecorder struct{ sizes []int }

func (r *tunReadSizeRecorder) Read(p []byte) (int, error) {
	r.sizes = append(r.sizes, len(p))
	return 0, io.EOF
}

// The TUN read buffer follows the configured MTU, not a fixed constant.
func TestTunHandler_ReadBufferFollowsMTU(t *testing.T) {
	for _, mtu := range []int{settings.DefaultMTU, settings.DefaultEthernetMTU, settings.MaximumMTU} {
		reader := &tunReadSizeRecorder{}
		ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
		h := newTunHandler(context.Background(), reader,
			newSyncSender(io.Discard, &TunHandlerMockCrypto{}), newTestRekeyCoordinator(ctrl), nil, mtu)

		if err := h.HandleTun(); err != io.EOF {
			t.Fatalf("mtu %d: want io.EOF, got %v", mtu, err)
		}
		if len(reader.sizes) != 1 || reader.sizes[0] != mtu {
			t.Fatalf("mtu %d: read buffer sizes = %v, want [%d]", mtu, reader.sizes, mtu)
		}
	}
}

// frameCapture records every frame the packet sender writes.
type frameCapture struct{ frames [][]byte }

func (w *frameCapture) Write(p []byte) (int, error) {
	w.frames = append(w.frames, bytes.Clone(p))
	return len(p), nil
}

// A real RekeyInitV3 is larger than one MTU: it goes out as Fragment service
// packets that each fit FrameBudget once encrypted and reassemble into the
// original service packet.
func TestTunHandler_SendsLargeRekeyInitAsFragments(t *testing.T) {
	const kemMsg1Size = 4736 // Noise IKnoss+psk2+mlkem msg1 with an empty payload
	for _, mtu := range []int{settings.MinimumIPv4MTU, settings.DefaultMTU, settings.MaximumMTU} {
		t.Run(fmt.Sprintf("mtu_%d", mtu), func(t *testing.T) {
			ctrl := rekey.NewStateMachine(dummyEpochManager{}, make([]byte, 32), make([]byte, 32))
			coordinator := tunnelrekey.NewClientRekeyCoordinator(
				ctrl, time.Hour, time.Now().Add(-time.Hour-time.Second), &fakeRekeyInitiator{msg1Size: kemMsg1Size},
			)
			w := &frameCapture{}
			sender := newSyncSender(w, &TunHandlerMockCrypto{})
			h := newTunHandler(context.Background(),
				rdr(
					struct {
						data []byte
						err  error
					}{[]byte{0x45}, nil},
					struct {
						data []byte
						err  error
					}{nil, io.EOF},
				),
				sender, coordinator, nil, mtu)

			if err := h.HandleTun(); err != io.EOF {
				t.Fatalf("want io.EOF, got %v", err)
			}
			// frames[0] is the data packet; the rest carry the rekey init,
			// which must bypass the droppable data queue.
			rekeyFrames := w.frames[1:]
			if sender.controls != len(rekeyFrames) {
				t.Fatalf("control sends = %d, want one per rekey frame (%d)", sender.controls, len(rekeyFrames))
			}
			var assembler fragment.Assembler
			var assembled []byte
			for i, frame := range rekeyFrames {
				// The mock crypto keeps the epoch prefix and leaves out the tag.
				if size := len(frame) + chacha20poly1305.Overhead; size > transport.FrameBudget(mtu) {
					t.Fatalf("frame %d is %d bytes once encrypted, exceeds %d", i, size, transport.FrameBudget(mtu))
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
					assembled = msg
				}
			}
			if kind, _, ok := servicepacket.Parse(assembled); !ok || kind != servicepacket.RekeyInitV3 {
				t.Fatalf("assembled kind=%v ok=%v, want RekeyInitV3", kind, ok)
			}
			if got := len(assembled) - servicepacket.HeaderLen; got != kemMsg1Size {
				t.Fatalf("assembled msg1 is %d bytes, want %d", got, kemMsg1Size)
			}
		})
	}
}

// recordingSender keeps a copy of every data packet handed to Send. The
// first failFirst sends report a full queue.
type recordingSender struct {
	packets   [][]byte
	failFirst int
}

func (s *recordingSender) Send(plaintext []byte) error {
	if s.failFirst > 0 {
		s.failFirst--
		return transport.ErrSendQueueFull
	}
	s.packets = append(s.packets, bytes.Clone(plaintext))
	return nil
}

func (s *recordingSender) SendControl([]byte, func()) error { return nil }

// The sender reserves the epoch prefix itself: the TUN handler must hand it
// the bare packet, or the server receives two prefixes.
func TestTunHandler_SendsBarePacket(t *testing.T) {
	packet := []byte{0x45, 0x01, 0x02, 0x03}
	sender := &recordingSender{}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{packet, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		sender, newTestRekeyCoordinator(ctrl), nil, settings.DefaultEthernetMTU)

	if err := h.HandleTun(); err != io.EOF {
		t.Fatalf("want io.EOF, got %v", err)
	}
	if len(sender.packets) != 1 || !bytes.Equal(sender.packets[0], packet) {
		t.Fatalf("sent %x, want exactly the TUN packet %x", sender.packets, packet)
	}
}

// A full send queue is backpressure, not a dead connection: the packet is
// dropped and the handler keeps reading.
func TestTunHandler_FullSendQueueDropsPacket(t *testing.T) {
	dropped := []byte{0x45, 0xAA}
	next := []byte{0x45, 0xBB}
	sender := &recordingSender{failFirst: 1}
	ctrl := rekey.NewStateMachine(dummyEpochManager{}, []byte("c2s"), []byte("s2c"))
	h := newTunHandler(context.Background(),
		rdr(
			struct {
				data []byte
				err  error
			}{dropped, nil},
			struct {
				data []byte
				err  error
			}{next, nil},
			struct {
				data []byte
				err  error
			}{nil, io.EOF},
		),
		sender, newTestRekeyCoordinator(ctrl), nil, settings.DefaultEthernetMTU)

	if err := h.HandleTun(); err != io.EOF {
		t.Fatalf("want io.EOF after a dropped packet, got %v", err)
	}
	if len(sender.packets) != 1 || !bytes.Equal(sender.packets[0], next) {
		t.Fatalf("sent %x, want only the packet after the drop %x", sender.packets, next)
	}
}
