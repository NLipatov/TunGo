package rekey

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"tungo/internal/protocol/chacha20/rekey"
	"tungo/internal/protocol/servicepacket"
)

type initTestEpochManager struct {
	nextEpoch uint16
}

func (r *initTestEpochManager) StageEpoch(_, _ []byte) (uint16, error) {
	r.nextEpoch++
	return r.nextEpoch, nil
}
func (r *initTestEpochManager) PromoteSendEpoch(uint16)   {}
func (r *initTestEpochManager) RetirePreviousEpoch() bool { return true }

// failingEpochManager always returns an error from StageEpoch.
type failingEpochManager struct{}

func (*failingEpochManager) StageEpoch(_, _ []byte) (uint16, error) {
	return 0, errors.New("rekey-fail")
}
func (*failingEpochManager) PromoteSendEpoch(uint16)   {}
func (*failingEpochManager) RetirePreviousEpoch() bool { return true }

// fakeV3Initiator stands in for the Noise IKhfs initiator. Every StartRekeyV3
// returns a distinct msg1, so a restarted handshake is visible to the test.
type fakeV3Initiator struct {
	startErr  error
	finishErr error

	starts     int
	prologues  [][]byte
	finishMsgs [][]byte
}

var (
	fakeV3C2S = bytes.Repeat([]byte{3}, 32)
	fakeV3S2C = bytes.Repeat([]byte{4}, 32)
)

func (f *fakeV3Initiator) StartRekeyV3(prologue []byte) ([]byte, error) {
	f.prologues = append(f.prologues, append([]byte(nil), prologue...))
	if f.startErr != nil {
		return nil, f.startErr
	}
	f.starts++
	return []byte(fmt.Sprintf("noise-msg1-%d", f.starts)), nil
}

func (f *fakeV3Initiator) FinishRekeyV3(msg2 []byte) ([]byte, []byte, error) {
	f.finishMsgs = append(f.finishMsgs, append([]byte(nil), msg2...))
	if f.finishErr != nil {
		return nil, nil, f.finishErr
	}
	return append([]byte(nil), fakeV3C2S...), append([]byte(nil), fakeV3S2C...), nil
}

func newDueClientCoordinator(
	t *testing.T,
	manager rekey.EpochManager,
	initiator *fakeV3Initiator,
) (*ClientRekeyCoordinator, *rekey.StateMachine, time.Time) {
	t.Helper()
	fsm := rekey.NewStateMachine(manager, make([]byte, 32), make([]byte, 32))
	now := time.Now()
	return NewClientRekeyCoordinator(fsm, time.Millisecond, now, initiator), fsm, now
}

func buildV3Ack(t *testing.T, body string) []byte {
	t.Helper()
	packet := append(make([]byte, serviceHeaderLen), body...)
	if err := servicepacket.Encode(servicepacket.RekeyAckV3, packet); err != nil {
		t.Fatal(err)
	}
	return packet
}

func TestMaybeBuildRekeyInit_NilController(t *testing.T) {
	initiator := &fakeV3Initiator{}
	s := NewClientRekeyCoordinator(nil, time.Second, time.Now().Add(-time.Hour), initiator)
	_, ok, err := s.MaybeBuildRekeyInit(time.Now(), make([]byte, 64))
	if err != nil || ok {
		t.Fatalf("expected ok=false with nil controller, got ok=%v err=%v", ok, err)
	}
	if initiator.starts != 0 {
		t.Fatalf("StartRekeyV3 calls=%d, want 0", initiator.starts)
	}
}

func TestMaybeBuildRekeyInit_BeforeRotateAt(t *testing.T) {
	fsm := rekey.NewStateMachine(&initTestEpochManager{}, []byte("c2s"), []byte("s2c"))
	now := time.Now()
	s := NewClientRekeyCoordinator(fsm, 10*time.Second, now, &fakeV3Initiator{})

	_, ok, err := s.MaybeBuildRekeyInit(now.Add(5*time.Second), make([]byte, 64))
	if err != nil || ok {
		t.Fatalf("expected ok=false before rotateAt, got ok=%v err=%v", ok, err)
	}
}

func TestMaybeBuildRekeyInit_NotReady(t *testing.T) {
	initiator := &fakeV3Initiator{}
	s, fsm, now := newDueClientCoordinator(t, &initTestEpochManager{}, initiator)

	// Make the FSM unavailable for another rekey.
	_, _ = fsm.StartRekey(make([]byte, 32), make([]byte, 32))

	_, ok, err := s.MaybeBuildRekeyInit(now.Add(time.Second), make([]byte, 64))
	if err != nil || ok {
		t.Fatalf("expected ok=false when FSM is not ready, got ok=%v err=%v", ok, err)
	}
	if initiator.starts != 0 {
		t.Fatalf("StartRekeyV3 calls=%d, want 0", initiator.starts)
	}
}

func TestMaybeBuildRekeyInit_ShortDst(t *testing.T) {
	s, _, now := newDueClientCoordinator(t, &initTestEpochManager{}, &fakeV3Initiator{})

	_, ok, err := s.MaybeBuildRekeyInit(now.Add(time.Second), make([]byte, 10))
	if !errors.Is(err, io.ErrShortBuffer) || ok {
		t.Fatalf("expected io.ErrShortBuffer for short dst, got ok=%v err=%v", ok, err)
	}
}

func TestMaybeBuildRekeyInit_Success(t *testing.T) {
	initiator := &fakeV3Initiator{}
	s, fsm, now := newDueClientCoordinator(t, &initTestEpochManager{}, initiator)

	dst := make([]byte, 64)
	payload, ok, err := s.MaybeBuildRekeyInit(now.Add(time.Second), dst)
	if err != nil || !ok {
		t.Fatalf("expected ok=true, got ok=%v err=%v", ok, err)
	}
	if kind, parsed := servicepacket.Parse(payload); !parsed || kind != servicepacket.RekeyInitV3 {
		t.Fatalf("unexpected init type: kind=%v parsed=%v", kind, parsed)
	}
	if got := string(payload[serviceHeaderLen:]); got != "noise-msg1-1" {
		t.Fatalf("init body=%q, want the bare msg1", got)
	}
	wantPrologue := rekeyPrologue(fsm, "tungo-rekey-v3")
	if len(initiator.prologues) != 1 || !bytes.Equal(initiator.prologues[0], wantPrologue[:]) {
		t.Fatal("StartRekeyV3 did not receive the session-bound V3 prologue")
	}
}

func TestMaybeBuildRekeyInit_SchedulesNextAttempt(t *testing.T) {
	fsm := rekey.NewStateMachine(&initTestEpochManager{}, make([]byte, 32), make([]byte, 32))
	now := time.Now()
	interval := 5 * time.Second
	s := NewClientRekeyCoordinator(fsm, interval, now, &fakeV3Initiator{})

	callTime := now.Add(10 * time.Second)
	dst := make([]byte, 64)
	if _, ok, err := s.MaybeBuildRekeyInit(callTime, dst); err != nil || !ok {
		t.Fatalf("first attempt: ok=%v err=%v", ok, err)
	}
	if _, ok, err := s.MaybeBuildRekeyInit(callTime.Add(interval-time.Nanosecond), dst); err != nil || ok {
		t.Fatalf("before next attempt: ok=%v err=%v", ok, err)
	}
	if _, ok, err := s.MaybeBuildRekeyInit(callTime.Add(interval), dst); err != nil || !ok {
		t.Fatalf("next attempt: ok=%v err=%v", ok, err)
	}
}

// A lost ack must not restart the handshake: the server answers only a
// byte-identical retry while its transaction is open.
func TestMaybeBuildRekeyInit_RetransmitsPendingInit(t *testing.T) {
	initiator := &fakeV3Initiator{}
	s, _, now := newDueClientCoordinator(t, &initTestEpochManager{}, initiator)

	first, ok, err := s.MaybeBuildRekeyInit(now.Add(time.Second), make([]byte, 64))
	if err != nil || !ok {
		t.Fatalf("first call: ok=%v err=%v", ok, err)
	}
	first = append([]byte(nil), first...)
	second, ok, err := s.MaybeBuildRekeyInit(now.Add(2*time.Second), make([]byte, 64))
	if err != nil || !ok {
		t.Fatalf("second call: ok=%v err=%v", ok, err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("retry differs: %q vs %q", first, second)
	}
	if initiator.starts != 1 {
		t.Fatalf("StartRekeyV3 calls=%d, want 1", initiator.starts)
	}
}

func TestMaybeBuildRekeyInit_StartErrorRetriesNextAttempt(t *testing.T) {
	startErr := errors.New("start failed")
	initiator := &fakeV3Initiator{startErr: startErr}
	s, _, now := newDueClientCoordinator(t, &initTestEpochManager{}, initiator)

	if _, ok, err := s.MaybeBuildRekeyInit(now.Add(time.Second), make([]byte, 64)); !errors.Is(err, startErr) || ok {
		t.Fatalf("expected start error, got ok=%v err=%v", ok, err)
	}
	initiator.startErr = nil
	if _, ok, err := s.MaybeBuildRekeyInit(now.Add(2*time.Second), make([]byte, 64)); err != nil || !ok {
		t.Fatalf("retry after start error: ok=%v err=%v", ok, err)
	}
	if initiator.starts != 1 {
		t.Fatalf("successful StartRekeyV3 calls=%d, want 1", initiator.starts)
	}
}

func TestClientRekeyCoordinator_HandleRekeyAck_Success(t *testing.T) {
	initiator := &fakeV3Initiator{}
	s, fsm, now := newDueClientCoordinator(t, &initTestEpochManager{}, initiator)
	if _, ok, err := s.MaybeBuildRekeyInit(now.Add(time.Second), make([]byte, 64)); err != nil || !ok {
		t.Fatalf("seed init: ok=%v err=%v", ok, err)
	}

	ok, err := s.HandleRekeyAck(0, buildV3Ack(t, "noise-msg2"))
	if err != nil || !ok {
		t.Fatalf("expected ok=true, got ok=%v err=%v", ok, err)
	}
	if len(initiator.finishMsgs) != 1 || string(initiator.finishMsgs[0]) != "noise-msg2" {
		t.Fatalf("FinishRekeyV3 got %q, want the msg2 without service header", initiator.finishMsgs)
	}
	if got := fsm.SendEpoch(); got != 1 {
		t.Fatalf("send epoch=%d, want 1", got)
	}
	c2s, s2c := fsm.CurrentKeys()
	if !bytes.Equal(c2s, fakeV3C2S) || !bytes.Equal(s2c, fakeV3S2C) {
		t.Fatal("ack did not install the rekeyed traffic keys")
	}

	// The transaction is closed: the next due attempt starts a new handshake.
	fsm.ObservePeerEpoch(1)
	if _, ok, err := s.MaybeBuildRekeyInit(now.Add(2*time.Second), make([]byte, 64)); err != nil || !ok {
		t.Fatalf("next init: ok=%v err=%v", ok, err)
	}
	if initiator.starts != 2 {
		t.Fatalf("StartRekeyV3 calls=%d, want 2", initiator.starts)
	}
}

func TestClientRekeyCoordinator_HandleRekeyAck_WithoutPendingInitIgnored(t *testing.T) {
	initiator := &fakeV3Initiator{}
	s, fsm, _ := newDueClientCoordinator(t, &initTestEpochManager{}, initiator)

	ok, err := s.HandleRekeyAck(0, buildV3Ack(t, "noise-msg2"))
	if err != nil || ok {
		t.Fatalf("expected stale ack to be ignored, got ok=%v err=%v", ok, err)
	}
	if len(initiator.finishMsgs) != 0 {
		t.Fatal("ack without a pending init reached FinishRekeyV3")
	}
	if got := fsm.SendEpoch(); got != 0 {
		t.Fatalf("send epoch=%d, want 0", got)
	}
}

func TestClientRekeyCoordinator_HandleRekeyAck_WrongCarrierEpochIgnored(t *testing.T) {
	initiator := &fakeV3Initiator{}
	s, _, now := newDueClientCoordinator(t, &initTestEpochManager{}, initiator)
	if _, ok, err := s.MaybeBuildRekeyInit(now.Add(time.Second), make([]byte, 64)); err != nil || !ok {
		t.Fatalf("seed init: ok=%v err=%v", ok, err)
	}

	if ok, err := s.HandleRekeyAck(7, buildV3Ack(t, "noise-msg2")); err != nil || ok {
		t.Fatalf("expected ack from another epoch to be ignored, got ok=%v err=%v", ok, err)
	}
	if len(initiator.finishMsgs) != 0 {
		t.Fatal("ack from another epoch reached FinishRekeyV3")
	}
	// The in-flight transaction survives and completes on the right ack.
	if ok, err := s.HandleRekeyAck(0, buildV3Ack(t, "noise-msg2")); err != nil || !ok {
		t.Fatalf("matching ack: ok=%v err=%v", ok, err)
	}
}

// A duplicate ack of a finished transaction arrives while the next one is in
// flight; it carries the old epoch and must not reach the new handshake state.
func TestClientRekeyCoordinator_RejectsStaleAckAcrossTransactions(t *testing.T) {
	initiator := &fakeV3Initiator{}
	s, fsm, now := newDueClientCoordinator(t, &initTestEpochManager{}, initiator)

	if _, ok, err := s.MaybeBuildRekeyInit(now.Add(time.Second), make([]byte, 64)); err != nil || !ok {
		t.Fatalf("first init: ok=%v err=%v", ok, err)
	}
	firstAck := buildV3Ack(t, "first-msg2")
	if ok, err := s.HandleRekeyAck(0, firstAck); err != nil || !ok {
		t.Fatalf("first ack: ok=%v err=%v", ok, err)
	}
	fsm.ObservePeerEpoch(1)

	if _, ok, err := s.MaybeBuildRekeyInit(now.Add(2*time.Second), make([]byte, 64)); err != nil || !ok {
		t.Fatalf("second init: ok=%v err=%v", ok, err)
	}
	if ok, err := s.HandleRekeyAck(0, firstAck); err != nil || ok {
		t.Fatalf("stale first ack: ok=%v err=%v", ok, err)
	}
	if len(initiator.finishMsgs) != 1 {
		t.Fatalf("stale ack reached FinishRekeyV3: calls=%d, want 1", len(initiator.finishMsgs))
	}
	if got := fsm.SendEpoch(); got != 1 {
		t.Fatalf("stale ack changed send epoch to %d, want 1", got)
	}

	if ok, err := s.HandleRekeyAck(1, buildV3Ack(t, "second-msg2")); err != nil || !ok {
		t.Fatalf("second ack: ok=%v err=%v", ok, err)
	}
	if got := fsm.SendEpoch(); got != 2 {
		t.Fatalf("second ack send epoch=%d, want 2", got)
	}
}

func TestClientRekeyCoordinator_HandleRekeyAck_FinishErrorClearsPending(t *testing.T) {
	finishErr := errors.New("bad msg2")
	initiator := &fakeV3Initiator{finishErr: finishErr}
	s, fsm, now := newDueClientCoordinator(t, &initTestEpochManager{}, initiator)
	if _, ok, err := s.MaybeBuildRekeyInit(now.Add(time.Second), make([]byte, 64)); err != nil || !ok {
		t.Fatalf("seed init: ok=%v err=%v", ok, err)
	}

	if ok, err := s.HandleRekeyAck(0, buildV3Ack(t, "noise-msg2")); !errors.Is(err, finishErr) || ok {
		t.Fatalf("expected finish error, got ok=%v err=%v", ok, err)
	}
	if got := fsm.SendEpoch(); got != 0 {
		t.Fatalf("failed ack changed send epoch to %d", got)
	}
	// The failed handshake is consumed; the next attempt starts a fresh one.
	if _, ok, err := s.MaybeBuildRekeyInit(now.Add(2*time.Second), make([]byte, 64)); err != nil || !ok {
		t.Fatalf("next init: ok=%v err=%v", ok, err)
	}
	if initiator.starts != 2 {
		t.Fatalf("StartRekeyV3 calls=%d, want 2", initiator.starts)
	}
}

func TestClientRekeyCoordinator_HandleRekeyAck_StartRekeyError(t *testing.T) {
	s, _, now := newDueClientCoordinator(t, &failingEpochManager{}, &fakeV3Initiator{})
	if _, ok, err := s.MaybeBuildRekeyInit(now.Add(time.Second), make([]byte, 64)); err != nil || !ok {
		t.Fatalf("seed init: ok=%v err=%v", ok, err)
	}

	ok, err := s.HandleRekeyAck(0, buildV3Ack(t, "noise-msg2"))
	if err == nil || ok {
		t.Fatalf("expected StartRekey error, got ok=%v err=%v", ok, err)
	}
}
