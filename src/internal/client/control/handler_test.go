package control

import (
	"bytes"
	"errors"
	"testing"

	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
	"tungo/internal/transport/fragment"
)

// rekeyRecorder records the rekey acks the handler applies.
type rekeyRecorder struct {
	acks   [][]byte
	epochs []uint16
	err    error
}

func (r *rekeyRecorder) HandleRekeyAck(epoch uint16, packet []byte) (bool, error) {
	r.acks = append(r.acks, bytes.Clone(packet))
	r.epochs = append(r.epochs, epoch)
	return r.err == nil, r.err
}

func newTestHandler(rekey *rekeyRecorder) *Handler {
	return NewHandler(&fragment.Assembler{}, rekey)
}

func servicePacket(t *testing.T, kind servicepacket.HeaderType, body []byte) []byte {
	t.Helper()
	packet := make([]byte, servicepacket.HeaderLen+len(body))
	if _, err := servicepacket.Put(packet, kind, body); err != nil {
		t.Fatal(err)
	}
	return packet
}

// fragmentPackets splits a service packet into Fragment service packets the
// way the server sends them.
func fragmentPackets(t *testing.T, packet []byte, fragmentSize int) [][]byte {
	t.Helper()
	fragments, err := fragment.Split(packet, fragmentSize)
	if err != nil {
		t.Fatal(err)
	}
	packets := make([][]byte, len(fragments))
	for i, f := range fragments {
		packets[i] = servicePacket(t, servicepacket.Fragment, f)
	}
	return packets
}

// Service packets are consumed (handled=true, so they never reach TUN); only
// RekeyAckV3 is applied. An IP packet is left for the data path.
func TestHandler_ServicePacketsNeverReachTUN(t *testing.T) {
	ipv4 := make([]byte, 20)
	ipv4[0] = 0x45

	for _, tc := range []struct {
		name     string
		payload  []byte
		ackCalls int
		handled  bool
	}{
		{"v3 ack is applied", servicePacket(t, servicepacket.RekeyAckV3, []byte("msg2")), 1, true},
		{"legacy v1 ack is dropped", servicePacket(t, servicepacket.RekeyAck, nil), 0, true},
		{"legacy v2 ack is dropped", servicePacket(t, servicepacket.RekeyAckV2, nil), 0, true},
		{"pong is dropped", servicePacket(t, servicepacket.Pong, nil), 0, true},
		{"unknown service type is dropped", servicePacket(t, servicepacket.HeaderType(0xEE), nil), 0, true},
		{"ip packet is left for TUN", ipv4, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rekey := &rekeyRecorder{}
			handled, err := newTestHandler(rekey).Handle(7, tc.payload)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if handled != tc.handled {
				t.Fatalf("handled=%v, want %v", handled, tc.handled)
			}
			if len(rekey.acks) != tc.ackCalls {
				t.Fatalf("rekey ack calls=%d, want %d", len(rekey.acks), tc.ackCalls)
			}
		})
	}
}

// The server cannot create new epochs: the session must end so the client
// reconnects with a fresh handshake.
func TestHandler_EpochExhaustedEndsSession(t *testing.T) {
	handled, err := newTestHandler(&rekeyRecorder{}).Handle(0, servicePacket(t, servicepacket.EpochExhausted, nil))
	if !handled || !errors.Is(err, chacha20.ErrEpochExhausted) {
		t.Fatalf("handled=%v err=%v, want handled and ErrEpochExhausted", handled, err)
	}
}

// A failed ack means client and server epochs diverged; the error must end the
// session so the client reconnects.
func TestHandler_FailedRekeyAckEndsSession(t *testing.T) {
	rekey := &rekeyRecorder{err: errors.New("finish rekey failed")}
	handled, err := newTestHandler(rekey).Handle(0, servicePacket(t, servicepacket.RekeyAckV3, []byte("msg2")))
	if !handled {
		t.Fatal("a rekey ack must never reach TUN")
	}
	if !errors.Is(err, rekey.err) {
		t.Fatalf("want the failed ack to end the session, got %v", err)
	}
}

// A RekeyAckV3 split into Fragment service packets is applied once, whole,
// with the carrier epoch, after the last fragment.
func TestHandler_AssemblesFragmentedRekeyAck(t *testing.T) {
	ack := servicePacket(t, servicepacket.RekeyAckV3, bytes.Repeat([]byte{7}, 3184))
	packets := fragmentPackets(t, ack, 1193)
	if len(packets) < 2 {
		t.Fatalf("ack split into %d packets, want several", len(packets))
	}
	rekey := &rekeyRecorder{}
	h := newTestHandler(rekey)

	for i, packet := range packets {
		handled, err := h.Handle(5, packet)
		if err != nil || !handled {
			t.Fatalf("fragment %d: handled=%v err=%v", i, handled, err)
		}
		if last := i == len(packets)-1; (len(rekey.acks) == 1) != last {
			t.Fatalf("after fragment %d: %d acks applied", i, len(rekey.acks))
		}
	}
	// The rekey gets the ack body, msg2, with the carrier epoch.
	if !bytes.Equal(rekey.acks[0], ack[servicepacket.HeaderLen:]) || rekey.epochs[0] != 5 {
		t.Fatal("assembled ack differs from the sent one or lost its carrier epoch")
	}
}

// Fragments carry only service packets, and never nested fragments.
func TestHandler_DropsAssembledNonServicePayload(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"not a service packet", bytes.Repeat([]byte{0x45}, 40)},
		{"nested fragment", servicePacket(t, servicepacket.Fragment, []byte{1, 0, 1, 'x'})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rekey := &rekeyRecorder{}
			h := newTestHandler(rekey)
			for _, packet := range fragmentPackets(t, tc.payload, 1193) {
				handled, err := h.Handle(0, packet)
				if err != nil || !handled {
					t.Fatalf("handled=%v err=%v, want the fragment consumed", handled, err)
				}
			}
			if len(rekey.acks) != 0 {
				t.Fatal("a dropped assembly must not reach the rekey")
			}
		})
	}
}

// Fragments are authenticated by the tunnel, so a malformed one means the
// server misbehaves: the session ends.
func TestHandler_MalformedFragmentEndsSession(t *testing.T) {
	handled, err := newTestHandler(&rekeyRecorder{}).Handle(0, servicePacket(t, servicepacket.Fragment, []byte{1, 0, 0}))
	if !handled || !errors.Is(err, fragment.ErrInvalidFragment) {
		t.Fatalf("handled=%v err=%v, want handled and ErrInvalidFragment", handled, err)
	}
}
