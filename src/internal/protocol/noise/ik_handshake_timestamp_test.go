package noise

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	noiselib "github.com/NLipatov/noise"
)

// testTimestamp encodes t as the IKhfs msg1 payload: Unix milliseconds.
func testTimestamp(t time.Time) []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(t.UnixMilli()))
}

type timestampFixture struct {
	serverKP noiselib.DHKey
	clientKP noiselib.DHKey
	guard    *ReplayGuard
}

func newTimestampFixture(t *testing.T) timestampFixture {
	t.Helper()
	serverKP, err := ikCipherSuite.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	clientKP, err := ikCipherSuite.GenerateKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	return timestampFixture{serverKP: serverKP, clientKP: clientKP, guard: NewReplayGuard()}
}

// server returns a fresh per-attempt handshake, as the transports create one
// for every incoming msg1, sharing the fixture's guard.
func (f timestampFixture) server(t *testing.T) *IKHandshake {
	t.Helper()
	return NewIKHandshakeServer(
		f.serverKP.Public,
		f.serverKP.Private,
		newTestAllowedPeers([]testPeer{{PublicKey: f.clientKP.Public, Enabled: true, ClientID: 1}}),
		mustCookieManager(t),
		NewLoadMonitor(DefaultLoadThreshold),
		f.guard,
	)
}

// sealedMsg1 builds an IKhfs msg1 from the fixture's client with payload.
func (f timestampFixture) sealedMsg1(t *testing.T, payload []byte) []byte {
	t.Helper()
	msg1, state, err := initiate(f.clientKP, f.serverKP.Public, nil, payload, NoiseIKhfs)
	if err != nil {
		t.Fatal(err)
	}
	zeroizeLocalEphemeral(state)
	return sealMsg1(msg1, f.serverKP.Public, nil, NoiseIKhfs)
}

// handle runs one server attempt on msg1 and returns how many messages the
// server wrote back.
func (f timestampFixture) handle(t *testing.T, msg1 []byte) (int, error) {
	t.Helper()
	tr := &queueTransport{reads: [][]byte{msg1}}
	_, err := f.server(t).ServerSideHandshake(tr)
	return len(tr.writes), err
}

func TestServerSideHandshake_AcceptsFreshTimestamp(t *testing.T) {
	f := newTimestampFixture(t)
	writes, err := f.handle(t, f.sealedMsg1(t, testTimestamp(time.Now())))
	if err != nil {
		t.Fatalf("fresh IKhfs msg1 rejected: %v", err)
	}
	if writes != 1 {
		t.Fatalf("expected msg2, got %d writes", writes)
	}
}

// A recorded msg1 replayed later must be rejected before msg2 is sent, so it
// cannot replace the live session.
func TestServerSideHandshake_RejectsReplayedMsg1(t *testing.T) {
	f := newTimestampFixture(t)
	msg1 := f.sealedMsg1(t, testTimestamp(time.Now()))
	if _, err := f.handle(t, msg1); err != nil {
		t.Fatalf("first msg1: %v", err)
	}

	writes, err := f.handle(t, msg1)
	if !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("replayed msg1: expected ErrStaleTimestamp, got %v", err)
	}
	if writes != 0 {
		t.Fatalf("replayed msg1 must not get msg2, got %d writes", writes)
	}
}

func TestServerSideHandshake_RejectsOlderTimestamp(t *testing.T) {
	f := newTimestampFixture(t)
	now := time.Now()
	if _, err := f.handle(t, f.sealedMsg1(t, testTimestamp(now))); err != nil {
		t.Fatal(err)
	}

	_, err := f.handle(t, f.sealedMsg1(t, testTimestamp(now.Add(-time.Second))))
	if !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("older timestamp: expected ErrStaleTimestamp, got %v", err)
	}
	if _, err := f.handle(t, f.sealedMsg1(t, testTimestamp(now.Add(time.Second)))); err != nil {
		t.Fatalf("newer timestamp after a rejection: %v", err)
	}
}

// The guard is shared by all transports: a msg1 recorded on one transport and
// replayed through another server instance is still rejected.
func TestServerSideHandshake_SharedGuardAcrossTransports(t *testing.T) {
	f := newTimestampFixture(t)
	msg1 := f.sealedMsg1(t, testTimestamp(time.Now()))

	udp := f.server(t)
	if _, err := udp.ServerSideHandshake(&queueTransport{reads: [][]byte{msg1}}); err != nil {
		t.Fatalf("msg1 on first transport: %v", err)
	}
	tcp := f.server(t)
	if _, err := tcp.ServerSideHandshake(&queueTransport{reads: [][]byte{msg1}}); !errors.Is(err, ErrStaleTimestamp) {
		t.Fatalf("replay through second transport: expected ErrStaleTimestamp, got %v", err)
	}
}

func TestServerSideHandshake_RejectsMalformedTimestamp(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"empty", nil},
		{"short", make([]byte, 7)},
		{"long", make([]byte, 9)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTimestampFixture(t)
			writes, err := f.handle(t, f.sealedMsg1(t, tc.payload))
			if !errors.Is(err, ErrInvalidTimestamp) {
				t.Fatalf("expected ErrInvalidTimestamp, got %v", err)
			}
			if writes != 0 {
				t.Fatalf("malformed timestamp must not get msg2, got %d writes", writes)
			}
		})
	}
}

// The timestamp is checked only after the peer is authorized, so unknown keys
// cannot grow the guard and see a stale-timestamp error instead.
func TestServerSideHandshake_UnknownPeerCheckedBeforeTimestamp(t *testing.T) {
	f := newTimestampFixture(t)
	unknownKP, _ := ikCipherSuite.GenerateKeypair(nil)
	stranger := timestampFixture{serverKP: f.serverKP, clientKP: unknownKP, guard: f.guard}

	_, err := f.handle(t, stranger.sealedMsg1(t, testTimestamp(time.Now())))
	if !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("expected ErrUnknownPeer, got %v", err)
	}
	if len(f.guard.lastSeen) != 0 {
		t.Fatal("unknown peer must not be recorded in the replay guard")
	}
}

// Legacy IK clients send no timestamp; they keep working and repeated IK
// handshakes are not subject to the guard.
func TestServerSideHandshake_LegacyIKHasNoTimestamp(t *testing.T) {
	f := newTimestampFixture(t)
	for i := range 2 {
		msg1 := newClientMsg1WithVersion(t, f.clientKP.Private, f.clientKP.Public, f.serverKP.Public)
		if _, err := f.handle(t, msg1); err != nil {
			t.Fatalf("legacy IK handshake %d: %v", i, err)
		}
	}
	if len(f.guard.lastSeen) != 0 {
		t.Fatal("legacy IK handshakes must not touch the replay guard")
	}
}
