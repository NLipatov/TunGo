package trafficstats

import (
	"errors"
	"testing"
)

type meteredTUNStub struct {
	readN, tryReadN, writeN                 int
	readErr, tryReadErr, writeErr, closeErr error
}

func (t *meteredTUNStub) Read([]byte) (int, error)    { return t.readN, t.readErr }
func (t *meteredTUNStub) TryRead([]byte) (int, error) { return t.tryReadN, t.tryReadErr }
func (t *meteredTUNStub) Write([]byte) (int, error)   { return t.writeN, t.writeErr }
func (t *meteredTUNStub) Close() error                { return t.closeErr }

func TestMeteredTUNCountsActualIOBytes(t *testing.T) {
	raw := &meteredTUNStub{
		readN: 4, tryReadN: 5, writeN: 3,
		readErr:    errors.New("read"),
		tryReadErr: errors.New("try read"),
		writeErr:   errors.New("write"),
		closeErr:   errors.New("close"),
	}
	collector := NewCollector(0, 0)
	previous := Global()
	SetGlobal(collector)
	defer SetGlobal(previous)

	tun := NewMeteredTUN(raw)
	for _, tc := range []struct {
		name   string
		call   func([]byte) (int, error)
		n      int
		err    error
		tx, rx uint64
	}{
		{"Read", tun.Read, 4, raw.readErr, 4, 0},
		{"TryRead", tun.TryRead, 5, raw.tryReadErr, 9, 0},
		{"Write", tun.Write, 3, raw.writeErr, 9, 3},
	} {
		if n, err := tc.call(make([]byte, 8)); n != tc.n || !errors.Is(err, tc.err) {
			t.Fatalf("%s() = (%d, %v), want (%d, %v)", tc.name, n, err, tc.n, tc.err)
		}
		if s := collector.Snapshot(); s.TXBytesTotal != tc.tx || s.RXBytesTotal != tc.rx {
			t.Fatalf("after %s: snapshot = %+v, want TX=%d RX=%d", tc.name, s, tc.tx, tc.rx)
		}
	}
	if err := tun.Close(); !errors.Is(err, raw.closeErr) {
		t.Fatalf("Close() = %v, want %v", err, raw.closeErr)
	}
}

func TestNewMeteredTUNWithoutCollectorReturnsOriginal(t *testing.T) {
	previous := Global()
	SetGlobal(nil)
	defer SetGlobal(previous)

	raw := &meteredTUNStub{}
	if wrapped := NewMeteredTUN(raw); wrapped != raw {
		t.Fatal("NewMeteredTUN should not allocate a decorator without a collector")
	}
}
