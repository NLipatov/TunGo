package socketpolicy

import (
	"errors"
	"testing"
)

type rawConnStub struct {
	fd           uintptr
	err          error
	controlCalls int
}

func (r *rawConnStub) Control(callback func(uintptr)) error {
	r.controlCalls++
	if r.err != nil {
		return r.err
	}
	callback(r.fd)
	return nil
}

func (*rawConnStub) Read(func(uintptr) bool) error  { return errors.New("unexpected Read") }
func (*rawConnStub) Write(func(uintptr) bool) error { return errors.New("unexpected Write") }

func TestDialerWithoutProtectionDoesNotAccessSocket(t *testing.T) {
	SetProtect(nil)
	t.Cleanup(func() { SetProtect(nil) })
	raw := &rawConnStub{}
	if err := Dialer().Control("tcp4", "127.0.0.1:443", raw); err != nil {
		t.Fatal(err)
	}
	if raw.controlCalls != 0 {
		t.Fatal("disabled protection accessed the socket")
	}
}

func TestDialerProtectsSocketAndRejectsFailure(t *testing.T) {
	for _, allowed := range []bool{true, false} {
		t.Run(map[bool]string{true: "allowed", false: "rejected"}[allowed], func(t *testing.T) {
			var calls int
			SetProtect(func(fd int) bool {
				calls++
				if fd != 42 {
					t.Errorf("protected fd = %d, want 42", fd)
				}
				return allowed
			})
			t.Cleanup(func() { SetProtect(nil) })
			raw := &rawConnStub{fd: 42}
			err := Dialer().Control("udp4", "127.0.0.1:443", raw)
			if (err == nil) != allowed {
				t.Fatalf("Control() error = %v, allowed = %v", err, allowed)
			}
			if calls != 1 || raw.controlCalls != 1 {
				t.Fatalf("protection calls = %d, raw control calls = %d", calls, raw.controlCalls)
			}
		})
	}
}

func TestDialerPreservesRawControlFailure(t *testing.T) {
	var calls int
	SetProtect(func(int) bool { calls++; return true })
	t.Cleanup(func() { SetProtect(nil) })
	cause := errors.New("raw socket unavailable")
	raw := &rawConnStub{err: cause}
	if err := Dialer().Control("tcp4", "127.0.0.1:443", raw); !errors.Is(err, cause) {
		t.Fatalf("Control() lost the raw socket error: %v", err)
	}
	if calls != 0 {
		t.Fatal("protection called without access to the socket")
	}
}

func TestExistingDialerObservesProtectionChanges(t *testing.T) {
	SetProtect(nil)
	t.Cleanup(func() { SetProtect(nil) })
	dialer := Dialer()
	raw := &rawConnStub{fd: 42}
	var calls int
	SetProtect(func(int) bool { calls++; return true })
	if err := dialer.Control("tcp4", "127.0.0.1:443", raw); err != nil {
		t.Fatal(err)
	}
	SetProtect(nil)
	if err := dialer.Control("tcp4", "127.0.0.1:443", raw); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || raw.controlCalls != 1 {
		t.Fatal("existing dialer did not observe callback replacement")
	}
}
