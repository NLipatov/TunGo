package noise

import (
	"bytes"
	"testing"
)

func TestWrapClientMsg(t *testing.T) {
	msg := []byte("test message")
	wrapped := wrapClientMsg(msg)

	if len(wrapped) != len(msg)+versionSize {
		t.Fatalf("expected length %d, got %d", len(msg)+versionSize, len(wrapped))
	}
	if wrapped[0] != byte(NoiseIK) {
		t.Fatalf("expected version %d, got %d", NoiseIK, wrapped[0])
	}
	if !bytes.Equal(wrapped[versionSize:], msg) {
		t.Fatal("message content should be preserved after version byte")
	}
}

func TestUnwrapClientMsg_RoundTrip(t *testing.T) {
	msg := make([]byte, minTotalSize)
	for i := range msg {
		msg[i] = byte(i)
	}

	unwrapped, err := unwrapClientMsg(wrapClientMsg(msg))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(unwrapped, msg) {
		t.Fatal("roundtrip through wrapClientMsg/unwrapClientMsg failed")
	}
}

func TestUnwrapClientMsg_UnknownVersion(t *testing.T) {
	tests := []struct {
		name    string
		version byte
	}{
		{"version 0 (reserved)", 0},
		{"version 2 (future)", 2},
		{"version 99 (unknown)", 99},
		{"version 255 (max)", 255},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := make([]byte, minTotalSizeWithVersion)
			msg[0] = tc.version

			_, err := unwrapClientMsg(msg)
			if err != ErrUnknownHandshakeVersion {
				t.Fatalf("expected ErrUnknownHandshakeVersion for version %d, got: %v", tc.version, err)
			}
		})
	}
}

func TestUnwrapClientMsg_TooShort(t *testing.T) {
	msg := make([]byte, minTotalSizeWithVersion-1)
	msg[0] = byte(NoiseIK)

	_, err := unwrapClientMsg(msg)
	if err != ErrMsgTooShort {
		t.Fatalf("expected ErrMsgTooShort, got: %v", err)
	}
}
