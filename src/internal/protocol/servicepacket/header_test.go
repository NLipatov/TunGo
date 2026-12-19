package servicepacket

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name     string
		packet   []byte
		wantType HeaderType
		wantBody []byte
		wantOK   bool
	}{
		{name: "empty", packet: nil},
		{name: "short", packet: []byte{Prefix, VersionV1}},
		{name: "wrong prefix", packet: []byte{0, VersionV1, byte(Ping)}},
		{name: "wrong version", packet: []byte{Prefix, 2, byte(Ping)}},
		{
			name:     "header without body",
			packet:   []byte{Prefix, VersionV1, byte(Ping)},
			wantType: Ping,
			wantBody: []byte{},
			wantOK:   true,
		},
		{
			name:     "header with arbitrary body",
			packet:   append([]byte{Prefix, VersionV1, byte(RekeyInit)}, 1, 2, 3),
			wantType: RekeyInit,
			wantBody: []byte{1, 2, 3},
			wantOK:   true,
		},
		{
			name:     "unknown type is a valid v1 header",
			packet:   []byte{Prefix, VersionV1, 0xFF},
			wantType: HeaderType(0xFF),
			wantBody: []byte{},
			wantOK:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotType, gotBody, gotOK := Parse(tt.packet)
			if gotType != tt.wantType || gotOK != tt.wantOK || !bytes.Equal(gotBody, tt.wantBody) {
				t.Fatalf("Parse() = (%v, %v, %v), want (%v, %v, %v)",
					gotType, gotBody, gotOK, tt.wantType, tt.wantBody, tt.wantOK)
			}
		})
	}
}

// The body returned by Parse is a view into the packet, not a copy.
func TestParse_BodyAliasesPacket(t *testing.T) {
	packet := []byte{Prefix, VersionV1, byte(Ping), 7}
	_, body, _ := Parse(packet)
	body[0] = 9
	if packet[HeaderLen] != 9 {
		t.Fatal("Parse body must alias the packet")
	}
}

func TestPut(t *testing.T) {
	body := []byte{1, 2, 3, 4}
	dst := make([]byte, HeaderLen+len(body)+5)

	n, err := Put(dst, HeaderType(0xFF), body)
	if err != nil {
		t.Fatal(err)
	}
	if n != HeaderLen+len(body) {
		t.Fatalf("Put() = %d, want %d", n, HeaderLen+len(body))
	}
	kind, got, ok := Parse(dst[:n])
	if !ok || kind != 0xFF || !bytes.Equal(got, body) {
		t.Fatalf("Parse(Put()) = (%v, %v, %v), want (0xFF, %v, true)", kind, got, ok, body)
	}
}

func TestPut_EmptyBody(t *testing.T) {
	dst := make([]byte, HeaderLen)
	n, err := Put(dst, Ping, nil)
	if err != nil || n != HeaderLen {
		t.Fatalf("Put() = %d, %v, want %d, nil", n, err, HeaderLen)
	}
	if kind, _, ok := Parse(dst); !ok || kind != Ping {
		t.Fatalf("Parse(Put()) = (%v, %v), want (Ping, true)", kind, ok)
	}
}

// A short buffer is an error, never a truncated packet.
func TestPut_ShortBuffer(t *testing.T) {
	for _, size := range []int{0, HeaderLen - 1, HeaderLen, HeaderLen + 3} {
		dst := make([]byte, size)
		if _, err := Put(dst, RekeyInit, []byte{1, 2, 3, 4}); !errors.Is(err, io.ErrShortBuffer) {
			t.Fatalf("size %d: Put() error = %v, want %v", size, err, io.ErrShortBuffer)
		}
		if !bytes.Equal(dst, make([]byte, size)) {
			t.Fatalf("size %d: a failed Put must not write", size)
		}
	}
}

func TestEncodeShortBuffer(t *testing.T) {
	if err := encode(Ping, make([]byte, 2)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("encode() error = %v, want %v", err, io.ErrShortBuffer)
	}
}
