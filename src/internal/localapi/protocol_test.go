package localapi

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

type byteReader struct{ r io.Reader }

func (r byteReader) Read(b []byte) (int, error) {
	if len(b) > 1 {
		b = b[:1]
	}
	return r.r.Read(b)
}

type byteWriter struct{ bytes.Buffer }

func (w *byteWriter) Write(b []byte) (int, error) {
	if len(b) > 1 {
		b = b[:1]
	}
	return w.Buffer.Write(b)
}

func TestFramesFragmentedAndCombined(t *testing.T) {
	body, err := Encode(map[string]any{"profile_id": "🐸", "n": uint64(1 << 50)})
	if err != nil {
		t.Fatal(err)
	}
	w := &byteWriter{}
	for i := uint64(1); i <= 2; i++ {
		if err = WriteFrame(w, Frame{Kind: Request, Opcode: Connect, ID: i, Body: body}); err != nil {
			t.Fatal(err)
		}
	}
	r := byteReader{bytes.NewReader(w.Bytes())}
	for i := uint64(1); i <= 2; i++ {
		f, e := ReadFrame(r)
		if e != nil || f.ID != i || !bytes.Equal(f.Body, body) {
			t.Fatal("fragmented frame", f, e)
		}
	}
	if _, err = ReadFrame(r); err != io.EOF {
		t.Fatal(err)
	}
}
func TestRejectMalformedHeadersAndBodies(t *testing.T) {
	for _, size := range []uint32{0, MaxPayload + 1} {
		var h [16]byte
		binary.BigEndian.PutUint32(h[:4], size)
		h[4] = Request
		h[15] = 1
		if _, e := ReadFrame(bytes.NewReader(h[:])); e != ErrFrame {
			t.Fatal("invalid length accepted", size, e)
		}
	}
	for _, raw := range [][]byte{{0xc1}, {0x80, 0x80}, {0x81}} {
		var out map[string]any
		if Decode(raw, &out) == nil {
			t.Fatal("invalid body accepted")
		}
	}
}
func TestViewUsesExistingFieldNames(t *testing.T) {
	b, err := Encode(View{APIVersion: 1, InstanceID: "fixture", Revision: 1})
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if Decode(b, &v) != nil {
		t.Fatal("decode")
	}
	if _, ok := v["instance_id"]; !ok {
		t.Fatal("JSON contract tags not respected")
	}
}
