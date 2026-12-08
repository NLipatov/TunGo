// Package localapi defines the command/reply/event protocol for UI processes.
package localapi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"github.com/vmihailenco/msgpack/v5"
)

const (
	Version             = 1
	MaxPayload          = 4 << 20
	QueueCapacity       = 32
	Request       uint8 = 1
	Response      uint8 = 2
	Event         uint8 = 3
	OK            uint8 = 0
	Accepted      uint8 = 1
	Failed        uint8 = 2
	Hello         uint8 = 0
	GetView       uint8 = 1
	ImportProfile uint8 = 2
	DeleteProfile uint8 = 3
	Connect       uint8 = 4
	Disconnect    uint8 = 5
	ClearLogs     uint8 = 6
	Shutdown      uint8 = 7
	SetRouting    uint8 = 8
	ApplyRouting  uint8 = 9
	ViewChanged   uint8 = 128
)

var ErrFrame = errors.New("invalid local IPC frame")

type Frame struct {
	Kind, Opcode, Status uint8
	ID                   uint64
	Body                 []byte
}

func Encode(value any) ([]byte, error) {
	var b bytes.Buffer
	e := msgpack.NewEncoder(&b)
	e.SetCustomStructTag("json")
	err := e.Encode(value)
	return b.Bytes(), err
}

func Decode(raw []byte, value any) error {
	r := bytes.NewReader(raw)
	d := msgpack.NewDecoder(r)
	d.SetCustomStructTag("json")
	if err := d.Decode(value); err != nil {
		return err
	}
	if r.Len() != 0 {
		return ErrFrame
	}
	return nil
}

func ReadFrame(r io.Reader) (Frame, error) {
	var h [16]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(h[:4])
	f := Frame{Kind: h[4], Opcode: h[5], Status: h[6], ID: binary.BigEndian.Uint64(h[8:])}
	if n == 0 || n > MaxPayload || h[7] != 0 || f.Kind < Request || f.Kind > Event ||
		f.Status > Failed || (f.Kind != Response && f.Status != OK) ||
		(f.Kind == Event && f.ID != 0) || (f.Kind != Event && (f.ID == 0 || f.ID > 1<<63-1)) {
		return Frame{}, ErrFrame
	}
	f.Body = make([]byte, n)
	_, err := io.ReadFull(r, f.Body)
	return f, err
}

func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Body) == 0 || len(f.Body) > MaxPayload {
		return ErrFrame
	}
	var h [16]byte
	binary.BigEndian.PutUint32(h[:4], uint32(len(f.Body)))
	h[4], h[5], h[6] = f.Kind, f.Opcode, f.Status
	binary.BigEndian.PutUint64(h[8:], f.ID)
	for _, data := range [][]byte{h[:], f.Body} {
		for len(data) > 0 {
			n, err := w.Write(data)
			if err != nil {
				return err
			}
			if n == 0 {
				return io.ErrShortWrite
			}
			data = data[n:]
		}
	}
	return nil
}
