package fragment

import "io"

type MessageReader struct {
	reader    io.Reader
	assembler Assembler
}

func NewMessageReader(reader io.Reader) *MessageReader {
	return &MessageReader{
		reader:    reader,
		assembler: Assembler{},
	}
}

func (r *MessageReader) ReadMessage() ([]byte, error) {
	b := make([]byte, MaxFragmentedMessageSize)
	for {
		n, err := r.reader.Read(b)
		if err != nil {
			return nil, err
		}
		if n == 0 || b[0] != Marker {
			return b[:n], nil
		}
		assembled, done, err := r.assembler.Assemble(b[1:n])
		if err != nil || !done {
			continue
		}
		return assembled, nil
	}
}
