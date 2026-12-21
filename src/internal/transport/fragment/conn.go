package fragment

import (
	"io"
)

type MessageReadWriter struct {
	*MessageReader
	io.Writer
}

func NewMessageReadWriter(r io.Reader, w io.Writer, budget int) *MessageReadWriter {
	return &MessageReadWriter{
		MessageReader: NewMessageReader(r),
		Writer:        NewWriter(w, budget),
	}
}
