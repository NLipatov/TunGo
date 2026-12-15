package fragment

import "io"

type ReaderWriter struct {
	io.Reader
	io.Writer
}

func NewReaderWriter(r io.Reader, w io.Writer, budget int) io.ReadWriter {
	return &ReaderWriter{
		Reader: NewReader(r),
		Writer: NewWriter(w, budget),
	}
}
