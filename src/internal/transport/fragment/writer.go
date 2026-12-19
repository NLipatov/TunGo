package fragment

import "io"

type Writer struct {
	io.Writer
	budget int
}

func NewWriter(writer io.Writer, budget int) io.Writer {
	return &Writer{
		writer,
		budget,
	}
}

func (w *Writer) Write(b []byte) (int, error) {
	fragments, err := Split(b, w.budget-1)
	if err != nil {
		return 0, err
	}
	datagram := make([]byte, w.budget)
	datagram[0] = Marker
	for _, fragment := range fragments {
		n := 1 + copy(datagram[1:], fragment)
		if _, err := w.Writer.Write(datagram[:n]); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}
