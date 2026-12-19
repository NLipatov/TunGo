package fragment

import "io"

type Reader struct {
	io.Reader
	Assembler
}

func NewReader(reader io.Reader) io.Reader {
	return &Reader{
		reader,
		Assembler{},
	}
}

func (r *Reader) Read(b []byte) (int, error) {
	for {
		n, err := r.Reader.Read(b)
		if err != nil {
			return n, err
		}
		if n == 0 || b[0] != Marker {
			return n, nil
		}
		assembled, done, err := r.Assemble(b[1:n])
		if err != nil || !done {
			continue
		}
		if len(assembled) > len(b) {
			return 0, io.ErrShortBuffer
		}
		copy(b, assembled)
		return len(assembled), nil
	}
}
