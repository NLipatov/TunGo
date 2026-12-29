package udp

import (
	"io"
	"sync"
)

type sender struct {
	writer io.Writer
	crypto interface {
		Encrypt([]byte) ([]byte, error)
	}
	mu sync.Mutex
}

func newSender(writer io.Writer, crypto interface {
	Encrypt([]byte) ([]byte, error)
}) *sender {
	return &sender{writer: writer, crypto: crypto}
}

func (s *sender) Send(plaintext []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ciphertext, err := s.crypto.Encrypt(plaintext)
	if err != nil {
		return err
	}
	_, err = s.writer.Write(ciphertext)
	return err
}
