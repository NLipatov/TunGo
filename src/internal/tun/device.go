package tun

import "io"

type Device interface {
	io.ReadWriteCloser
	TryRead(p []byte) (int, error)
}
