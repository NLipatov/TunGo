package trafficstats

import (
	"io"
)

type tun interface {
	io.ReadWriteCloser
	TryRead(p []byte) (int, error)
}
type meteredTUN struct {
	tun
	collector *Collector
}

func NewMeteredTUN(tun tun) tun {
	collector := Global()
	if collector == nil {
		return tun
	}
	return &meteredTUN{
		tun:       tun,
		collector: collector,
	}
}

func (t *meteredTUN) Read(p []byte) (int, error) {
	n, err := t.tun.Read(p)
	t.collector.AddTX(n)
	return n, err
}

func (t *meteredTUN) TryRead(p []byte) (int, error) {
	n, err := t.tun.TryRead(p)
	t.collector.AddTX(n)
	return n, err
}

func (t *meteredTUN) Write(p []byte) (int, error) {
	n, err := t.tun.Write(p)
	t.collector.AddRX(n)
	return n, err
}
