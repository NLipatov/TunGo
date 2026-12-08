package client

import (
	"errors"
	"io"
	"net/netip"

	config "tungo/internal/config/client"
)

type TUN struct{}

func New(*config.Configuration) (*TUN, error) {
	return nil, errors.New("Android requires VpnService TUN factory")
}

func (*TUN) Open(netip.Addr) (io.ReadWriter, error) {
	return nil, errors.New("Android requires VpnService TUN")
}

func (*TUN) Close() error { return nil }
