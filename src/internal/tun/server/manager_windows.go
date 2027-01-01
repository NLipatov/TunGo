package server

import (
	"errors"
	"tungo/internal/config/settings"
	"tungo/internal/tun"
)

var errServerNotSupported = errors.New("server mode is not supported on this platform")

type Manager struct {
}

func NewManager() *Manager {
	return &Manager{}
}

func (s Manager) Create(_ settings.Settings) (tun.Device, error) {
	return nil, errServerNotSupported
}

func (s Manager) Remove(_ settings.Settings) error {
	return nil
}
