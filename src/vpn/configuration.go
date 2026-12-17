// Package vpn is the public embedding API for the TunGo VPN client.
//
// It does not store named connections, launch privileged processes, serve IPC,
// or depend on a graphical application. See docs/VPN_LIBRARY.md for its contract.
package vpn

import (
	clientconfig "tungo/internal/config/client"
	"tungo/internal/config/settings"
)

// Configuration and its field types expose the existing TunGo configuration
// format. Call Decode before starting a session. They contain private keys and
// must not be included in logs, state events, or crash reports.
type Configuration = clientconfig.Configuration
type Settings = settings.Settings
type Network = settings.Network
type Host = settings.Host
type Protocol = settings.Protocol
type Encryption = settings.Encryption
type HumanReadableDuration = settings.HumanReadableDuration

const (
	UNKNOWN          = settings.UNKNOWN
	TCP              = settings.TCP
	UDP              = settings.UDP
	WS               = settings.WS
	WSS              = settings.WSS
	ChaCha20Poly1305 = settings.ChaCha20Poly1305
)

// Decode parses, defaults, and validates a configuration without storing it.
// Unlike the application profile importer, it supports every core transport.
func Decode(data []byte) (Configuration, error) { return clientconfig.Decode(data) }
