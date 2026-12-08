// Package app manages profiles and VPN sessions independently of the UI.
package app

import "time"

const Version = "0.3.0"

type ProfileInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Endpoint  string `json:"endpoint"`
	Transport string `json:"transport"`
}

type Stats struct {
	RXBytes uint64  `json:"rx_bytes"`
	TXBytes uint64  `json:"tx_bytes"`
	RXRate  uint64  `json:"rx_bytes_per_second"`
	TXRate  uint64  `json:"tx_bytes_per_second"`
	Elapsed float64 `json:"elapsed_seconds"`
}

type VpnError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *VpnError) Error() string { return e.Message }

type Snapshot struct {
	State     string    `json:"state"`
	SessionID string    `json:"session_id"`
	ProfileID string    `json:"active_profile_id"`
	Addresses []string  `json:"tunnel_addresses"`
	Stats     Stats     `json:"stats"`
	Error     *VpnError `json:"last_error"`
}

type LogEntry struct {
	Time        string `json:"time"`
	Level       string `json:"level"`
	Source      string `json:"source"`
	Component   string `json:"component,omitempty"`
	Message     string `json:"message"`
	ProfileName string `json:"profile_name,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
}

type View struct {
	Version  string        `json:"version"`
	Profiles []ProfileInfo `json:"profiles"`
	Snapshot Snapshot      `json:"snapshot"`
	Logs     []LogEntry    `json:"logs"`
	Routing  RoutingView   `json:"routing"`
}

func operationError(code, message string) *VpnError { return &VpnError{code, message} }

func logEntry(level, message string) LogEntry {
	return LogEntry{Time: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), Level: level, Source: "SERVICE", Message: message}
}
