package settings

import "testing"

// A live client sends at least a ping every PingInterval, and one that hears
// nothing reconnects after PingRestartTimeout; a session silent for
// StaleSessionAge must fall between the two.
func TestStaleSessionAgeFallsBetweenPingTimeouts(t *testing.T) {
	if StaleSessionAge <= PingInterval || StaleSessionAge >= PingRestartTimeout {
		t.Fatalf("StaleSessionAge = %v, want between PingInterval (%v) and PingRestartTimeout (%v)",
			StaleSessionAge, PingInterval, PingRestartTimeout)
	}
}
