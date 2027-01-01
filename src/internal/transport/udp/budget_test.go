package udp

import (
	"testing"

	"tungo/internal/config/settings"
)

// Fragments must cross any IPv6 path and never exceed a datagram with data.
func TestFragmentBudget(t *testing.T) {
	for _, tt := range []struct {
		name      string
		mtu, want int
	}{
		{"small MTU", 1000, DatagramBudget(1000)},
		{"default MTU", settings.DefaultMTU, 1232},
		{"maximum MTU", settings.MaximumMTU, 1232},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := FragmentBudget(tt.mtu); got != tt.want {
				t.Fatalf("FragmentBudget(%d) = %d, want %d", tt.mtu, got, tt.want)
			}
		})
	}
}
