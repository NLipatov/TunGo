//go:build darwin || (linux && !android) || windows

package app

import (
	"encoding/json"
	"net"
	"sync"
	"time"
)

type workerEvent struct {
	Snapshot *Snapshot `json:"snapshot,omitempty"`
	Log      *LogEntry `json:"log,omitempty"`
	Done     bool      `json:"done,omitempty"`
	Error    *VpnError `json:"error,omitempty"`
}

// Logs and snapshots share a stream; serialize concurrent JSON writes.
func workerSender(conn net.Conn) func(workerEvent) error {
	var mu sync.Mutex
	encoder := json.NewEncoder(conn)
	var failed error
	return func(event workerEvent) error {
		mu.Lock()
		defer mu.Unlock()
		if failed != nil {
			return failed
		}
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		failed = encoder.Encode(event)
		return failed
	}
}
