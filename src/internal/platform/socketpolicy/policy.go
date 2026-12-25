// Package socketpolicy provides Android's per-socket VPN bypass hook.
package socketpolicy

import (
	"errors"
	"net"
	"sync"
	"syscall"
)

var mu sync.RWMutex
var protect func(int) bool

func SetProtect(callback func(int) bool) { mu.Lock(); protect = callback; mu.Unlock() }
func Dialer() *net.Dialer {
	return &net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		mu.RLock()
		callback := protect
		mu.RUnlock()
		if callback == nil {
			return nil
		}
		var result error
		err := raw.Control(func(fd uintptr) {
			if !callback(int(fd)) {
				result = errors.New("VPN socket protection failed")
			}
		})
		if err != nil {
			return err
		}
		return result
	}}
}
