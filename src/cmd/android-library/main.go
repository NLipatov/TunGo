//go:build android

package main

/*
#include <stdlib.h>
int platform_open_tun(const char *configuration);
int platform_protect(int fd);
void platform_foreground(int active);
void platform_state(const char *state);
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	"tungo/internal/app"
	"tungo/internal/client"
	config "tungo/internal/config/client"
	"tungo/internal/localapi"
	"tungo/internal/platform/socketpolicy"
)

var stateMu sync.Mutex
var server *localapi.Server
var cancelServer context.CancelFunc

type session struct{}

func (session) SupportsAppRouting() bool { return true }

func (session) SetState(state string) {
	text := C.CString(state)
	defer C.free(unsafe.Pointer(text))
	C.platform_state(text)
}

func (session) SetActive(active bool) {
	if active {
		C.platform_foreground(1)
	} else {
		C.platform_foreground(0)
	}
}

type tunnel struct{ file *os.File }

func (t *tunnel) Open(netip.Addr) (io.ReadWriter, error) { return t.file, nil }
func (t *tunnel) Close() error {
	if t.file != nil {
		err := t.file.Close()
		t.file = nil
		return err
	}
	return nil
}
func (session) Run(ctx context.Context, c config.Configuration, update func(app.Snapshot)) error {
	return app.RunNetwork(ctx, c, update, func(cfg *config.Configuration) (client.TunManager, error) {
		active, err := cfg.ActiveSettings()
		if err != nil {
			return nil, err
		}
		args := map[string]any{"mtu": active.MTU, "ipv4": "", "ipv6": "", "dns4": active.DNSv4, "dns6": active.DNSv6, "routes4": cfg.TunnelRoutesV4, "routes6": cfg.TunnelRoutesV6}
		args["excluded_apps"] = app.SessionRouting(ctx).ExcludedPackages()
		if active.IPv4.IsValid() {
			cidr, e := active.IPv4CIDR()
			if e != nil {
				return nil, e
			}
			args["ipv4"] = cidr
		}
		if active.IPv6.IsValid() {
			cidr, e := active.IPv6CIDR()
			if e != nil {
				return nil, e
			}
			args["ipv6"] = cidr
		}
		b, err := json.Marshal(args)
		if err != nil {
			return nil, err
		}
		text := C.CString(string(b))
		defer C.free(unsafe.Pointer(text))
		fd := int(C.platform_open_tun(text))
		if fd < 0 {
			// Negative results are shared with TunGoVpnService.openTun. JNI
			// failures (-1) must not be misreported as a denied permission.
			failure := &app.VpnError{Code: "tun_setup", Message: "Android не смог создать VPN-туннель."}
			switch fd {
			case -2:
				failure = &app.VpnError{Code: "permission", Message: "Разрешение Android на VPN отсутствует или отозвано. Подтвердите его и проверьте, не выбран ли другой VPN."}
			case -3:
				failure = &app.VpnError{Code: "tun_configuration", Message: "Android отклонил сетевые настройки VPN-профиля."}
			}
			return nil, errors.Join(client.ErrTunSetupFailed, failure)
		}
		if err = unix.SetNonblock(fd, true); err != nil {
			unix.Close(fd)
			return nil, err
		}
		file := os.NewFile(uintptr(fd), "vpn-tun")
		if file == nil {
			return nil, errors.New("invalid Android TUN descriptor")
		}
		return &tunnel{file: file}, nil
	})
}

//export TungoAndroidStart
func TungoAndroidStart(root *C.char) C.int {
	stateMu.Lock()
	defer stateMu.Unlock()
	if server != nil {
		return 1
	}
	path := C.GoString(root)
	if os.MkdirAll(path, 0700) != nil {
		return 0
	}
	store, err := app.OpenStore(filepath.Join(path, "profiles"))
	if err != nil {
		return 0
	}
	l, err := localapi.Listen(localapi.Endpoint(path))
	if err != nil {
		return 0
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	socketpolicy.SetProtect(func(fd int) bool { return C.platform_protect(C.int(fd)) != 0 })
	// The VpnService host must exclude this app so Android DNS bypasses the VPN.
	net.DefaultResolver = &net.Resolver{PreferGo: false}
	server = localapi.New(store, session{}, false)
	ctx, cancel := context.WithCancel(context.Background())
	cancelServer = cancel
	s := server
	go func() { _ = s.Serve(ctx, l) }()
	return 1
}

//export TungoAndroidStop
func TungoAndroidStop() {
	stateMu.Lock()
	defer stateMu.Unlock()
	if server != nil {
		cancelServer()
		server.Close()
		server = nil
	}
}

//export TungoAndroidDisconnect
func TungoAndroidDisconnect() {
	stateMu.Lock()
	defer stateMu.Unlock()
	if server != nil {
		server.Disconnect()
	}
}

func main() {}
