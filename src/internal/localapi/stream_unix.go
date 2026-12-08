//go:build darwin || linux || android

package localapi

import (
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func Endpoint(root string) string {
	path := filepath.Join(root, "control.sock")
	if len(path) > 90 {
		hash := sha256.Sum256([]byte(root))
		path = filepath.Join(os.TempDir(), fmt.Sprintf("tungo-%x", hash[:8]), "ui.sock")
	}
	return path
}

func Lock(root string) (func(), error) {
	fd, err := unix.Open(filepath.Join(root, "backend.lock"), unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return func() { unix.Close(fd) }, nil
}

func Listen(endpoint string) (net.Listener, error) {
	dir := filepath.Dir(endpoint)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("invalid socket directory")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Getuid()) {
		return nil, fmt.Errorf("socket directory owner mismatch")
	}
	if err = os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	// Unlinking does not stop an existing listener; startup must be exclusive.
	if err := os.Remove(endpoint); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	l, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(endpoint, 0600); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
