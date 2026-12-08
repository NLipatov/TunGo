package localapi

import (
	"crypto/sha256"
	"fmt"
	"net"
	"os/user"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func Endpoint(root string) string {
	return fmt.Sprintf(`\\.\pipe\tungo-%x`, sha256.Sum256([]byte(root)))
}
func Lock(root string) (func(), error) {
	name, err := windows.UTF16PtrFromString(fmt.Sprintf(`Local\tungo-%x`, sha256.Sum256([]byte(root))))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return nil, err
	}
	return func() { windows.CloseHandle(h) }, nil
}
func Listen(endpoint string) (net.Listener, error) {
	u, err := user.Current()
	if err != nil {
		return nil, err
	}
	return winio.ListenPipe(endpoint, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;" + u.Uid + ")", InputBufferSize: 65536, OutputBufferSize: 65536})
}
