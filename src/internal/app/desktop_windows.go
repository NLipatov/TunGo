package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	clientconfig "tungo/internal/config/client"
)

type DesktopSession struct{ WorkerExecutable string }

func pipeToken(c net.Conn, client bool) (windows.Token, error) {
	h, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return 0, errors.New("pipe does not expose a handle")
	}
	var pid uint32
	var err error
	if client {
		err = windows.GetNamedPipeClientProcessId(windows.Handle(h.Fd()), &pid)
	} else {
		err = windows.GetNamedPipeServerProcessId(windows.Handle(h.Fd()), &pid)
	}
	if err != nil {
		return 0, err
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(p)
	var token windows.Token
	err = windows.OpenProcessToken(p, windows.TOKEN_QUERY, &token)
	return token, err
}
func (d DesktopSession) Run(ctx context.Context, config clientconfig.Configuration, update func(Snapshot)) error {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	endpoint := `\\.\pipe\tungo-worker-` + hex.EncodeToString(nonce[:])
	l, err := winio.ListenPipe(endpoint, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;" + u.User.Sid.String() + ")", InputBufferSize: 65536, OutputBufferSize: 65536})
	if err != nil {
		return err
	}
	defer l.Close()
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(d.WorkerExecutable)
	args, _ := windows.UTF16PtrFromString("--socket " + windows.EscapeArg(endpoint))
	if windows.ShellExecute(0, verb, file, args, nil, windows.SW_HIDE) != nil {
		return operationError("authorization", "Windows не предоставила права администратора.")
	}
	accepted := make(chan net.Conn)
	acceptDone := make(chan struct{})
	defer close(acceptDone)
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			t, e := pipeToken(c, true)
			if e == nil {
				owner, e := t.GetTokenUser()
				valid := e == nil && t.IsElevated() && owner.User.Sid.Equals(u.User.Sid)
				t.Close()
				if valid {
					select {
					case accepted <- c:
					case <-acceptDone:
						c.Close()
					}
					return
				}
			}
			c.Close()
		}
	}()
	var c net.Conn
	select {
	case c = <-accepted:
	case <-ctx.Done():
		return nil
	case <-time.After(3 * time.Minute):
		return operationError("authorization_timeout", "Истекло время запуска worker.")
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if json.NewEncoder(c).Encode(config) != nil {
		return operationError("ipc", "Не удалось передать профиль worker.")
	}
	_ = c.SetWriteDeadline(time.Time{})
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-finished:
			return
		case <-ctx.Done():
			_ = c.SetWriteDeadline(time.Now().Add(time.Second))
			_ = json.NewEncoder(c).Encode("stop")
		}
	}()
	decoder := json.NewDecoder(c)
	for {
		var e workerEvent
		if decoder.Decode(&e) != nil {
			return operationError("helper_lost", "Worker потерян; дождитесь очистки сети.")
		}
		if e.Snapshot != nil {
			update(*e.Snapshot)
		}
		if e.Log != nil {
			forwardSessionLog(ctx, *e.Log)
		}
		if e.Done {
			if e.Error != nil {
				return e.Error
			}
			return nil
		}
	}
}
func RunWorker(endpoint string, _ int) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("worker is not elevated")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	c, err := winio.DialPipeContext(ctx, endpoint)
	cancel()
	if err != nil {
		return err
	}
	defer c.Close()
	token, err := pipeToken(c, false)
	if err != nil {
		return err
	}
	defer token.Close()
	owner, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || !me.User.Sid.Equals(owner.User.Sid) {
		return errors.New("worker owner mismatch")
	}
	name, _ := windows.UTF16PtrFromString(`Global\TunGoNetworkWorker`)
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	decoder := json.NewDecoder(io.LimitReader(c, MaxImportBytes+4096))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var raw json.RawMessage
	if decoder.Decode(&raw) != nil {
		return errors.New("invalid configuration")
	}
	config, err := parseProfile(raw)
	if err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Time{})
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	go func() { var stop string; _ = decoder.Decode(&stop); cancel() }()
	send := workerSender(c)
	ctx = withSessionLogs(ctx, func(entry LogEntry) {
		if send(workerEvent{Log: &entry}) != nil {
			cancel()
		}
	})
	err = RunNetwork(ctx, config, func(s Snapshot) {
		if send(workerEvent{Snapshot: &s}) != nil {
			cancel()
		}
	}, nil)
	var safe *VpnError
	if err != nil && !errors.As(err, &safe) {
		safe = operationError("connection", "Не удалось запустить VPN.")
	}
	return send(workerEvent{Done: true, Error: safe})
}
func SilenceCoreLogs() { slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil))) }
