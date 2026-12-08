//go:build darwin

package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"tungo/internal/client"
	clientconfig "tungo/internal/config/client"
	"tungo/internal/trafficstats"
)

type DesktopSession struct{ WorkerExecutable string }

// Run sends the configuration to a root peer over a private socket, not in argv.
func (d DesktopSession) Run(ctx context.Context, config clientconfig.Configuration, update func(Snapshot)) error {
	if err := networkAvailable(); err != nil {
		return err
	}
	directory, err := os.MkdirTemp("", "tungo-")
	if err != nil {
		return operationError("ipc", "Не удалось создать защищённый канал VPN.")
	}
	defer os.RemoveAll(directory) // Only this invocation's fresh private directory.
	socket := filepath.Join(directory, "control.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return operationError("ipc", "Не удалось открыть защищённый канал VPN.")
	}
	defer listener.Close()
	if err := os.Chmod(socket, 0600); err != nil {
		return operationError("ipc", "Не удалось защитить канал VPN.")
	}
	command := "/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin " + shellQuote(d.WorkerExecutable) + " --socket " + shellQuote(socket) + " --uid " + strconv.Itoa(os.Getuid())
	script := "do shell script " + strconv.Quote(command) + " with administrator privileges"
	prompt := exec.Command("/usr/bin/osascript", "-e", script)
	prompt.Stdout, prompt.Stderr = io.Discard, io.Discard
	if err := prompt.Start(); err != nil {
		return operationError("authorization", "Не удалось показать системный запрос прав macOS.")
	}
	promptDone := make(chan error, 1)
	go func() { promptDone <- prompt.Wait() }()
	accepted := make(chan *net.UnixConn)
	acceptDone := make(chan struct{})
	defer close(acceptDone)
	go func() {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			uid, err := peerUID(conn)
			if err != nil || uid != 0 {
				conn.Close()
				continue
			}
			select {
			case accepted <- conn:
			case <-acceptDone:
				conn.Close()
			}
			return
		}
	}()
	var conn *net.UnixConn
	select {
	case conn = <-accepted:
	case <-ctx.Done():
		// A late authorization cannot start a tunnel: its callback socket is removed.
		_ = prompt.Process.Kill()
		<-promptDone
		return nil
	case <-promptDone:
		return operationError("authorization", "Запуск отменён или macOS не предоставила права. Нажмите кнопку для повторной попытки.")
	case <-time.After(3 * time.Minute):
		_ = prompt.Process.Kill()
		<-promptDone
		return operationError("authorization_timeout", "Истекло время ожидания системного подтверждения.")
	}
	defer conn.Close()
	if ctx.Err() != nil {
		return nil
	}
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if json.NewEncoder(conn).Encode(config) != nil {
		return operationError("ipc", "Не удалось передать конфигурацию VPN.")
	}
	conn.SetWriteDeadline(time.Time{})
	events := make(chan workerEvent, 1)
	go func() {
		scanner := bufio.NewScanner(conn)
		scanner.Buffer(make([]byte, 4096), 65536)
		for {
			var event workerEvent
			if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), &event) != nil {
				event = workerEvent{Done: true, Error: operationError("helper_lost", "Связь с сетевым процессом потеряна. Дождитесь очистки сети перед повторным запуском.")}
			}
			select {
			case events <- event:
			case <-acceptDone:
				return
			}
			if event.Done {
				return
			}
		}
	}()
	cancelled := ctx.Done()
	var cleanupTimer <-chan time.Time
	for {
		select {
		case event := <-events:
			if event.Log != nil {
				forwardSessionLog(ctx, *event.Log)
			}
			if event.Done {
				// Done follows Client.Run; event.Error reports cleanup failure.
				if event.Error != nil {
					return event.Error
				}
				return nil
			}
			if event.Snapshot != nil {
				update(*event.Snapshot)
			}
		case <-cancelled:
			cancelled = nil
			conn.SetWriteDeadline(time.Now().Add(time.Second))
			_ = json.NewEncoder(conn).Encode("stop")
			cleanupTimer = time.After(30 * time.Second)
		case <-cleanupTimer:
			return operationError("cleanup_timeout", "Сетевой процесс не подтвердил отключение. Не запускайте второй VPN до завершения очистки.")
		}
	}
}

// RunWorker accepts one WSS configuration and a stop command from the verified owner.
func RunWorker(socket string, uid int) error {
	if os.Geteuid() != 0 || uid <= 0 {
		return errors.New("worker requires root and an unprivileged owner")
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer conn.Close()
	peer, err := peerUID(conn)
	if err != nil || peer != uint32(uid) {
		return errors.New("invalid IPC owner")
	}
	send := workerSender(conn)
	finish := func(err *VpnError) error { return send(workerEvent{Done: true, Error: err}) }
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	decoder := json.NewDecoder(io.LimitReader(conn, MaxImportBytes+1024))
	var raw json.RawMessage
	if decoder.Decode(&raw) != nil {
		return finish(operationError("ipc", "Повреждено сообщение конфигурации."))
	}
	config, err := parseProfile(raw)
	if err != nil {
		var safe *VpnError
		errors.As(err, &safe)
		return finish(safe)
	}
	conn.SetReadDeadline(time.Time{})
	// No network mutations before taking the global lock and checking existing VPNs.
	lock, err := os.OpenFile("/var/run/tungo-gui.lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return finish(operationError("lock", "Не удалось получить блокировку сетевого процесса."))
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return finish(operationError("busy", "Другой экземпляр TunGo уже управляет VPN."))
	}
	if err := networkAvailable(); err != nil {
		return finish(err.(*VpnError))
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer cancel()
	ctx = withSessionLogs(ctx, func(entry LogEntry) {
		if send(workerEvent{Log: &entry}) != nil {
			cancel()
		}
	})
	stopLogs := captureCoreLogs(ctx)
	defer stopLogs()
	go func() { var stop string; _ = decoder.Decode(&stop); cancel() }()
	collector := trafficstats.NewCollector(time.Second, 0.35)
	trafficstats.SetGlobal(collector)
	defer trafficstats.SetGlobal(nil)
	go collector.Start(ctx)
	c, err := client.New(clientconfig.NewStaticConfigurations(config))
	if err != nil {
		return finish(operationError("connection", "Не удалось создать VPN-клиент."))
	}
	completed := make(chan error, 1)
	go func() { completed <- c.Run(ctx) }()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	started, waiting := time.Now(), time.Now()
	wasReady, hadConnection := false, false
	var failure *VpnError
	for {
		select {
		case err := <-completed:
			stopLogs()
			if err != nil {
				if errors.Is(err, client.ErrCleanupFailed) {
					failure = operationError("cleanup", "Не удалось полностью восстановить сеть. Не запускайте второй VPN; проверьте DNS и маршруты macOS.")
				} else {
					failure = operationError("connection", "Сетевой процесс завершился с ошибкой. Проверьте сеть и повторите подключение.")
				}
			}
			return finish(failure)
		case <-ticker.C:
			ready := c.Ready()
			if wasReady && !ready {
				waiting = time.Now()
			}
			wasReady = ready
			hadConnection = hadConnection || ready
			state := "connecting"
			if ready {
				state = "connected"
			} else if hadConnection {
				state = "reconnecting"
			}
			if !ready && time.Since(waiting) > 45*time.Second && ctx.Err() == nil {
				failure = operationError("connection_timeout", "Сервер не ответил за 45 секунд. Проверьте сеть, профиль и доступность сервера.")
				cancel()
			}
			stats := collector.Snapshot()
			addresses := []string{}
			if ready {
				active, _ := config.ActiveSettings()
				if active.IPv4.IsValid() {
					addresses = append(addresses, active.IPv4.String())
				}
				if active.IPv6.IsValid() {
					addresses = append(addresses, active.IPv6.String())
				}
			}
			snapshot := Snapshot{State: state, Addresses: addresses, Stats: Stats{stats.RXBytesTotal, stats.TXBytesTotal, stats.RXRate, stats.TXRate, time.Since(started).Seconds()}}
			if send(workerEvent{Snapshot: &snapshot}) != nil {
				cancel()
			}
		}
	}
}

func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var credentialErr error
	err = raw.Control(func(fd uintptr) {
		credentials, e := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		credentialErr = e
		if e == nil {
			uid = credentials.Uid
		}
	})
	return uid, errors.Join(err, credentialErr)
}

func networkAvailable() error {
	if exec.Command("/usr/bin/pgrep", "-x", "tungo").Run() == nil {
		return operationError("vpn_conflict", "Уже работает TunGo в терминале. Отключите его перед подключением в приложении.")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", "1.1.1.1").Output()
	if err == nil {
		for line := range strings.SplitSeq(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "interface:" && strings.HasPrefix(fields[1], "utun") {
				return operationError("vpn_conflict", "Уже работает другой VPN. Отключите его перед подключением TunGo.")
			}
		}
	}
	return nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

// SilenceCoreLogs discards startup logs that may contain configuration attributes.
func SilenceCoreLogs() { slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil))) }
