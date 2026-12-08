package app

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"tungo/internal/client"
)

type sessionLogKey struct{}

func withSessionLogs(ctx context.Context, emit func(LogEntry)) context.Context {
	return context.WithValue(ctx, sessionLogKey{}, emit)
}

func forwardSessionLog(ctx context.Context, entry LogEntry) {
	if emit, ok := ctx.Value(sessionLogKey{}).(func(LogEntry)); ok {
		emit(entry)
	}
}

// Capture replaces the process-wide slog handler, so sessions must not overlap.
var coreLogCapture sync.Mutex

func captureCoreLogs(ctx context.Context) func() {
	coreLogCapture.Lock()
	previous := slog.Default()
	queue := make(chan LogEntry, 128)
	var dropped atomic.Uint64
	var finished sync.WaitGroup
	finished.Add(1)
	go func() {
		defer finished.Done()
		for entry := range queue {
			forwardSessionLog(ctx, entry)
		}
	}()
	var gate sync.Mutex
	closed := false
	var second int64
	var count int
	slog.SetDefault(slog.New(NewCoreLogHandler(func(entry LogEntry) {
		gate.Lock()
		defer gate.Unlock()
		if closed {
			return
		}
		if now := time.Now().Unix(); now != second {
			second, count = now, 0
		}
		if count >= 30 {
			dropped.Add(1)
			return
		}
		count++
		select {
		case queue <- entry:
		default:
			dropped.Add(1)
		}
	})))
	var once sync.Once
	return func() {
		once.Do(func() {
			slog.SetDefault(previous)
			gate.Lock()
			closed = true
			close(queue)
			gate.Unlock()
			finished.Wait()
			if count := dropped.Load(); count != 0 {
				entry := logEntry("warn", fmt.Sprintf("Пропущено сообщений ядра из-за ограничения частоты или очереди: %d", count))
				entry.Component = "LOGGER"
				forwardSessionLog(ctx, entry)
			}
			coreLogCapture.Unlock()
		})
	}
}

// NewCoreLogHandler exports only messages listed in coreMessages.
// Error attributes are classified; other attributes and LogValuers are ignored.
func NewCoreLogHandler(emit func(LogEntry)) slog.Handler {
	return &coreLogHandler{emit: emit}
}

type coreLogHandler struct {
	emit  func(LogEntry)
	attrs []slog.Attr
	group string
}

func (h *coreLogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *coreLogHandler) Handle(_ context.Context, record slog.Record) error {
	component, ok := coreMessages[record.Message]
	if !ok {
		return nil
	}
	entry := logEntry(strings.ToLower(record.Level.String()), record.Message)
	entry.Source, entry.Component = "CORE", component
	if !record.Time.IsZero() {
		entry.Time = record.Time.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	add := func(attr slog.Attr) {
		if h.group != "" {
			return
		}
		if attr.Key == "err" && attr.Value.Kind() == slog.KindAny {
			if err, ok := attr.Value.Any().(error); ok && err != nil {
				entry.Message += " · error=" + coreErrorKind(err)
			}
		}
	}
	for _, attr := range h.attrs {
		add(attr)
	}
	record.Attrs(func(attr slog.Attr) bool { add(attr); return true })
	h.emit(entry)
	return nil
}

func (h *coreLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	copy := *h
	copy.attrs = append(append([]slog.Attr{}, h.attrs...), attrs...)
	return &copy
}

func (h *coreLogHandler) WithGroup(name string) slog.Handler {
	copy := *h
	copy.group += name
	return &copy
}

func coreErrorKind(err error) string {
	var connection *client.ConnectionError
	if errors.As(err, &connection) {
		return connection.Stage.String() + ": " + coreErrorKind(connection.Err)
	}
	var platform *VpnError
	if errors.As(err, &platform) {
		// Do not serialize arbitrary error codes or messages, even from this type.
		switch platform.Code {
		case "permission":
			return "Android VPN permission denied or revoked"
		case "tun_configuration":
			return "Android TUN configuration rejected"
		case "tun_setup":
			return "Android TUN creation failed"
		}
	}
	for _, known := range []struct {
		err  error
		name string
	}{
		{context.Canceled, "cancelled"}, {context.DeadlineExceeded, "timeout"},
		{syscall.ECONNREFUSED, "connection refused"}, {syscall.ECONNRESET, "connection reset"},
		{syscall.ENETUNREACH, "network unreachable"}, {syscall.EHOSTUNREACH, "host unreachable"},
		{syscall.EACCES, "permission denied"}, {syscall.EPERM, "operation not permitted"},
		{io.EOF, "EOF"}, {io.ErrUnexpectedEOF, "unexpected EOF"}, {net.ErrClosed, "connection closed"},
		{client.ErrNoFailoverCandidates, "no failover candidate"},
	} {
		if errors.Is(err, known.err) {
			return known.name
		}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		switch {
		case dns.IsTimeout:
			return "DNS timeout"
		case dns.IsNotFound:
			return "DNS name not found"
		default:
			return "DNS lookup failed"
		}
	}
	var certificate x509.CertificateInvalidError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	if errors.As(err, &certificate) || errors.As(err, &authority) || errors.As(err, &hostname) {
		return "TLS certificate verification failed"
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return "network timeout"
	}
	// Do not fall back to err.Error(): it may contain keys or endpoint credentials.
	return fmt.Sprintf("%T (details redacted)", err)
}

var coreMessages = map[string]string{
	"starting client":                                           "CLIENT",
	"session error, reconnecting":                               "CLIENT",
	"failover failed":                                           "CLIENT",
	"failover activated":                                        "CLIENT",
	"failed to clean stale tunnel state":                        "TUN",
	"tunneling traffic via TUN device":                          "TUN",
	"domain lookup":                                             "DNS",
	"stale dns cleanup failed":                                  "DNS",
	"failed to configure default route watcher":                 "ROUTES",
	"failed to configure DNS":                                   "DNS",
	"default route watcher failed":                              "ROUTES",
	"default route change detected":                             "ROUTES",
	"discarding invalid DNS backup":                             "DNS",
	"failed to remove restored DNS backup":                      "DNS",
	"client DNSv4 defaults applied":                             "CONFIG",
	"client DNSv6 defaults applied":                             "CONFIG",
	"client tunnel routes replaced with full tunnel: /0 prefix": "CONFIG",
	"client tunnel route host bits cleared":                     "CONFIG",
	"client DNS resolver route added":                           "CONFIG",
	"client MTU was changed to a supported default":             "CONFIG",
	"client dial timeout was changed to a positive default":     "CONFIG",
	"failed to read from TUN":                                   "TUN",
	"write to TCP failed":                                       "TRANSPORT",
	"failed to prepare rekey init":                              "CRYPTO",
	"failed to send rekey init":                                 "CRYPTO",
	"transient write error, packet dropped":                     "TRANSPORT",
	"received EpochExhausted from server, initiating reconnect": "CRYPTO",
	"rekey ack install/apply failed":                            "CRYPTO",
	"read from TCP failed":                                      "TRANSPORT",
	"failed to decrypt data":                                    "CRYPTO",
	"failed to write to TUN":                                    "TUN",
	"keepalive failed to encode ping":                           "TRANSPORT",
	"keepalive failed to send ping":                             "TRANSPORT",
}
