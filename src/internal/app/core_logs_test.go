package app_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"tungo/internal/app"
	"tungo/internal/client"
)

func TestCoreJournalPreservesActualRecordsWithoutSensitiveAttributes(t *testing.T) {
	var entries []app.LogEntry
	logger := slog.New(app.NewCoreLogHandler(func(entry app.LogEntry) { entries = append(entries, entry) }))
	logger.Info("starting client", "configuration", "private-config-do-not-copy", "key", "secret-key")
	logger.Warn("session error, reconnecting", "err", fmt.Errorf("private URL wss://user:password@example.invalid: %w", syscall.ECONNREFUSED))
	logger.Error("write to TCP failed", "err", errors.New("private-key-do-not-copy"))
	logger.Warn("domain lookup", "err", &net.DNSError{Name: "private-host", Err: "secret-reason", IsNotFound: true})
	logger.Info("unknown message with private-key-do-not-copy")
	if len(entries) != 4 {
		t.Fatalf("expected the four audited core records, got %d", len(entries))
	}
	if entries[0].Message != "starting client" || entries[0].Level != "info" || entries[1].Level != "warn" || entries[2].Level != "error" {
		t.Fatal("original message or severity lost")
	}
	if !strings.Contains(entries[1].Message, "connection refused") || !strings.Contains(entries[3].Message, "DNS name not found") {
		t.Fatal("safe network failure reasons lost")
	}
	for _, entry := range entries {
		if entry.Source != "CORE" || entry.Component == "" {
			t.Fatal("core event lost its origin")
		}
		if _, err := time.Parse(time.RFC3339Nano, entry.Time); err != nil {
			t.Fatal("core event has no parseable UTC timestamp")
		}
		if strings.Contains(entry.Message, "private") || strings.Contains(entry.Message, "secret") || strings.Contains(entry.Message, "password") {
			t.Fatal("sensitive attribute crossed the journal boundary")
		}
	}
	// Capturing attributes must not execute arbitrary String/LogValue methods.
	logger.With("payload", panicLogValue{}).Log(context.Background(), slog.LevelDebug, "starting client")
}

type panicLogValue struct{}

func (panicLogValue) LogValue() slog.Value { panic("sensitive LogValuer was evaluated") }

func TestCoreJournalShowsConnectionStageWithoutSensitiveErrorPayloads(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"dial", &client.ConnectionError{Stage: client.StageDial, Err: context.DeadlineExceeded}, "transport dial: timeout"},
		{"TLS", &client.ConnectionError{Stage: client.StageTLS, Err: context.DeadlineExceeded}, "TLS handshake: timeout"},
		{"upgrade", &client.ConnectionError{Stage: client.StageWebSocket, Err: errors.New("private response")}, "WebSocket upgrade: *errors.errorString (details redacted)"},
		{"VPN", &client.ConnectionError{Stage: client.StageVPNHandshake, Err: context.DeadlineExceeded}, "VPN handshake: timeout"},
		{"unknown stage", &client.ConnectionError{Stage: 255, Err: context.DeadlineExceeded}, "connection: timeout"},
		{"permission", &app.VpnError{Code: "permission", Message: "private error"}, "Android VPN permission denied or revoked"},
		{"configuration", &app.VpnError{Code: "tun_configuration", Message: "private error"}, "Android TUN configuration rejected"},
		{"system", &app.VpnError{Code: "tun_setup", Message: "private error"}, "Android TUN creation failed"},
		{"unknown platform error", &app.VpnError{Code: "private-code", Message: "private error"}, "*fmt.wrapError (details redacted)"},
		{"no fallback", client.ErrNoFailoverCandidates, "no failover candidate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var entries []app.LogEntry
			logger := slog.New(app.NewCoreLogHandler(func(entry app.LogEntry) { entries = append(entries, entry) }))
			logger.Warn("session error, reconnecting", "err", fmt.Errorf("private endpoint and keys: %w", tc.err))
			want := "session error, reconnecting · error=" + tc.want
			if len(entries) != 1 || entries[0].Message != want {
				t.Fatalf("journal = %+v, want %q", entries, want)
			}
		})
	}
}
