package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"tungo/internal/config/settings"
)

func TestConnectionErrorPreservesCauseAndInnermostStage(t *testing.T) {
	if err := atConnectionStage(StageDial, nil); err != nil {
		t.Fatalf("nil error was wrapped: %v", err)
	}
	err := atConnectionStage(StageTLS, context.DeadlineExceeded)
	wrapped := atConnectionStage(StageWebSocket, err)
	if wrapped != err || !errors.Is(wrapped, context.DeadlineExceeded) {
		t.Fatalf("wrapping replaced the stage or lost the cause: %v", wrapped)
	}
	assertConnectionStage(t, wrapped, StageTLS)
	if got, want := wrapped.Error(), "TLS handshake: context deadline exceeded"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

func TestWebSocketFailuresIdentifyTheirStage(t *testing.T) {
	t.Run("transport refused", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		endpoint := listener.Addr().String()
		_ = listener.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err = dialWS(ctx, t.Context(), "ws", endpoint, "")
		assertConnectionStage(t, err, StageDial)
	})

	t.Run("TLS timeout", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		serverCtx, stopServer := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			stop := context.AfterFunc(serverCtx, func() { _ = conn.Close() })
			defer stop()
			_, _ = io.Copy(io.Discard, conn)
		}()
		t.Cleanup(func() {
			stopServer()
			_ = listener.Close()
			<-done
		})
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		_, err = dialWS(ctx, t.Context(), "wss", listener.Addr().String(), "")
		assertConnectionStage(t, err, StageTLS)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("TLS timeout lost its cause: %v", err)
		}
	})

	t.Run("upgrade rejected", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer server.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err := dialWS(ctx, t.Context(), "ws", server.Listener.Addr().String(), "")
		assertConnectionStage(t, err, StageWebSocket)
	})

	t.Run("upgrade timeout", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		defer server.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		_, err := dialWS(ctx, t.Context(), "ws", server.Listener.Addr().String(), "")
		assertConnectionStage(t, err, StageWebSocket)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("WebSocket upgrade timeout lost its cause: %v", err)
		}
	})
}

func TestVPNHandshakeTimeoutIdentifiesItsStage(t *testing.T) {
	port := connectionTestListen(t, settings.TCP, "127.0.0.1", 0, func(conn net.Conn) {
		_, _ = io.Copy(io.Discard, conn)
	})
	selected := connectionTestSettings("127.0.0.1", port, settings.TCP)
	configuration, _ := connectionTestHandshake(t, selected)
	client := connectionTestClient(t, configuration)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, _, _, err := client.connect(ctx)
	assertConnectionStage(t, err, StageVPNHandshake)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("VPN handshake timeout lost its cause: %v", err)
	}
}

func assertConnectionStage(t *testing.T, err error, want ConnectionStage) {
	t.Helper()
	var failure *ConnectionError
	if !errors.As(err, &failure) || failure.Stage != want {
		t.Fatalf("connection error = %v, want stage %v", err, want)
	}
}
