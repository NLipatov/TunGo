package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"tungo/internal/client/resume"
	"tungo/internal/client/tcp"
	"tungo/internal/client/udp"
	clientconfig "tungo/internal/config/client"
	"tungo/internal/config/settings"
	"tungo/internal/trafficstats"
	transport "tungo/internal/transport"
	clienttun "tungo/internal/tun/client"
)

var (
	ErrResumeDetected       = errors.New("resume detected")
	ErrInvalidConfiguration = errors.New("invalid configuration")
	ErrCleanupFailed        = errors.New("tunnel cleanup failed")
	// ErrTunSetupFailed marks a platform failure that requires user intervention,
	// not reconnects or a different server profile.
	ErrTunSetupFailed = errors.New("tunnel setup failed")
)

// ResumeDetectedError reports the intervals and their gap that triggered a reconnect.
type ResumeDetectedError resume.Measurement

func (*ResumeDetectedError) Error() string { return ErrResumeDetected.Error() }
func (*ResumeDetectedError) Unwrap() error { return ErrResumeDetected }

const (
	reconnectInterval = 500 * time.Millisecond
)

type tunManager interface {
	Open(serverAddr netip.Addr) (io.ReadWriter, error)
	Close() error
}

type TunManager = tunManager
type TunFactory func(*clientconfig.Configuration) (TunManager, error)

type clientRekey interface {
	MaybeBuildRekeyInit(time.Time, []byte) ([]byte, bool, error)
	HandleRekeyAck(uint16, []byte) (bool, error)
	ObservePeerEpoch(uint16)
	ActivateSendEpoch(uint16)
}

// Client owns the client lifecycle: reconnects, transport sessions, TUN setup,
// packet forwarding, and cleanup.
type Client struct {
	configurations *clientconfig.Configurations
	tunManager     tunManager
	tunFactory     TunFactory
	ready          atomic.Bool
	failover       failover
	sessionReadyAt time.Time
}

// New creates a client using the system configuration files.
// Each session loads the active configuration and initializes its own TUN.
func New(configurations *clientconfig.Configurations) (*Client, error) {
	slog.Info("starting client")
	return &Client{
		configurations: configurations,
		failover:       *newFailover(configurations),
	}, nil
}

func (c *Client) Ready() bool {
	return c.ready.Load()
}

func (c *Client) SetTunFactory(factory TunFactory) { c.tunFactory = factory }

// Run reconnects until the client is stopped.
// Context cancellation is a clean stop.
func (c *Client) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		err := c.runSession(ctx)
		if errors.Is(err, ErrCleanupFailed) {
			return err
		}
		if err == nil || errors.Is(err, context.Canceled) {
			return nil
		}
		if errors.Is(err, ErrInvalidConfiguration) || errors.Is(err, ErrTunSetupFailed) {
			return err
		}
		slog.Warn("session error, reconnecting", "err", err)
		c.attemptFailover(err)
		timer := time.NewTimer(reconnectInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
	return nil
}

func (c *Client) attemptFailover(err error) {
	// if session lived long enough - reset failover count
	if !c.sessionReadyAt.IsZero() && time.Since(c.sessionReadyAt) >= 5*time.Minute {
		c.failover.Reset()
	}
	if errors.Is(err, ErrResumeDetected) {
		return
	}
	if rotated, name, err := c.failover.OnFail(); err != nil {
		slog.Warn("failover failed", "configuration", name, "err", err)
	} else if rotated {
		slog.Info("failover activated", "configuration", name)
	}
}

func (c *Client) runSession(parentCtx context.Context) error {
	ctx, cancel := context.WithCancel(parentCtx)
	done := make(chan error)
	go func() {
		done <- c.runTunnel(ctx)
	}()
	select {
	case <-ctx.Done():
		cancel()
		if err := <-done; errors.Is(err, ErrCleanupFailed) {
			return err
		}
		return ctx.Err()
	case measurement := <-resume.Watch(ctx):
		cancel()
		if err := <-done; errors.Is(err, ErrCleanupFailed) {
			return err
		}
		detected := ResumeDetectedError(measurement)
		return &detected
	case err := <-done:
		cancel()
		return err
	}
}

func (c *Client) runTunnel(
	ctx context.Context,
) (runErr error) {
	c.sessionReadyAt = time.Time{}
	configuration, err := c.configurations.Active()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfiguration, err)
	}
	activeSettings, err := configuration.ActiveSettings()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidConfiguration, err)
	}
	if c.tunManager != nil {
		if err := c.tunManager.Close(); err != nil {
			slog.Warn("failed to clean stale tunnel state", "err", err)
		}
	}
	// clienttun.New reverts stale dns settings which can prevent client from connecting
	if c.tunFactory != nil {
		c.tunManager, err = c.tunFactory(configuration)
	} else {
		c.tunManager, err = clienttun.New(configuration)
	}
	if err != nil {
		return err
	}
	defer func() {
		if err := c.tunManager.Close(); err != nil {
			slog.Warn("failed to clean stale tunnel state", "err", err)
			runErr = errors.Join(runErr, ErrCleanupFailed, err)
		} else {
			c.tunManager = nil
		}
	}()
	conn, crypto, rekey, err := c.connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	serverAddr, err := transport.NetipAddrFrom(conn.RemoteAddr())
	if err != nil {
		return err
	}
	tun, err := c.tunManager.Open(serverAddr)
	if err != nil {
		return err
	}
	tun = trafficstats.WrapTun(tun)
	allowed := allowedSources(activeSettings)
	defer c.ready.Store(false)
	switch activeSettings.Protocol {
	case settings.UDP:
		udpConn, ok := conn.(*net.UDPConn)
		if !ok {
			return fmt.Errorf("udp transport must be *net.UDPConn, got %T", conn)
		}
		tunnel := udp.New(ctx, udpConn, tun, crypto, rekey, allowed, activeSettings.MTU)
		c.ready.Store(true)
		c.sessionReadyAt = time.Now()
		slog.Info("tunneling traffic via TUN device")
		return tunnel.Run()
	case settings.TCP, settings.WS, settings.WSS:
		tunnel := tcp.New(ctx, conn, tun, crypto, rekey, allowed, activeSettings.MTU)
		c.ready.Store(true)
		c.sessionReadyAt = time.Now()
		slog.Info("tunneling traffic via TUN device")
		return tunnel.Run()
	default:
		return fmt.Errorf("unsupported protocol %q", activeSettings.Protocol)
	}
}

func allowedSources(s settings.Settings) map[netip.Addr]struct{} {
	allowed := make(map[netip.Addr]struct{}, 2)
	if s.IPv4.IsValid() {
		allowed[s.IPv4.Unmap()] = struct{}{}
	}
	if s.IPv6.IsValid() {
		allowed[s.IPv6.Unmap()] = struct{}{}
	}
	return allowed
}
