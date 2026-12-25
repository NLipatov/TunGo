package vpn

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"tungo/internal/client"
	clientconfig "tungo/internal/config/client"
	"tungo/internal/platform/socketpolicy"
	"tungo/internal/trafficstats"
)

// TunManager and TunFactory allow the host to provide a platform-owned TUN.
// Factory prepares an unopened adapter on each attempt, including reconnects.
// Open creates/opens the interface after the server connection is established.
// Close must finish network cleanup before returning success.
type TunManager = client.TunManager
type TunFactory = client.TunFactory
type ConnectionError = client.ConnectionError
type ConnectionStage = client.ConnectionStage

// ResumeDetectedError carries the measured intervals and their gap in the reconnect diagnostic.
type ResumeDetectedError = client.ResumeDetectedError

const (
	StageDial         = client.StageDial
	StageTLS          = client.StageTLS
	StageWebSocket    = client.StageWebSocket
	StageVPNHandshake = client.StageVPNHandshake
)

var (
	ErrAlreadyStarted       = errors.New("VPN session has already been started")
	ErrNotStarted           = errors.New("VPN session has not been started")
	ErrBusy                 = errors.New("another embedded VPN session is active")
	ErrCleanupFailed        = client.ErrCleanupFailed
	ErrTunSetupFailed       = client.ErrTunSetupFailed
	ErrInvalidConfiguration = client.ErrInvalidConfiguration
	ErrNoFailoverCandidates = client.ErrNoFailoverCandidates
)

// The existing core collector, socket policy, and default logger are process
// scoped. Reject overlapping library sessions instead of silently sharing them.
var activeSession sync.Mutex

type Options struct {
	TunFactory    TunFactory
	ProtectSocket func(fd int) bool
	LogHandler    slog.Handler
}

type Statistics struct {
	RXBytesTotal uint64 `json:"rx_bytes"`
	TXBytesTotal uint64 `json:"tx_bytes"`
	RXRate       uint64 `json:"rx_bytes_per_second"`
	TXRate       uint64 `json:"tx_bytes_per_second"`
}

type Failure struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Snapshot contains session data only, never profile IDs or private config.
type Snapshot struct {
	State     string     `json:"state"`
	Addresses []string   `json:"addresses"`
	Stats     Statistics `json:"stats"`
	Elapsed   float64    `json:"elapsed_seconds"`
	Error     *Failure   `json:"error,omitempty"`
}

// Session is a one-shot VPN lifecycle. Reconnection is handled by the core;
// starting again after completion requires a new Session.
type Session struct {
	mu        sync.Mutex
	core      *client.Client
	config    Configuration
	options   Options
	collector *trafficstats.Collector
	started   bool
	startedAt time.Time
	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	err       error
	snapshot  Snapshot
	events    chan Snapshot
}

// New copies and validates config. It performs no network or disk mutation.
func New(config Configuration, options Options) (*Session, error) {
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, errors.Join(ErrInvalidConfiguration, err)
	}
	config, err = Decode(raw)
	if err != nil {
		return nil, errors.Join(ErrInvalidConfiguration, err)
	}
	core, err := client.New(clientconfig.NewStaticConfigurations(config))
	if err != nil {
		return nil, err
	}
	core.SetTunFactory(options.TunFactory)
	ctx, cancel := context.WithCancel(context.Background())
	return &Session{
		core: core, config: config, options: options,
		collector: trafficstats.NewCollector(time.Second, 0.35),
		ctx:       ctx, cancel: cancel, done: make(chan struct{}),
		snapshot: Snapshot{State: "idle", Addresses: []string{}},
		events:   make(chan Snapshot, 1),
	}, nil
}

// Start accepts a session, not a confirmed connection. Observe Snapshot or
// PollEvent for "connected". Only one embedded session may run per process.
func (s *Session) Start(parent context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return ErrAlreadyStarted
	}
	if !activeSession.TryLock() {
		return ErrBusy
	}
	s.started = true
	s.startedAt = time.Now()
	stopParent := context.AfterFunc(parent, s.cancel)
	if parent.Err() != nil {
		s.cancel()
	}
	go s.run(stopParent)
	return nil
}

// Run starts the session and waits until core shutdown and cleanup finish.
// Context cancellation is a stop request; cleanup failures are still returned.
func (s *Session) Run(ctx context.Context) error {
	if err := s.Start(ctx); err != nil {
		return err
	}
	return s.Wait(context.Background())
}

// Stop requests cancellation without blocking. Wait confirms completion.
func (s *Session) Stop() { s.cancel() }

// Wait returning a context error does not mean cleanup has completed. The
// session remains alive and the host must wait again before releasing its hooks.
func (s *Session) Wait(ctx context.Context) error {
	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	if !started {
		return ErrNotStarted
	}
	select {
	case <-s.done:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.err
	default:
	}
	select {
	case <-s.done:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Session) Ready() bool { return s.core.Ready() }

func (s *Session) Statistics() Statistics {
	stats := s.collector.Snapshot()
	return Statistics{stats.RXBytesTotal, stats.TXBytesTotal, stats.RXRate, stats.TXRate}
}

func (s *Session) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneSnapshot(s.snapshot)
}

// PollEvent is nonblocking. Events are full snapshots, sampled every 250 ms.
// A slow consumer receives the latest snapshot rather than an unbounded queue.
// The final snapshot remains readable even after Wait returns.
func (s *Session) PollEvent() (Snapshot, bool) {
	select {
	case event := <-s.events:
		return event, true
	default:
		return Snapshot{}, false
	}
}

func (s *Session) run(stopParent func() bool) {
	previousCollector := trafficstats.Global()
	previousLogger := slog.Default()
	trafficstats.SetGlobal(s.collector)
	socketpolicy.SetProtect(s.options.ProtectSocket)
	if s.options.LogHandler != nil {
		slog.SetDefault(slog.New(s.options.LogHandler))
	}
	collectorCtx, stopCollector := context.WithCancel(s.ctx)
	collectorDone := make(chan struct{})
	go func() {
		defer close(collectorDone)
		s.collector.Start(collectorCtx)
	}()
	s.publish("connecting", nil)
	completed := make(chan error, 1)
	go func() { completed <- s.core.Run(s.ctx) }()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	connected := false
	for {
		select {
		case err := <-completed:
			stopParent()
			s.cancel()
			stopCollector()
			<-collectorDone
			trafficstats.SetGlobal(previousCollector)
			socketpolicy.SetProtect(nil)
			if s.options.LogHandler != nil {
				slog.SetDefault(previousLogger)
			}
			state := "stopped"
			if err != nil {
				state = "error"
			}
			s.publish(state, failure(err))
			s.mu.Lock()
			s.err = err
			s.mu.Unlock()
			activeSession.Unlock()
			close(s.done)
			return
		case <-ticker.C:
			state := "connecting"
			if s.Ready() {
				connected = true
				state = "connected"
			} else if connected {
				state = "reconnecting"
			}
			if s.ctx.Err() != nil {
				state = "stopping"
			}
			s.publish(state, nil)
		}
	}
}

func (s *Session) publish(state string, err *Failure) {
	addresses := []string{}
	if state == "connected" {
		settings, _ := s.config.ActiveSettings()
		if settings.IPv4.IsValid() {
			addresses = append(addresses, settings.IPv4.String())
		}
		if settings.IPv6.IsValid() {
			addresses = append(addresses, settings.IPv6.String())
		}
	}
	snapshot := Snapshot{
		State: state, Addresses: addresses, Stats: s.Statistics(),
		Elapsed: time.Since(s.startedAt).Seconds(), Error: err,
	}
	if state == "stopped" || state == "error" {
		snapshot.Stats.RXRate, snapshot.Stats.TXRate = 0, 0
	}
	s.mu.Lock()
	s.snapshot = snapshot
	s.mu.Unlock()
	event := cloneSnapshot(snapshot)
	select {
	case s.events <- event:
	default:
		select {
		case <-s.events:
		default:
		}
		select {
		case s.events <- event:
		default:
		}
	}
}

func cloneSnapshot(snapshot Snapshot) Snapshot {
	snapshot.Addresses = append([]string{}, snapshot.Addresses...)
	if snapshot.Error != nil {
		copy := *snapshot.Error
		snapshot.Error = &copy
	}
	return snapshot
}

func failure(err error) *Failure {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrCleanupFailed):
		return &Failure{"cleanup", "VPN network cleanup failed"}
	case errors.Is(err, ErrTunSetupFailed):
		return &Failure{"tun_setup", "VPN interface setup failed"}
	case errors.Is(err, ErrInvalidConfiguration):
		return &Failure{"configuration", "Invalid VPN configuration"}
	default:
		return &Failure{"connection", "VPN session failed"}
	}
}
