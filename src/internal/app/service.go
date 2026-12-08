package app

import (
	"context"
	"errors"
	"sync"

	clientconfig "tungo/internal/config/client"
)

// Session.Run returns only after network cleanup has completed or failed.
type Session interface {
	Run(context.Context, clientconfig.Configuration, func(Snapshot)) error
}

// sessionLifecycle keeps the platform service alive across routing restarts.
type sessionLifecycle interface{ SetActive(bool) }

// State callbacks run under Service.mu; they must not block or call Service methods.
type sessionStateObserver interface{ SetState(string) }

type Service struct {
	mu             sync.Mutex
	store          *Store
	session        Session
	snapshot       Snapshot
	logs           []LogEntry
	cancel         context.CancelFunc
	done           chan struct{}
	changed        func()
	routingSession RoutingSettings
	routingApplied uint64
	routingRestart string
}

func NewService(store *Store, session Session, changed func()) *Service {
	return &Service{store: store, session: session, snapshot: Snapshot{State: "disconnected", Addresses: []string{}}, logs: []LogEntry{logEntry("info", "TunGo готов к работе")}, changed: changed}
}

func (s *Service) View() View {
	s.mu.Lock()
	defer s.mu.Unlock()
	return View{Version: Version, Profiles: s.store.List(), Snapshot: s.snapshot, Logs: append([]LogEntry{}, s.logs...), Routing: s.routingView()}
}

func (s *Service) Import(name string, raw []byte) error {
	_, err := s.ImportProfile(name, raw)
	return err
}

func (s *Service) ImportProfile(name string, raw []byte) (ProfileInfo, error) {
	s.mu.Lock()
	profile, err := s.store.Import(name, raw)
	if err == nil {
		s.logProfile("info", "Профиль добавлен", profile.ID, "")
	}
	s.mu.Unlock()
	s.changed()
	return profile, err
}

func (s *Service) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil && s.snapshot.ProfileID == id {
		return operationError("busy", "Сначала отключите этот профиль.")
	}
	name := s.profileName(id)
	if err := s.store.Delete(id); err != nil {
		return err
	}
	entry := logEntry("info", "Профиль удалён")
	entry.ProfileName = name
	s.appendLog(entry)
	return nil
}

func (s *Service) Connect(id string) error {
	s.mu.Lock()
	err := s.connectLocked(id)
	s.mu.Unlock()
	s.changed()
	return err
}

func (s *Service) connectLocked(id string) error {
	if s.cancel != nil {
		return operationError("busy", "Подключение уже запущено.")
	}
	if failure := s.snapshot.Error; failure != nil && (failure.Code == "cleanup" || failure.Code == "cleanup_timeout" || failure.Code == "helper_lost") {
		return operationError("cleanup_required", "Предыдущий сеанс не подтвердил очистку. Проверьте сеть перед новым подключением.")
	}
	config, err := s.store.Configuration(id)
	if err != nil {
		return err
	}
	if s.routingSupported() && s.store.routingError != nil {
		err := s.store.routingError
		return err
	}
	sessionID, err := randomID()
	if err != nil {
		return operationError("internal", "Не удалось начать сессию.")
	}
	ctx, cancel := context.WithCancel(context.Background())
	routing := cloneRouting(s.store.routing)
	ctx = context.WithValue(ctx, routingContextKey{}, routing)
	s.routingSession, s.routingApplied = routing, 0
	ctx = withSessionLogs(ctx, func(entry LogEntry) {
		s.mu.Lock()
		entry.ProfileName, entry.SessionID = s.profileName(id), sessionID
		s.appendLog(entry)
		s.mu.Unlock()
		s.changed()
	})
	s.cancel, s.done = cancel, make(chan struct{})
	done := s.done
	s.setSnapshot(Snapshot{State: "connecting", ProfileID: id, SessionID: sessionID, Addresses: []string{}})
	s.logProfile("info", "Запрошено подключение. Ожидаем подтверждения сетевого процесса", id, sessionID)
	if platform, ok := s.session.(sessionLifecycle); ok {
		platform.SetActive(true)
	}
	go func() {
		err := s.session.Run(ctx, config, func(snapshot Snapshot) {
			s.mu.Lock()
			if ctx.Err() == nil {
				if snapshot.State == "connected" && s.routingSupported() {
					s.routingApplied = routing.Revision
				}
				snapshot.ProfileID, snapshot.SessionID = id, sessionID
				if snapshot.State != s.snapshot.State {
					s.logProfile("info", stateMessage(snapshot.State), id, sessionID)
				}
				s.setSnapshot(snapshot)
			}
			s.mu.Unlock()
			s.changed()
		})
		s.mu.Lock()
		snapshot := s.snapshot
		snapshot.State = "disconnected"
		snapshot.ProfileID = ""
		snapshot.Addresses = []string{}
		snapshot.Stats.RXRate, snapshot.Stats.TXRate = 0, 0
		if err != nil {
			var safe *VpnError
			if !errors.As(err, &safe) {
				safe = operationError("connection", "Не удалось запустить VPN. Проверьте подключение и повторите попытку.")
			}
			snapshot.State, snapshot.Error = "error", safe
			s.logProfile("error", safe.Message, id, sessionID)
		} else {
			snapshot.Error = nil
			s.logProfile("info", "VPN отключён. Сетевые ресурсы освобождены", id, sessionID)
		}
		s.setSnapshot(snapshot)
		s.cancel = nil
		s.routingApplied, s.routingSession = 0, RoutingSettings{}
		restart := s.routingRestart
		s.routingRestart = ""
		// Start the replacement under the same lock so Disconnect can cancel it.
		if restart != "" && err == nil {
			if failure := s.connectLocked(restart); failure != nil {
				var safe *VpnError
				if !errors.As(failure, &safe) {
					safe = operationError("connection", "Не удалось автоматически переподключить VPN.")
				}
				snapshot := s.snapshot
				snapshot.State, snapshot.Error = "error", safe
				s.setSnapshot(snapshot)
				s.logProfile("error", safe.Message, restart, sessionID)
			}
		}
		if s.cancel == nil {
			if platform, ok := s.session.(sessionLifecycle); ok {
				platform.SetActive(false)
			}
		}
		close(done)
		s.mu.Unlock()
		s.changed()
	}()
	return nil
}

func (s *Service) Disconnect() {
	s.mu.Lock()
	s.routingRestart = ""
	if s.cancel != nil && s.snapshot.State != "disconnecting" {
		s.logProfile("info", "Запрошено отключение. Ожидаем очистки сети", s.snapshot.ProfileID, s.snapshot.SessionID)
		s.setState("disconnecting")
		s.cancel()
	}
	s.mu.Unlock()
	s.changed()
}

func (s *Service) Close() {
	s.Disconnect()
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	if done != nil {
		<-done
	}
}

func (s *Service) ClearLogs() {
	s.mu.Lock()
	s.logs = []LogEntry{}
	s.mu.Unlock()
}

func (s *Service) setSnapshot(snapshot Snapshot) {
	previous := s.snapshot.State
	s.snapshot = snapshot
	if previous != snapshot.State {
		if platform, ok := s.session.(sessionStateObserver); ok {
			platform.SetState(snapshot.State)
		}
	}
}

func (s *Service) setState(state string) {
	snapshot := s.snapshot
	snapshot.State = state
	s.setSnapshot(snapshot)
}

func (s *Service) log(level, message string) {
	s.appendLog(logEntry(level, message))
}

func (s *Service) profileName(id string) string {
	for _, profile := range s.store.List() {
		if profile.ID == id {
			return profile.Name
		}
	}
	return ""
}

func (s *Service) logProfile(level, message, profileID, sessionID string) {
	entry := logEntry(level, message)
	entry.ProfileName, entry.SessionID = s.profileName(profileID), sessionID
	s.appendLog(entry)
}

func (s *Service) appendLog(entry LogEntry) {
	s.logs = append(s.logs, entry)
	if len(s.logs) > 500 {
		s.logs = s.logs[len(s.logs)-500:]
	}
}

func stateMessage(state string) string {
	switch state {
	case "connected":
		return "VPN подключён"
	case "reconnecting":
		return "Связь потеряна. Восстановление подключения…"
	default:
		return "Подключение…"
	}
}
