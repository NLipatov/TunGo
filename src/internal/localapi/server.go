package localapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"reflect"
	"sync"
	"time"

	"tungo/internal/app"
)

type View struct {
	APIVersion int      `json:"api_version"`
	InstanceID string   `json:"instance_id"`
	Revision   uint64   `json:"revision"`
	View       app.View `json:"view"`
}

type Server struct {
	service       *app.Service
	test          bool
	mu            sync.Mutex
	commands      sync.Mutex
	view          View
	clients       map[*peer]bool
	changed       chan struct{}
	stop          chan struct{}
	once          sync.Once
	closing       bool
	lastPublished time.Time
}

type peer struct {
	conn     net.Conn
	server   *Server
	replies  chan Frame
	wake     chan struct{}
	mu       sync.Mutex
	latest   *Frame
	inflight map[uint64]bool
	done     chan struct{}
	once     sync.Once
}

func New(store *app.Store, session app.Session, test bool) *Server {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		panic(err)
	}
	s := &Server{test: test, clients: make(map[*peer]bool), changed: make(chan struct{}, 1), stop: make(chan struct{})}
	s.service = app.NewService(store, session, s.Notify)
	s.view = View{Version, hex.EncodeToString(id[:]), 1, s.service.View()}
	return s
}

func (s *Server) Notify() {
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func (s *Server) Disconnect() { s.service.Disconnect(); s.Notify() }

func (s *Server) publish() {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.service.View()
	if reflect.DeepEqual(v, s.view.View) {
		return
	}
	previous, next := s.view.View, v
	previous.Snapshot.Stats, next.Snapshot.Stats = app.Stats{}, app.Stats{}
	if reflect.DeepEqual(previous, next) && time.Since(s.lastPublished) < time.Second {
		return
	}
	s.lastPublished = time.Now()
	s.view.Revision++
	s.view.View = v
	b, err := Encode(s.view)
	if err != nil {
		return
	}
	for p, ready := range s.clients {
		if !ready {
			continue
		}
		p.mu.Lock()
		p.latest = &Frame{Kind: Event, Opcode: ViewChanged, Body: b}
		p.mu.Unlock()
		select {
		case p.wake <- struct{}{}:
		default:
		}
	}
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-s.stop:
		}
		_ = listener.Close()
	}()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.changed:
				s.publish()
			case <-t.C:
				s.publish()
			}
		}
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.Close()
				return nil
			}
			select {
			case <-s.stop:
				s.Close()
				return nil
			default:
			}
			return err
		}
		p := &peer{conn: conn, server: s, replies: make(chan Frame, QueueCapacity), wake: make(chan struct{}, 1), done: make(chan struct{}), inflight: make(map[uint64]bool)}
		s.mu.Lock()
		if len(s.clients) >= 64 || s.closing {
			s.mu.Unlock()
			conn.Close()
			continue
		}
		s.clients[p] = false
		s.mu.Unlock()
		go p.write()
		go p.read()
	}
}

func (s *Server) Close() {
	s.once.Do(func() { close(s.stop) })
	s.mu.Lock()
	s.closing = true
	for p := range s.clients {
		p.closeTransport()
	}
	s.mu.Unlock()
	s.commands.Lock()
	s.service.Close()
	s.commands.Unlock()
}

func (p *peer) closeTransport() { p.once.Do(func() { close(p.done); _ = p.conn.Close() }) }
func (p *peer) close() {
	p.closeTransport()
	p.server.mu.Lock()
	delete(p.server.clients, p)
	p.server.mu.Unlock()
}

func (p *peer) respond(request Frame, status uint8, value any) bool {
	b, err := Encode(value)
	if err != nil {
		p.closeTransport()
		return false
	}
	select {
	case p.replies <- Frame{Kind: Response, Opcode: request.Opcode, Status: status, ID: request.ID, Body: b}:
		return true
	default:
		p.closeTransport()
		return false
	}
}

func (p *peer) read() {
	defer p.close()
	_ = p.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	ready := false
	for {
		f, err := ReadFrame(p.conn)
		if err != nil || f.Kind != Request {
			return
		}
		p.mu.Lock()
		invalid := p.inflight[f.ID] || len(p.inflight) >= QueueCapacity
		if !invalid {
			p.inflight[f.ID] = true
		}
		p.mu.Unlock()
		if invalid {
			return
		}
		var args struct {
			APIVersion   int                  `json:"api_version"`
			ProfileID    string               `json:"profile_id"`
			Name         string               `json:"name"`
			Content      string               `json:"content"`
			Routing      *app.RoutingSettings `json:"routing"`
			ResetRouting bool                 `json:"reset_routing"`
		}
		if Decode(f.Body, &args) != nil {
			return
		}
		s := p.server
		if !ready {
			if f.Opcode != Hello || args.APIVersion != Version {
				p.respond(f, Failed, app.VpnError{Code: "api_version", Message: "Несовместимая версия IPC."})
				// Give the writer a chance to deliver the version error before closing.
				select {
				case <-p.done:
				case <-time.After(time.Second):
				}
				return
			}
			s.mu.Lock()
			ready = p.respond(f, OK, s.view)
			s.clients[p] = ready
			s.mu.Unlock()
			_ = p.conn.SetReadDeadline(time.Time{})
			continue
		}
		s.commands.Lock()
		s.mu.Lock()
		closing := s.closing
		s.mu.Unlock()
		if closing {
			s.commands.Unlock()
			p.respond(f, Failed, app.VpnError{Code: "closing", Message: "Backend завершает работу."})
			continue
		}
		var operationErr error
		status := OK
		var result any = map[string]any{}
		switch f.Opcode {
		case GetView:
			s.publish()
			s.mu.Lock()
			result = s.view
			s.mu.Unlock()
		case ImportProfile:
			var profile app.ProfileInfo
			profile, operationErr = s.service.ImportProfile(args.Name, []byte(args.Content))
			result = map[string]any{"profile_id": profile.ID}
		case DeleteProfile:
			operationErr = s.service.Delete(args.ProfileID)
		case Connect:
			if s.test {
				operationErr = &app.VpnError{Code: "test_profile", Message: "Реальный VPN отключён в тестовом профиле."}
			} else {
				operationErr = s.service.Connect(args.ProfileID)
				status = Accepted
			}
		case Disconnect:
			if state := s.service.View().Snapshot.State; state != "disconnected" && state != "error" {
				status = Accepted
			}
			s.service.Disconnect()
		case ClearLogs:
			s.service.ClearLogs()
		case SetRouting:
			if args.Routing == nil {
				operationErr = &app.VpnError{Code: "routing_invalid", Message: "Не переданы настройки маршрутизации."}
			} else {
				operationErr = s.service.SaveRouting(*args.Routing, args.ResetRouting)
			}
			if operationErr == nil {
				s.publish()
				s.mu.Lock()
				result = s.view
				s.mu.Unlock()
			}
		case ApplyRouting:
			if s.test {
				operationErr = &app.VpnError{Code: "test_profile", Message: "Реальный VPN отключён в тестовом профиле."}
			} else {
				operationErr = s.service.Reconnect()
				status = Accepted
			}
		case Shutdown:
			s.mu.Lock()
			s.closing = true
			s.mu.Unlock()
			s.service.Close()
			if failure := s.service.View().Snapshot.Error; failure != nil && (failure.Code == "cleanup" || failure.Code == "cleanup_timeout" || failure.Code == "helper_lost") {
				operationErr = failure
				s.mu.Lock()
				s.closing = false
				s.mu.Unlock()
			}
		default:
			operationErr = &app.VpnError{Code: "command", Message: "Неизвестная команда IPC."}
		}
		if operationErr != nil {
			var safe *app.VpnError
			if !errors.As(operationErr, &safe) {
				safe = &app.VpnError{Code: "internal", Message: "Операция не выполнена."}
			}
			status, result = Failed, safe
		}
		p.respond(f, status, result)
		s.publish()
		s.commands.Unlock()
		if f.Opcode == Shutdown && operationErr == nil {
			select {
			case <-p.done:
			case <-time.After(5 * time.Second):
			}
			s.once.Do(func() { close(s.stop) })
			return
		}
	}
}

func (p *peer) write() {
	defer p.close()
	for {
		var f Frame
		select {
		case <-p.done:
			return
		case f = <-p.replies:
		default:
			select {
			case <-p.done:
				return
			case f = <-p.replies:
			case <-p.wake:
				// Replies, especially Hello, precede an unsent snapshot.
				select {
				case f = <-p.replies:
					p.mu.Lock()
					has := p.latest != nil
					p.mu.Unlock()
					if has {
						select {
						case p.wake <- struct{}{}:
						default:
						}
					}
				default:
					p.mu.Lock()
					if p.latest != nil {
						f = *p.latest
						p.latest = nil
					}
					p.mu.Unlock()
				}
			}
		}
		if f.Kind == 0 {
			continue
		}
		_ = p.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if WriteFrame(p.conn, f) != nil {
			return
		}
		if f.Kind == Response {
			p.mu.Lock()
			delete(p.inflight, f.ID)
			p.mu.Unlock()
		}
		if f.Kind == Response && f.Opcode == Shutdown && f.Status == OK {
			return
		}
	}
}
