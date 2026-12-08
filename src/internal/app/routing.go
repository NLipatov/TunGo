package app

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
)

// The preset contains exact package IDs, not prefixes; sources are in docs/LOCAL_API.md.
//
//go:embed routing_preset.json
var routingPresetJSON []byte

type RoutingApp struct {
	Name      string `json:"name"`
	PackageID string `json:"package_id"`
	Category  string `json:"category"`
}

type RoutingSettings struct {
	Revision       uint64   `json:"revision"`
	RUPreset       bool     `json:"ru_preset"`
	BypassPackages []string `json:"bypass_packages"`
	VPNPackages    []string `json:"vpn_packages"`
}

type RoutingView struct {
	Supported       bool            `json:"supported"`
	Settings        RoutingSettings `json:"settings"`
	Preset          []RoutingApp    `json:"preset"`
	AppliedRevision uint64          `json:"applied_revision"`
	Pending         bool            `json:"pending"`
	Error           string          `json:"error"`
}

type routingFile struct {
	Version  int             `json:"version"`
	Settings RoutingSettings `json:"settings"`
}

type appRoutingSession interface{ SupportsAppRouting() bool }
type routingContextKey struct{}

// SessionRouting returns a copy fixed at session start, not current UI settings.
func SessionRouting(ctx context.Context) RoutingSettings {
	settings, _ := ctx.Value(routingContextKey{}).(RoutingSettings)
	return cloneRouting(settings)
}

func DefaultRouting() RoutingSettings {
	return RoutingSettings{Revision: 1, RUPreset: true, BypassPackages: []string{}, VPNPackages: []string{}}
}

func RoutingPreset() []RoutingApp {
	var apps []RoutingApp
	if err := json.Unmarshal(routingPresetJSON, &apps); err != nil {
		panic("invalid embedded Android routing preset")
	}
	return apps
}

func (r RoutingSettings) ExcludedPackages() []string {
	packages := slices.Clone(r.BypassPackages)
	if r.RUPreset {
		for _, app := range RoutingPreset() {
			packages = append(packages, app.PackageID)
		}
	}
	packages = slices.DeleteFunc(packages, func(id string) bool { return slices.Contains(r.VPNPackages, id) })
	slices.Sort(packages)
	return slices.Compact(packages)
}

func cloneRouting(r RoutingSettings) RoutingSettings {
	r.BypassPackages = append([]string{}, r.BypassPackages...)
	r.VPNPackages = append([]string{}, r.VPNPackages...)
	return r
}

var packageID = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$`)

func normalizeRouting(r RoutingSettings) (RoutingSettings, error) {
	if r.Revision == 0 || r.Revision > 1<<63-1 || len(r.BypassPackages)+len(r.VPNPackages) > 512 {
		return r, operationError("routing_invalid", "Недопустимые настройки маршрутизации (не более 512 личных правил).")
	}
	r = cloneRouting(r)
	for _, list := range [][]string{r.BypassPackages, r.VPNPackages} {
		for _, id := range list {
			if len(id) > 255 || !packageID.MatchString(id) {
				return r, operationError("routing_invalid", "Выберите приложение с корректным идентификатором пакета. Маски не поддерживаются.")
			}
		}
		slices.Sort(list)
	}
	r.BypassPackages, r.VPNPackages = slices.Compact(r.BypassPackages), slices.Compact(r.VPNPackages)
	for _, id := range r.BypassPackages {
		if slices.Contains(r.VPNPackages, id) {
			return r, operationError("routing_invalid", "Для одного приложения нельзя задать два разных маршрута.")
		}
	}
	return r, nil
}

func (s *Store) loadRouting() {
	s.routing = DefaultRouting()
	path := filepath.Join(s.directory, "routing.json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil || !info.Mode().IsRegular() || !privateProfileFile(info) || info.Size() > 256*1024 {
		s.routingError = operationError("routing_storage", "Не удалось безопасно прочитать настройки маршрутизации. Исходный файл не изменён.")
		return
	}
	raw, err := os.ReadFile(path)
	var file routingFile
	if err == nil {
		err = json.Unmarshal(raw, &file)
	}
	var settings RoutingSettings
	if err == nil && file.Version == 1 {
		settings, err = normalizeRouting(file.Settings)
	} else if err == nil {
		err = errors.New("routing version")
	}
	if err != nil {
		s.routingError = operationError("routing_corrupt", "Настройки маршрутизации повреждены. Сбросьте их явно; профили сохранены.")
		return
	}
	s.routing = settings
}

func (s *Store) saveRouting(settings RoutingSettings) error {
	raw, err := json.Marshal(routingFile{Version: 1, Settings: settings})
	if err != nil {
		return operationError("routing_storage", "Не удалось подготовить настройки маршрутизации.")
	}
	f, err := os.CreateTemp(s.directory, ".routing-*")
	if err != nil {
		return operationError("routing_storage", "Не удалось сохранить настройки маршрутизации.")
	}
	defer os.Remove(f.Name())
	err = f.Chmod(0600)
	if err == nil {
		var n int
		n, err = f.Write(raw)
		if err == nil && n != len(raw) {
			err = io.ErrShortWrite
		}
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(s.directory, "routing.json"))
	}
	if err != nil {
		return operationError("routing_storage", "Не удалось сохранить маршрутизацию. Предыдущие настройки не изменены.")
	}
	s.routing, s.routingError = cloneRouting(settings), nil
	return nil
}

func (s *Service) routingSupported() bool {
	platform, ok := s.session.(appRoutingSession)
	return ok && platform.SupportsAppRouting()
}

func (s *Service) routingView() RoutingView {
	v := RoutingView{Supported: s.routingSupported(), Settings: cloneRouting(s.store.routing), Preset: []RoutingApp{}, AppliedRevision: s.routingApplied}
	if v.Supported {
		v.Preset = RoutingPreset()
		if s.store.routingError != nil {
			v.Error = s.store.routingError.Error()
		}
	}
	v.Pending = s.cancel != nil && (s.routingRestart != "" || !slices.Equal(s.routingSession.ExcludedPackages(), v.Settings.ExcludedPackages()))
	return v
}

// SaveRouting persists settings and restarts an active tunnel if exclusions change.
// Edits during cleanup are coalesced into the replacement session.
func (s *Service) SaveRouting(settings RoutingSettings, reset bool) error {
	s.mu.Lock()
	defer func() {
		s.mu.Unlock()
		s.changed()
	}()
	if !s.routingSupported() {
		return operationError("routing_unsupported", "Разделение по приложениям доступно только на Android.")
	}
	if settings.Revision != s.store.routing.Revision {
		return operationError("routing_conflict", "Маршрутизация уже изменилась. Обновите экран и повторите выбор.")
	}
	if s.store.routingError != nil && !reset {
		return s.store.routingError
	}
	if reset {
		settings = DefaultRouting()
		settings.Revision = s.store.routing.Revision
	}
	next, err := normalizeRouting(settings)
	if err != nil {
		return err
	}
	if next.Revision == 1<<63-1 {
		return operationError("routing_revision", "Достигнут предел ревизий маршрутизации. Настройки не изменены.")
	}
	next.Revision++
	if err := s.store.saveRouting(next); err != nil {
		return err
	}
	// Do not log package identifiers or the installed application catalogue.
	s.log("info", "Настройки маршрутизации сохранены")
	if s.cancel != nil && !slices.Equal(s.routingSession.ExcludedPackages(), next.ExcludedPackages()) && (s.snapshot.State != "disconnecting" || s.routingRestart != "") {
		s.routingRestart = s.snapshot.ProfileID
		if s.snapshot.State != "disconnecting" {
			s.logProfile("info", "Применяем маршрутизацию: автоматическое переподключение VPN", s.snapshot.ProfileID, s.snapshot.SessionID)
			s.setState("disconnecting")
			s.cancel()
		}
	}
	return nil
}

// Reconnect waits for cleanup before connecting the same profile.
func (s *Service) Reconnect() error {
	s.mu.Lock()
	if !s.routingSupported() || s.cancel == nil || s.snapshot.State == "disconnecting" {
		s.mu.Unlock()
		return operationError("routing_inactive", "Для применения правил подключите VPN заново.")
	}
	id := s.snapshot.ProfileID
	s.mu.Unlock()
	s.Close()
	return s.Connect(id)
}
