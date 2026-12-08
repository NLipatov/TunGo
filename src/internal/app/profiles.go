package app

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"

	clientconfig "tungo/internal/config/client"
	"tungo/internal/config/settings"
)

const MaxImportBytes = 1024 * 1024

type savedProfile struct {
	Info   ProfileInfo                `json:"info"`
	Config clientconfig.Configuration `json:"configuration"`
}

type profileFile struct {
	Version  int            `json:"version"`
	Profiles []savedProfile `json:"profiles"`
}

type Store struct {
	directory    string
	profiles     []savedProfile
	routing      RoutingSettings
	routingError *VpnError
}

func OpenStore(directory string) (*Store, error) {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, operationError("storage", "Не удалось открыть хранилище профилей.")
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, operationError("storage", "Хранилище профилей должно быть обычным каталогом.")
	}
	if err := protectStorageDirectory(directory); err != nil {
		return nil, operationError("storage", "Не удалось защитить хранилище профилей.")
	}
	s := &Store{directory: directory, profiles: []savedProfile{}}
	s.loadRouting()
	path := filepath.Join(directory, "profiles.json")
	if info, err := os.Lstat(path); err == nil && (!info.Mode().IsRegular() || !privateProfileFile(info)) {
		return nil, operationError("storage", "Небезопасные права файла профилей. Требуется доступ только владельцу (0600).")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, operationError("storage", "Не удалось прочитать профили.")
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, operationError("storage", "Не удалось прочитать профили.")
	}
	var file profileFile
	if json.Unmarshal(data, &file) != nil || file.Version != 1 {
		return nil, operationError("storage_corrupt", "Хранилище профилей повреждено. Файл сохранён без изменений.")
	}
	ids := map[string]bool{}
	for _, p := range file.Profiles {
		if p.Info.ID == "" || ids[p.Info.ID] {
			return nil, operationError("storage_corrupt", "Повреждены идентификаторы профилей.")
		}
		ids[p.Info.ID] = true
		raw, _ := json.Marshal(p.Config)
		config, err := parseProfile(raw)
		if err != nil {
			return nil, operationError("storage_corrupt", "Сохранённый профиль повреждён. Исходный файл не изменён.")
		}
		p.Config = config
		p.Info = profileInfo(p.Info.ID, p.Info.Name, config)
		s.profiles = append(s.profiles, p)
	}
	return s, nil
}

func (s *Store) List() []ProfileInfo {
	result := make([]ProfileInfo, 0, len(s.profiles))
	for _, p := range s.profiles {
		result = append(result, p.Info)
	}
	return result
}

func (s *Store) Configuration(id string) (clientconfig.Configuration, error) {
	for _, p := range s.profiles {
		if p.Info.ID == id {
			return p.Config, nil
		}
	}
	return clientconfig.Configuration{}, operationError("profile_missing", "Профиль не найден. Выберите другой профиль.")
}

func (s *Store) Import(name string, raw []byte) (ProfileInfo, error) {
	config, err := parseProfile(raw)
	if err != nil {
		return ProfileInfo{}, err
	}
	for _, p := range s.profiles {
		if slices.Equal(p.Config.ClientPublicKey, config.ClientPublicKey) && slices.Equal(p.Config.X25519PublicKey, config.X25519PublicKey) {
			return ProfileInfo{}, operationError("duplicate", "Этот профиль уже добавлен.")
		}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = profileInfo("", "", config).Endpoint
	}
	if len([]rune(name)) > 80 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return ProfileInfo{}, operationError("name", "Название должно содержать не более 80 символов без управляющих знаков.")
	}
	id, err := randomID()
	if err != nil {
		return ProfileInfo{}, operationError("storage", "Не удалось создать идентификатор профиля.")
	}
	info := profileInfo(id, name, config)
	next := append(slices.Clone(s.profiles), savedProfile{info, config})
	if err := s.save(next); err != nil {
		return ProfileInfo{}, err
	}
	s.profiles = next
	return info, nil
}

func (s *Store) Delete(id string) error {
	i := slices.IndexFunc(s.profiles, func(p savedProfile) bool { return p.Info.ID == id })
	if i < 0 {
		return operationError("profile_missing", "Профиль не найден.")
	}
	next := slices.Delete(slices.Clone(s.profiles), i, i+1)
	if err := s.save(next); err != nil {
		return err
	}
	s.profiles = next
	return nil
}

func ReadImport(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, operationError("import_read", "Не удалось открыть выбранный файл.")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxImportBytes+1))
	if err != nil || len(data) > MaxImportBytes {
		return nil, operationError("import_size", "Не удалось прочитать JSON (максимум 1 МиБ).")
	}
	return data, nil
}

func parseProfile(raw []byte) (clientconfig.Configuration, error) {
	if len(raw) > MaxImportBytes {
		return clientconfig.Configuration{}, operationError("import_size", "Профиль превышает 1 МиБ.")
	}
	config, err := clientconfig.Decode(raw)
	if err != nil {
		return config, operationError("invalid_profile", "Некорректный JSON TunGo: проверьте ClientID, ключи, адрес сервера и сетевые настройки.")
	}
	if config.Protocol != settings.WSS {
		return config, operationError("unsupported_transport", "Первая версия приложения поддерживает профили WSS.")
	}
	// DNS values become scutil tokens; reject zone IDs and normalize whitespace.
	for _, resolvers := range [][]string{config.WSSettings.DNSv4, config.WSSettings.DNSv6} {
		for index, raw := range resolvers {
			address, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil || address.Zone() != "" {
				return config, operationError("invalid_dns", "DNS должен содержать IP-адреса без zone ID.")
			}
			resolvers[index] = address.String()
		}
	}
	key, err := ecdh.X25519().NewPrivateKey(config.ClientPrivateKey)
	if err != nil || !slices.Equal(key.PublicKey().Bytes(), config.ClientPublicKey) {
		return config, operationError("invalid_keys", "Открытый и закрытый ключи клиента не соответствуют друг другу.")
	}
	return config, nil
}

func profileInfo(id, name string, c clientconfig.Configuration) ProfileInfo {
	host := c.WSSettings.Server.Domain
	if host == "" {
		host = c.WSSettings.Server.IPv4
	}
	if host == "" {
		host = c.WSSettings.Server.IPv6
	}
	endpoint := "wss://" + net.JoinHostPort(host, strconv.Itoa(c.WSSettings.Port)) + "/ws"
	return ProfileInfo{id, name, endpoint, "wss"}
}

func (s *Store) save(profiles []savedProfile) error {
	data, err := json.Marshal(profileFile{1, profiles})
	if err != nil {
		return operationError("storage", "Не удалось подготовить профили к сохранению.")
	}
	f, err := os.CreateTemp(s.directory, ".profiles-*")
	if err != nil {
		return operationError("storage", "Не удалось сохранить профили.")
	}
	defer os.Remove(f.Name())
	err = f.Chmod(0600)
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(s.directory, "profiles.json"))
	}
	if err != nil {
		return operationError("storage", "Не удалось сохранить профили. Предыдущие данные не изменены.")
	}
	return nil
}

func randomID() (string, error) {
	var data [16]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(data[:]), nil
}
