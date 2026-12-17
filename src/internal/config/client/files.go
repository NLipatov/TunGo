package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"

	"tungo/internal/config/internal/configpath"
)

// Configurations owns the active client configuration and its named alternatives.
type Configurations struct {
	activePath  string
	activeMu    sync.Mutex
	activeCache *Configuration
	memoryOnly  bool
}

// MaxNameLength is the maximum length of a new configuration name.
const MaxNameLength = 16

// ValidateName checks new configuration names. Existing names remain usable
// through List, Activate, and Delete under the original path restrictions.
func ValidateName(name string) error {
	if len(name) == 0 || len(name) > MaxNameLength || strings.IndexFunc(name, func(r rune) bool {
		return (r < 'a' || r > 'z') &&
			(r < 'A' || r > 'Z') &&
			(r < '0' || r > '9') &&
			r != '_' &&
			r != '-'
	}) >= 0 {
		return fmt.Errorf("configuration name must be 1-%d characters using only A-Z, a-z, 0-9, _ or -", MaxNameLength)
	}
	return nil
}

// Files returns the client configurations stored at the platform-specific system path.
func Files() *Configurations {
	return NewConfigurations(configpath.Directory())
}

// NewConfigurations returns the client configurations stored in directory.
func NewConfigurations(directory string) *Configurations {
	return &Configurations{
		activePath: filepath.Join(directory, "client_configuration.json"),
	}
}

// NewStaticConfigurations uses an already decoded configuration without reading
// or writing system configuration files. GUI sessions never participate in CLI failover.
func NewStaticConfigurations(configuration Configuration) *Configurations {
	return &Configurations{activeCache: &configuration, memoryOnly: true}
}

// Decode parses, normalizes and validates the existing TunGo configuration format.
func Decode(data []byte) (Configuration, error) {
	return decode(data)
}

// Active returns, defaults, normalizes, and validates the active client configuration.
func (c *Configurations) Active() (*Configuration, error) {
	c.activeMu.Lock()
	defer c.activeMu.Unlock()
	if c.activeCache != nil {
		return c.activeCache, nil
	}
	data, err := os.ReadFile(c.activePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("client configuration %q does not exist: %w", c.activePath, err)
		}
		return nil, fmt.Errorf("failed to read client configuration %q: %w", c.activePath, err)
	}
	configuration, err := decode(data)
	if err != nil {
		return nil, fmt.Errorf("invalid client configuration %q: %w", c.activePath, err)
	}
	c.activeCache = &configuration
	return c.activeCache, nil
}

// List returns the names of saved alternatives. The active configuration is excluded.
func (c *Configurations) List() ([]string, error) {
	if c.memoryOnly {
		return nil, nil
	}
	entries, err := os.ReadDir(filepath.Dir(c.activePath))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	prefix := filepath.Base(c.activePath) + "."
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name, ok := strings.CutPrefix(entry.Name(), prefix)
		if !ok || name == "" {
			continue
		}
		names = append(names, name)
	}
	return names, nil
}

// Import validates and stores a named client configuration.
func (c *Configurations) Import(name, rawJSON string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	path, err := c.alternativePath(name)
	if err != nil {
		return err
	}
	configuration, err := decode([]byte(strings.TrimFunc(rawJSON, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf)
	})))
	if err != nil {
		return fmt.Errorf("invalid client configuration: %w", err)
	}
	return save(path, configuration)
}

// Activate replaces the active configuration with the named alternative.
func (c *Configurations) Activate(name string) error {
	c.activeMu.Lock()
	defer c.activeMu.Unlock()
	path, err := c.alternativePath(name)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read client configuration %q: %w", name, err)
	}
	configuration, err := decode(data)
	if err != nil {
		return fmt.Errorf("invalid client configuration %q: %w", name, err)
	}
	if err := save(c.activePath, configuration); err != nil {
		return err
	}
	c.activeCache = &configuration
	return nil
}

// Delete removes the named alternative.
func (c *Configurations) Delete(name string) error {
	path, err := c.alternativePath(name)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

func (c *Configurations) Read(name string) ([]byte, error) {
	path, err := c.alternativePath(name)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

func (c *Configurations) alternativePath(name string) (string, error) {
	if c.memoryOnly {
		return "", errors.New("in-memory configurations are read-only")
	}
	if name == "" || name == "." || name == ".." ||
		strings.ContainsAny(name, "/\\:\x00") {
		return "", fmt.Errorf("invalid configuration name %q", name)
	}
	return c.activePath + "." + name, nil
}

// decode parses, defaults, normalizes, and validates a client configuration from JSON data.
func decode(data []byte) (Configuration, error) {
	var configuration Configuration
	if err := json.Unmarshal(data, &configuration); err != nil {
		return Configuration{}, err
	}
	if err := configuration.applyDefaults(); err != nil {
		return Configuration{}, err
	}
	if err := validate(configuration); err != nil {
		return Configuration{}, err
	}
	return configuration, nil
}

func save(path string, configuration Configuration) error {
	data, err := json.MarshalIndent(configuration, "", "\t")
	if err != nil {
		return fmt.Errorf("failed to marshal client configuration: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("failed to create client configuration directory: %w", err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write client configuration %q: %w", path, err)
	}
	return nil
}
