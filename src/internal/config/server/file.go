package server

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"tungo/internal/config/internal/configpath"
	"tungo/internal/protocol"

	noiselib "github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"
)

const (
	publicKeyEnvVar              = "X25519_PUBLIC_KEY"
	privateKeyEnvVar             = "X25519_PRIVATE_KEY"
	publicMLKEM1024KeyEnvVar     = "MLKEM1024_PUBLIC_KEY"
	privateMLKEM1024KeyEnvVar    = "MLKEM1024_PRIVATE_KEY"
	tempConfigurationFilePattern = ".server_configuration-*.json"
)

// File owns the persisted server configuration and its mutations.
type File struct {
	path string
}

// DefaultFile creates a File for the default server configuration path.
func DefaultFile() *File {
	return NewFile(filepath.Join(configpath.Directory(), "server_configuration.json"))
}

// NewFile creates a server configuration file manager for the specified path.
func NewFile(path string) *File {
	return &File{path: path}
}

func (f *File) Path() string {
	return f.path
}

// Prepare makes the configuration ready for the server: it creates the file with
// defaults when it does not exist and adds a key pair when the file has none.
func (f *File) Prepare() error {
	if err := f.createDefaultIfNotExist(); err != nil {
		return err
	}
	var errs []error
	if err := f.ensureKeys(); err != nil {
		errs = append(errs, err)
	}
	if err := f.ensureMLKEMKeys(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// createDefaultIfNotExist writes the default configuration when no file exists.
// A file created concurrently by another process, for example an editor, is kept.
func (f *File) createDefaultIfNotExist() error {
	// Check first so that an existing configuration needs no write access to its directory.
	if _, err := os.Stat(f.path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	err := f.create(*newConfiguration())
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("could not write default configuration: %w", err)
	}
	slog.Info("server configuration created with defaults", "path", f.path)
	return nil
}

// Read reads the existing configuration without creating it.
// It fails with an os.ErrNotExist error when the file does not exist.
func (f *File) Read() (*Configuration, error) {
	data, err := os.ReadFile(f.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("configuration file %q does not exist: %w", f.path, err)
		}
		return nil, fmt.Errorf("configuration file %q is unreadable: %w", f.path, err)
	}

	type configurationWithDeprecatedFields struct {
		Configuration
		FallbackServerAddress string `json:"FallbackServerAddress"`
	}
	var persisted configurationWithDeprecatedFields
	if err := json.Unmarshal(data, &persisted); err != nil {
		return nil, fmt.Errorf("configuration file %q is invalid: %w", f.path, err)
	}

	configuration := persisted.Configuration
	if strings.TrimSpace(configuration.Host) == "" && strings.TrimSpace(persisted.FallbackServerAddress) != "" {
		configuration.Host = strings.TrimSpace(persisted.FallbackServerAddress)
	}
	applyEnvironment(&configuration)
	configuration.applyDefaults()
	if err := validate(configuration); err != nil {
		return nil, fmt.Errorf("configuration file %q is invalid: %w", f.path, err)
	}
	return &configuration, nil
}

// applyEnvironment applies environment variable overrides to the server configuration.
func applyEnvironment(configuration *Configuration) {
	host := strings.TrimSpace(os.Getenv("Host"))
	if host == "" {
		host = strings.TrimSpace(os.Getenv("ServerIP"))
	}
	if host != "" {
		configuration.Host = host
	}
	applyBoolEnvironment("EnableUDP", &configuration.EnableUDP)
	applyBoolEnvironment("EnableTCP", &configuration.EnableTCP)
	applyBoolEnvironment("EnableWS", &configuration.EnableWS)
}

// applyBoolEnvironment applies a valid boolean value from the named environment variable to destination.
func applyBoolEnvironment(name string, destination *bool) {
	value := os.Getenv(name)
	if value == "" {
		return
	}
	if parsed, err := strconv.ParseBool(value); err == nil {
		*destination = parsed
	}
}

// createTemp creates a temporary configuration file.
// On success, the caller is responsible for deleting the temporary file.
func (f *File) createTemp(configuration Configuration) (string, error) {
	if err := os.MkdirAll(filepath.Dir(f.path), 0700); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(configuration, "", "\t")
	if err != nil {
		return "", err
	}
	var success bool
	tmp, err := os.CreateTemp(filepath.Dir(f.path), tempConfigurationFilePattern)
	if err != nil {
		return "", err
	}
	defer func() {
		if !success {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	success = true
	return tmp.Name(), nil
}

func (f *File) create(configuration Configuration) error {
	tmp, err := f.createTemp(configuration)
	if err != nil {
		return fmt.Errorf("could not write a temporary server configuration: %w", err)
	}
	if err := os.Link(tmp, f.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Remove(tmp)
	if err := f.syncDir(); err != nil {
		slog.Warn(
			"server configuration directory was not synced",
			"path", filepath.Dir(f.path),
			"err", err,
		)
	}
	return nil
}

func (f *File) replace(configuration Configuration) error {
	tmp, err := f.createTemp(configuration)
	if err != nil {
		return fmt.Errorf("could not write a temporary server configuration: %w", err)
	}
	if err := os.Rename(tmp, f.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := f.syncDir(); err != nil {
		slog.Warn(
			"server configuration directory was not synced",
			"path", filepath.Dir(f.path),
			"err", err,
		)
	}
	return nil
}

func (f *File) syncDir() error {
	dir, err := os.Open(filepath.Dir(f.path))
	if err != nil {
		return err
	}
	defer func() {
		_ = dir.Close()
	}()
	return dir.Sync()
}

func (f *File) update(change func(*Configuration) error) error {
	configuration, err := f.Read()
	if err != nil {
		return err
	}
	if err := change(configuration); err != nil {
		return err
	}
	return f.replace(*configuration)
}

func (f *File) ensureKeys() error {
	configuration, err := f.Read()
	if err != nil {
		return err
	}
	if len(configuration.X25519PublicKey) == 32 && len(configuration.X25519PrivateKey) == 32 {
		return validateX25519KeyPair(configuration.X25519PublicKey, configuration.X25519PrivateKey)
	}

	public, private, source, err := configuredOrGeneratedKeys()
	if err != nil {
		return err
	}
	defer clear(public)
	defer clear(private)
	if err := validateX25519KeyPair(public, private); err != nil {
		return err
	}
	configuration.X25519PublicKey = append([]byte(nil), public...)
	configuration.X25519PrivateKey = append([]byte(nil), private...)
	if err := f.replace(*configuration); err != nil {
		return err
	}
	slog.Info("server key pair saved", "source", source)
	return nil
}

func (f *File) ensureMLKEMKeys() error {
	configuration, err := f.Read()
	if err != nil {
		return err
	}
	if len(configuration.MLKEMPublicKey) != 0 || len(configuration.MLKEMPrivateKey) != 0 {
		return validateMLKEM1024KeyPair(configuration.MLKEMPublicKey, configuration.MLKEMPrivateKey)
	}
	keypair, source, err := configuredOrGeneratedMLKEMKeys()
	if err != nil {
		return err
	}
	defer clear(keypair.Public)
	defer clear(keypair.Private)
	if err := validateMLKEM1024KeyPair(keypair.Public, keypair.Private); err != nil {
		return err
	}
	configuration.MLKEMPublicKey = append([]byte(nil), keypair.Public...)
	configuration.MLKEMPrivateKey = append([]byte(nil), keypair.Private...)
	if err := f.replace(*configuration); err != nil {
		return err
	}
	slog.Info("server ML-KEM 1024 key pair saved", "source", source)
	return nil
}

func configuredOrGeneratedMLKEMKeys() (noiselib.DHKey, string, error) {
	publicValue := os.Getenv(publicMLKEM1024KeyEnvVar)
	privateValue := os.Getenv(privateMLKEM1024KeyEnvVar)
	if publicValue != "" && privateValue != "" {
		public, publicErr := base64.StdEncoding.DecodeString(publicValue)
		private, privateErr := base64.StdEncoding.DecodeString(privateValue)
		if publicErr == nil &&
			privateErr == nil &&
			len(public) == protocol.MLKEM1024PublicKeyLength &&
			len(private) == protocol.MLKEM1024PrivateKeyLength {
			return noiselib.DHKey{
				Public:  public,
				Private: private,
			}, "environment", nil
		}
		clear(public)
		clear(private)
	}
	keypair, err := noiselib.MLKEM1024.GenerateKeypair()
	if err != nil {
		return noiselib.DHKey{}, "", err
	}
	return keypair, "generated", nil
}

// configuredOrGeneratedKeys returns configured X25519 keys when both environment values decode
// to 32-byte keys; otherwise, it generates a valid key pair. It also reports the key source.
func configuredOrGeneratedKeys() ([]byte, []byte, string, error) {
	publicValue := os.Getenv(publicKeyEnvVar)
	privateValue := os.Getenv(privateKeyEnvVar)
	if publicValue != "" && privateValue != "" {
		public, publicErr := base64.StdEncoding.DecodeString(publicValue)
		private, privateErr := base64.StdEncoding.DecodeString(privateValue)
		if publicErr == nil && privateErr == nil && len(public) == 32 && len(private) == 32 {
			return public, private, "environment", nil
		}
		clear(public)
		clear(private)
	}

	private := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, private); err != nil {
		clear(private)
		return nil, nil, "", fmt.Errorf("failed to generate X25519 private key: %w", err)
	}
	public, err := curve25519.X25519(private, curve25519.Basepoint)
	if err != nil {
		clear(private)
		return nil, nil, "", fmt.Errorf("failed to derive X25519 public key: %w", err)
	}
	return public, private, "generated", nil
}

// validateX25519KeyPair verifies that an X25519 private key derives the supplied public key.
func validateX25519KeyPair(public, private []byte) error {
	derivedPublic, err := curve25519.X25519(private, curve25519.Basepoint)
	if err != nil {
		return fmt.Errorf("invalid X25519 private key: %w", err)
	}
	if !bytes.Equal(public, derivedPublic) {
		return fmt.Errorf("X25519 public key does not match private key")
	}
	return nil
}

func validateMLKEM1024KeyPair(public, private []byte) error {
	keypair, err := noiselib.MLKEM1024.KeypairFromPrivate(private)
	if err != nil {
		return fmt.Errorf("invalid server ML-KEM-1024 private key: %w", err)
	}
	defer clear(keypair.Private)
	if !bytes.Equal(public, keypair.Public) {
		return fmt.Errorf("server ML-KEM-1024 public key does not match private key")
	}
	return nil
}

// Peers returns copies of the allowed peers. Without a configuration file there are no peers yet.
func (f *File) Peers() ([]AllowedPeer, error) {
	configuration, err := f.Read()
	if errors.Is(err, os.ErrNotExist) {
		return []AllowedPeer{}, nil
	}
	if err != nil {
		return nil, err
	}
	return configuration.AllowedPeers, nil
}

func (f *File) SetPeerEnabled(clientID int, enabled bool) error {
	if clientID <= 0 {
		return fmt.Errorf("invalid client id %d", clientID)
	}
	return f.update(func(configuration *Configuration) error {
		for i := range configuration.AllowedPeers {
			if configuration.AllowedPeers[i].ClientID == clientID {
				configuration.AllowedPeers[i].Enabled = enabled
				return nil
			}
		}
		return fmt.Errorf("allowed peer with ClientID %d not found", clientID)
	})
}

func (f *File) RemovePeer(clientID int) error {
	if clientID <= 0 {
		return fmt.Errorf("invalid client id %d", clientID)
	}
	return f.update(func(configuration *Configuration) error {
		for i := range configuration.AllowedPeers {
			if configuration.AllowedPeers[i].ClientID == clientID {
				configuration.AllowedPeers = append(configuration.AllowedPeers[:i], configuration.AllowedPeers[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("allowed peer with ClientID %d not found", clientID)
	})
}
