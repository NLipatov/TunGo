package client

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"tungo/internal/config/settings"
)

func validTestConfiguration() Configuration {
	return Configuration{
		ClientID: 1,
		UDPSettings: settings.Settings{
			Network: settings.Network{
				TunName:    "tun0",
				Server:     settings.Host{IPv4: "127.0.0.1"},
				Port:       9090,
				IPv4Subnet: netip.MustParsePrefix("10.0.1.0/24"),
			},
			Protocol: settings.UDP,
		},
		X25519PublicKey:  make([]byte, 32),
		ClientPublicKey:  make([]byte, 32),
		ClientPrivateKey: make([]byte, 32),
		Protocol:         settings.UDP,
	}
}

func writeConfiguration(t *testing.T, path string, configuration Configuration) {
	t.Helper()
	data, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestDecodeForStaticConfigurations(t *testing.T) {
	configuration := validTestConfiguration()
	configuration.TunnelRoutesV4 = []string{"192.0.2.42/24"}
	raw, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.UDPSettings.MTU != settings.DefaultMTU ||
		!slices.Equal(decoded.TunnelRoutesV4, []string{"192.0.2.0/24", "1.1.1.1/32", "8.8.8.8/32"}) {
		t.Fatal("Decode did not apply defaults and normalize routes")
	}
	active, err := decoded.ActiveSettings()
	if err != nil || !active.IPv4.IsValid() {
		t.Fatalf("decoded configuration has no derived client address: %v", err)
	}
	configurations := NewStaticConfigurations(decoded)
	got, err := configurations.Active()
	if err != nil || !reflect.DeepEqual(got, &decoded) {
		t.Fatalf("Active() did not preserve the decoded configuration: %v", err)
	}
	if configurations.activePath != "" {
		t.Fatal("static configuration acquired a filesystem path")
	}
	for _, invalid := range []string{"{", "{}"} {
		if _, err := Decode([]byte(invalid)); err == nil {
			t.Fatalf("Decode(%q) accepted invalid input", invalid)
		}
	}
}

func TestStaticConfigurationsDoNotReadOrModifyFiles(t *testing.T) {
	raw, err := json.Marshal(validTestConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	configurations := NewStaticConfigurations(decoded)
	// Set a file path to catch accidental filesystem access in memory-only mode.
	configurations.activePath = filepath.Join(t.TempDir(), "client_configuration.json")
	for _, path := range []string{configurations.activePath, configurations.activePath + ".office"} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if listed, err := configurations.List(); err != nil || len(listed) != 0 {
		t.Fatalf("static source listed failover files: %v, %v", listed, err)
	}
	for _, operation := range []struct {
		name string
		call func() error
	}{
		{"Import", func() error { return configurations.Import("new", string(raw)) }},
		{"Activate", func() error { return configurations.Activate("office") }},
		{"Delete", func() error { return configurations.Delete("office") }},
		{"Read", func() error { _, err := configurations.Read("office"); return err }},
	} {
		if err := operation.call(); err == nil || !strings.Contains(err.Error(), "in-memory") {
			t.Fatalf("%s() did not reject file access: %v", operation.name, err)
		}
	}
	active, err := configurations.Active()
	if err != nil || !reflect.DeepEqual(active, &decoded) {
		t.Fatalf("file operations changed the active configuration: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(configurations.activePath))
	if err != nil || len(entries) != 2 {
		t.Fatalf("file operations changed the directory: %v, %v", entries, err)
	}
	for _, path := range []string{configurations.activePath, configurations.activePath + ".office"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != string(raw) {
			t.Fatalf("file operations changed %s: %v", path, err)
		}
	}
}

func TestConfigurationsActiveAppliesDefaultsAndValidates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client_configuration.json")
	writeConfiguration(t, path, validTestConfiguration())

	configuration, err := (&Configurations{activePath: path}).Active()
	if err != nil {
		t.Fatal(err)
	}
	if configuration.UDPSettings.MTU != settings.DefaultMTU {
		t.Fatalf("MTU = %d, want %d", configuration.UDPSettings.MTU, settings.DefaultMTU)
	}
	if want := []string{"1.1.1.1", "8.8.8.8"}; !slices.Equal(configuration.UDPSettings.DNSv4, want) {
		t.Fatalf("DNSv4 = %v, want %v", configuration.UDPSettings.DNSv4, want)
	}
	if len(configuration.UDPSettings.DNSv6) != 0 {
		t.Fatalf("DNSv6 = %v, want no IPv6 resolvers", configuration.UDPSettings.DNSv6)
	}
	active, err := configuration.ActiveSettings()
	if err != nil {
		t.Fatal(err)
	}
	if !active.IPv4.IsValid() {
		t.Fatal("active client address was not derived")
	}
}

func TestConfigurationsActiveErrors(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		_, err := (&Configurations{activePath: filepath.Join(t.TempDir(), "missing.json")}).Active()
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("error = %v, want os.ErrNotExist", err)
		}
	})
	t.Run("invalid JSON", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "client_configuration.json")
		if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := (&Configurations{activePath: path}).Active(); err == nil {
			t.Fatal("expected decode error")
		}
	})
	t.Run("invalid configuration", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "client_configuration.json")
		writeConfiguration(t, path, Configuration{})
		if _, err := (&Configurations{activePath: path}).Active(); err == nil || !strings.Contains(err.Error(), "invalid client configuration") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		_, err := (&Configurations{activePath: t.TempDir()}).Active()
		if err == nil || !strings.Contains(err.Error(), "failed to read client configuration") {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestConfigurationsActiveCachesUntilActivation(t *testing.T) {
	configurations := NewConfigurations(t.TempDir())
	writeConfiguration(t, configurations.activePath, validTestConfiguration())
	next := validTestConfiguration()
	next.ClientID = 2
	next.UDPSettings.Port = 9091
	writeConfiguration(t, configurations.activePath+".next", next)

	initial, err := configurations.Active()
	if err != nil {
		t.Fatal(err)
	}
	wantInitial := *initial
	if err := os.WriteFile(configurations.activePath, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	cached, err := configurations.Active()
	if err != nil || !reflect.DeepEqual(*cached, wantInitial) {
		t.Fatalf("Active() after external file change = %+v, %v; want cached configuration", cached, err)
	}

	if err := configurations.Activate("next"); err != nil {
		t.Fatal(err)
	}
	// Activate must populate the cache without requiring another disk read.
	if err := os.Remove(configurations.activePath); err != nil {
		t.Fatal(err)
	}
	active, err := configurations.Active()
	if err != nil {
		t.Fatal(err)
	}
	if active.ClientID != next.ClientID || active.UDPSettings.Port != next.UDPSettings.Port {
		t.Fatalf("Active() after activation = %+v, want next configuration", active)
	}
	if initial.ClientID != 1 || initial.UDPSettings.Port != 9090 {
		t.Fatal("activation changed a previously returned configuration")
	}
}

func TestConfigurationsActiveRetriesAfterError(t *testing.T) {
	configurations := NewConfigurations(t.TempDir())
	if _, err := configurations.Active(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Active() error = %v, want os.ErrNotExist", err)
	}
	if err := os.WriteFile(configurations.activePath, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	var syntaxError *json.SyntaxError
	if _, err := configurations.Active(); !errors.As(err, &syntaxError) {
		t.Fatalf("Active() error = %v, want JSON syntax error", err)
	}
	writeConfiguration(t, configurations.activePath, validTestConfiguration())
	active, err := configurations.Active()
	if err != nil || active.ClientID != 1 {
		t.Fatalf("Active() after repairing the file = %+v, %v", active, err)
	}
}

func TestConfigurationsConcurrentActiveAndActivate(t *testing.T) {
	configurations := NewConfigurations(t.TempDir())
	names := []string{"a", "b"}
	want := make([]Configuration, len(names))
	for i, name := range names {
		configuration := validTestConfiguration()
		configuration.ClientID = i + 1
		configuration.UDPSettings.Port = 9090 + i
		path := configurations.activePath + "." + name
		writeConfiguration(t, path, configuration)
		var err error
		want[i], err = decodeFile(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	// Leave the cache empty so the readers also exercise concurrent first loads.
	writeConfiguration(t, configurations.activePath, validTestConfiguration())
	start := make(chan struct{})
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			<-start
			for {
				select {
				case <-stop:
					return
				default:
				}
				active, err := configurations.Active()
				if err != nil {
					t.Errorf("concurrent Active(): %v", err)
					return
				}
				if !reflect.DeepEqual(*active, want[0]) && !reflect.DeepEqual(*active, want[1]) {
					t.Errorf("Active() returned an inconsistent configuration: %+v", active)
					return
				}
			}
		}()
	}
	defer func() {
		close(stop)
		readers.Wait()
	}()
	close(start)
	for i := range 32 {
		index := i % len(names)
		if err := configurations.Activate(names[index]); err != nil {
			t.Fatal(err)
		}
		active, err := configurations.Active()
		if err != nil || !reflect.DeepEqual(*active, want[index]) {
			t.Fatalf("Active() after activating %q = %+v, %v", names[index], active, err)
		}
	}
}

func TestConfigurationsActiveNormalizesTunnelRoutes(t *testing.T) {
	configuration := validTestConfiguration()
	configuration.TunnelRoutesV4 = []string{
		"10.20.1.99/24", "192.0.2.42/24", "10.20.1.0/24", "192.0.2.42/24",
	}
	configuration.TunnelRoutesV6 = []string{
		"2001:db8:2::99/64", "2001:db8:1::42/64", "2001:0db8:0002::/64", "2001:db8:1::42/64",
	}
	path := filepath.Join(t.TempDir(), "client_configuration.json")
	writeConfiguration(t, path, configuration)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	loaded, err := (&Configurations{activePath: path}).Active()
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"10.20.1.0/24", "192.0.2.0/24", "1.1.1.1/32", "8.8.8.8/32"}; !slices.Equal(loaded.TunnelRoutesV4, want) {
		t.Errorf("TunnelRoutesV4 = %v, want %v", loaded.TunnelRoutesV4, want)
	}
	if want := []string{"2001:db8:2::/64", "2001:db8:1::/64"}; !slices.Equal(loaded.TunnelRoutesV6, want) {
		t.Errorf("TunnelRoutesV6 = %v, want %v", loaded.TunnelRoutesV6, want)
	}
	persisted, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(persisted) != string(original) {
		t.Fatal("loading the active configuration rewrote the file")
	}
}

func TestConfigurationsActiveExpandsDefaultTunnelRoutes(t *testing.T) {
	for _, tt := range []struct {
		name   string
		v4     []string
		v6     []string
		wantV4 []string
		wantV6 []string
	}{
		{
			name:   "missing lists",
			wantV4: []string{"0.0.0.0/1", "128.0.0.0/1"},
			wantV6: []string{"::/1", "8000::/1"},
		},
		{
			name:   "default prefixes",
			v4:     []string{"0.0.0.0/0"},
			v6:     []string{"::/0"},
			wantV4: []string{"0.0.0.0/1", "128.0.0.0/1"},
			wantV6: []string{"::/1", "8000::/1"},
		},
		{
			name:   "default prefixes with host bits",
			v4:     []string{"203.0.113.42/0"},
			v6:     []string{"2001:db8::42/0"},
			wantV4: []string{"0.0.0.0/1", "128.0.0.0/1"},
			wantV6: []string{"::/1", "8000::/1"},
		},
		{
			name:   "default prefix after explicit halves",
			v4:     []string{"128.0.0.0/1", "0.0.0.0/0", "0.0.0.0/1", "0.0.0.0/0"},
			v6:     []string{"8000::/1", "::/0", "::/1", "::/0"},
			wantV4: []string{"0.0.0.0/1", "128.0.0.0/1"},
			wantV6: []string{"::/1", "8000::/1"},
		},
		{
			name:   "default prefix replaces other prefixes",
			v4:     []string{"192.0.2.42/24", "0.0.0.0/0", "198.51.100.42/24"},
			v6:     []string{"2001:db8:1::42/64", "::/0", "2001:db8:2::42/64"},
			wantV4: []string{"0.0.0.0/1", "128.0.0.0/1"},
			wantV6: []string{"::/1", "8000::/1"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			configuration := validTestConfiguration()
			configuration.TunnelRoutesV4 = tt.v4
			configuration.TunnelRoutesV6 = tt.v6
			path := filepath.Join(t.TempDir(), "client_configuration.json")
			writeConfiguration(t, path, configuration)

			loaded, err := (&Configurations{activePath: path}).Active()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(loaded.TunnelRoutesV4, tt.wantV4) {
				t.Errorf("TunnelRoutesV4 = %v, want %v", loaded.TunnelRoutesV4, tt.wantV4)
			}
			if !slices.Equal(loaded.TunnelRoutesV6, tt.wantV6) {
				t.Errorf("TunnelRoutesV6 = %v, want %v", loaded.TunnelRoutesV6, tt.wantV6)
			}
		})
	}
}

func TestConfigurationsEmptyTunnelRoutes(t *testing.T) {
	for _, tt := range []struct {
		name   string
		dns4   []string
		dns6   []string
		wantV4 []string
		wantV6 []string
	}{
		{
			name:   "default DNS needs host routes",
			wantV4: []string{"1.1.1.1/32", "8.8.8.8/32"},
			wantV6: []string{"2606:4700:4700::1111/128", "2001:4860:4860::8888/128"},
		},
		{
			name:   "DNS inside TUN subnets keeps empty lists",
			dns4:   []string{"10.0.1.1"},
			dns6:   []string{"fd00::1"},
			wantV4: []string{},
			wantV6: []string{},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			configuration := validTestConfiguration()
			configuration.UDPSettings.IPv6Subnet = netip.MustParsePrefix("fd00::/64")
			configuration.UDPSettings.DNSv4, configuration.UDPSettings.DNSv6 = tt.dns4, tt.dns6
			configuration.TunnelRoutesV4, configuration.TunnelRoutesV6 = []string{}, []string{}
			data, err := json.Marshal(configuration)
			if err != nil {
				t.Fatal(err)
			}
			configurations := &Configurations{activePath: filepath.Join(t.TempDir(), "client_configuration.json")}
			if err := configurations.Import("empty", string(data)); err != nil {
				t.Fatal(err)
			}
			if err := configurations.Activate("empty"); err != nil {
				t.Fatal(err)
			}
			loaded, err := configurations.Active()
			if err != nil {
				t.Fatal(err)
			}
			if loaded.TunnelRoutesV4 == nil || !slices.Equal(loaded.TunnelRoutesV4, tt.wantV4) {
				t.Errorf("TunnelRoutesV4 = %#v, want %#v", loaded.TunnelRoutesV4, tt.wantV4)
			}
			if loaded.TunnelRoutesV6 == nil || !slices.Equal(loaded.TunnelRoutesV6, tt.wantV6) {
				t.Errorf("TunnelRoutesV6 = %#v, want %#v", loaded.TunnelRoutesV6, tt.wantV6)
			}
		})
	}
}

func TestConfigurationsActiveRejectsInvalidTunnelRoutes(t *testing.T) {
	customV4 := []string{"192.0.2.0/24"}
	customV6 := []string{"2001:db8::/64"}
	for _, tt := range []struct {
		name    string
		v4      []string
		v6      []string
		wantErr string
	}{
		{name: "missing prefix length", v4: []string{"192.0.2.0/24", "10.0.0.0"}, v6: customV6, wantErr: `TunnelRoutesV4[1] "10.0.0.0" is not a valid prefix`},
		{name: "IPv4 prefix length out of range", v4: []string{"10.0.0.0/33"}, v6: customV6, wantErr: `TunnelRoutesV4[0] "10.0.0.0/33" is not a valid prefix`},
		{name: "IPv6 prefix length out of range", v4: customV4, v6: []string{"2001:db8::/129"}, wantErr: `TunnelRoutesV6[0] "2001:db8::/129" is not a valid prefix`},
		{name: "stray separator", v4: []string{"10.0.0.0/8,"}, v6: customV6, wantErr: `TunnelRoutesV4[0] "10.0.0.0/8," is not a valid prefix`},
		{name: "IPv6 in IPv4 list", v4: customV6, v6: customV6, wantErr: `TunnelRoutesV4[0] "2001:db8::/64" is not a prefix of this address family`},
		{name: "IPv4 in IPv6 list", v4: customV4, v6: customV4, wantErr: `TunnelRoutesV6[0] "192.0.2.0/24" is not a prefix of this address family`},
		{name: "mapped IPv4 in IPv4 list", v4: []string{"::ffff:192.0.2.0/120"}, v6: customV6, wantErr: `TunnelRoutesV4[0] "::ffff:192.0.2.0/120" is not a prefix of this address family`},
		{name: "mapped IPv4 in IPv6 list", v4: customV4, v6: []string{"::ffff:192.0.2.0/120"}, wantErr: `TunnelRoutesV6[0] "::ffff:192.0.2.0/120" is not a prefix of this address family`},
		{name: "invalid entry before default prefix", v4: []string{"bad CIDR", "0.0.0.0/0"}, v6: customV6, wantErr: `TunnelRoutesV4[0] "bad CIDR" is not a valid prefix`},
		{name: "invalid entry after default prefix", v4: []string{"0.0.0.0/0", "bad CIDR"}, v6: customV6, wantErr: `TunnelRoutesV4[1] "bad CIDR" is not a valid prefix`},
		{name: "invalid IPv6 entry after default prefix", v4: customV4, v6: []string{"::/0", "192.0.2.0/24"}, wantErr: `TunnelRoutesV6[1] "192.0.2.0/24" is not a prefix of this address family`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			configuration := validTestConfiguration()
			configuration.UDPSettings.DNSv4 = []string{"10.0.1.1"}
			configuration.TunnelRoutesV4 = tt.v4
			configuration.TunnelRoutesV6 = tt.v6
			path := filepath.Join(t.TempDir(), "client_configuration.json")
			writeConfiguration(t, path, configuration)
			_, err := (&Configurations{activePath: path}).Active()
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestConfigurationsListActivateAndDelete(t *testing.T) {
	directory := t.TempDir()
	activePath := filepath.Join(directory, "client_configuration.json")
	configurations := &Configurations{activePath: activePath}
	writeConfiguration(t, activePath, validTestConfiguration())
	writeConfiguration(t, activePath+".first", validTestConfiguration())

	second := validTestConfiguration()
	second.ClientID = 7
	writeConfiguration(t, activePath+".second", second)
	if err := os.WriteFile(filepath.Join(directory, "unrelated.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(activePath+"malformed", []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(activePath+".directory", 0700); err != nil {
		t.Fatal(err)
	}

	listed, err := configurations.List()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(listed, []string{"first", "second"}) {
		t.Fatalf("List() = %v", listed)
	}

	if err := configurations.Activate("second"); err != nil {
		t.Fatal(err)
	}
	var persisted Configuration
	data, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.UDPSettings.MTU != settings.DefaultMTU {
		t.Fatalf("persisted MTU = %d, want %d", persisted.UDPSettings.MTU, settings.DefaultMTU)
	}
	active, err := configurations.Active()
	if err != nil {
		t.Fatal(err)
	}
	if active.ClientID != 7 {
		t.Fatalf("ClientID = %d, want 7", active.ClientID)
	}

	if err := configurations.Delete("first"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(activePath + ".first"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted file stat error = %v", err)
	}
}

func TestConfigurationsListMissingDirectory(t *testing.T) {
	configurations := &Configurations{activePath: filepath.Join(t.TempDir(), "missing", "client_configuration.json")}
	listed, err := configurations.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 0 {
		t.Fatalf("List() = %v, want empty", listed)
	}
}

func TestConfigurationsListReturnsReadError(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(parent, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	configurations := &Configurations{activePath: filepath.Join(parent, "client_configuration.json")}
	if _, err := configurations.List(); err == nil {
		t.Fatal("List() succeeded when the configuration directory was unreadable")
	}
}

func TestConfigurationsImportNormalizesAndRejectsInvalidInput(t *testing.T) {
	activePath := filepath.Join(t.TempDir(), "nested", "client_configuration.json")
	configurations := &Configurations{activePath: activePath}
	data, err := json.Marshal(validTestConfiguration())
	if err != nil {
		t.Fatal(err)
	}

	if err := configurations.Import("office", "\ufeff\u200b"+string(data)+"\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeFile(activePath + ".office"); err != nil {
		t.Fatalf("decode imported configuration: %v", err)
	}

	for _, name := range []string{"", "../escape", `..\escape`, ".", "..", "bad\x00name", "office:backup"} {
		if err := configurations.Import(name, string(data)); err == nil {
			t.Fatalf("Import(%q) succeeded", name)
		}
	}
	if err := configurations.Import("broken", "{"); err == nil {
		t.Fatal("invalid JSON was accepted")
	}
}

func TestConfigurationsImportReturnsStorageErrors(t *testing.T) {
	data, err := json.Marshal(validTestConfiguration())
	if err != nil {
		t.Fatal(err)
	}

	t.Run("create directory", func(t *testing.T) {
		parent := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(parent, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		configurations := &Configurations{activePath: filepath.Join(parent, "client_configuration.json")}
		if err := configurations.Import("office", string(data)); err == nil {
			t.Fatal("Import() succeeded when its directory could not be created")
		}
	})

	t.Run("write alternative", func(t *testing.T) {
		activePath := filepath.Join(t.TempDir(), "client_configuration.json")
		if err := os.Mkdir(activePath+".office", 0700); err != nil {
			t.Fatal(err)
		}
		if err := (&Configurations{activePath: activePath}).Import("office", string(data)); err == nil {
			t.Fatal("Import() succeeded when the alternative path was a directory")
		}
	})
}

func TestConfigurationsImportNameRules(t *testing.T) {
	data, err := json.Marshal(validTestConfiguration())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "Abc_0123456789-Z"} {
		t.Run("accept_"+name, func(t *testing.T) {
			activePath := filepath.Join(t.TempDir(), "client_configuration.json")
			configurations := &Configurations{activePath: activePath}
			if err := configurations.Import(name, string(data)); err != nil {
				t.Fatal(err)
			}
			if _, err := decodeFile(activePath + "." + name); err != nil {
				t.Fatalf("read imported configuration: %v", err)
			}
		})
	}
	for _, name := range []string{
		strings.Repeat("a", 17), "office vpn", " office", "office ",
		"office.backup", "сервер", "office\tbackup", "office\nbackup",
		"office\x00backup", `{"ClientID":1}`, "{", "", ".", "..", "../office",
		`office\backup`, "office:backup", "office*", "office?", "office|", "<office>",
	} {
		t.Run("reject_"+name, func(t *testing.T) {
			directory := t.TempDir()
			configurations := &Configurations{activePath: filepath.Join(directory, "client_configuration.json")}
			if err := configurations.Import(name, string(data)); err == nil {
				t.Fatalf("Import(%q) accepted an invalid name", name)
			}
			entries, err := os.ReadDir(directory)
			if err != nil || len(entries) != 0 {
				t.Fatalf("invalid import changed storage: entries=%v, err=%v", entries, err)
			}
		})
	}
}

func TestConfigurationsLegacyNamesRemainAccessible(t *testing.T) {
	activePath := filepath.Join(t.TempDir(), "client_configuration.json")
	configurations := &Configurations{activePath: activePath}
	name := "Мой office.backup configuration"
	configuration := validTestConfiguration()
	writeConfiguration(t, activePath+"."+name, configuration)

	names, err := configurations.List()
	if err != nil || !slices.Equal(names, []string{name}) {
		t.Fatalf("List() = %v, %v", names, err)
	}
	if err := configurations.Activate(name); err != nil {
		t.Fatalf("activate legacy configuration: %v", err)
	}
	active, err := configurations.Active()
	if err != nil || active.ClientID != configuration.ClientID {
		t.Fatalf("Active() = %v, %v", active, err)
	}
	if err := configurations.Delete(name); err != nil {
		t.Fatalf("delete legacy configuration: %v", err)
	}
	if _, err := os.Stat(activePath + "." + name); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy configuration still exists: %v", err)
	}
}

func TestConfigurationsActivateInvalidAlternativePreservesActive(t *testing.T) {
	activePath := filepath.Join(t.TempDir(), "client_configuration.json")
	configurations := &Configurations{activePath: activePath}
	writeConfiguration(t, activePath, validTestConfiguration())
	cached, err := configurations.Active()
	if err != nil {
		t.Fatal(err)
	}
	wantCached := *cached
	before, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(activePath+".broken", []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}

	err = configurations.Activate("broken")
	if err == nil || !strings.Contains(err.Error(), "invalid client configuration") {
		t.Fatalf("Activate() error = %v", err)
	}
	after, err := os.ReadFile(activePath)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before, after) {
		t.Fatal("invalid alternative replaced the active configuration")
	}
	active, err := configurations.Active()
	if err != nil || !reflect.DeepEqual(*active, wantCached) {
		t.Fatalf("Active() after invalid activation = %+v, %v; want cached configuration", active, err)
	}
}

func TestConfigurationsActivateWriteErrorPreservesCache(t *testing.T) {
	configurations := NewConfigurations(t.TempDir())
	writeConfiguration(t, configurations.activePath, validTestConfiguration())
	cached, err := configurations.Active()
	if err != nil {
		t.Fatal(err)
	}
	wantCached := *cached
	next := validTestConfiguration()
	next.ClientID = 2
	writeConfiguration(t, configurations.activePath+".next", next)
	// A directory makes the write fail even when the tests run as root.
	if err := os.Remove(configurations.activePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(configurations.activePath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := configurations.Activate("next"); err == nil {
		t.Fatal("Activate() succeeded when the active path was a directory")
	}
	active, err := configurations.Active()
	if err != nil || !reflect.DeepEqual(*active, wantCached) {
		t.Fatalf("Active() after write failure = %+v, %v; want cached configuration", active, err)
	}
}

func TestConfigurationsActivateReturnsStorageErrors(t *testing.T) {
	t.Run("invalid name", func(t *testing.T) {
		configurations := &Configurations{activePath: filepath.Join(t.TempDir(), "client_configuration.json")}
		if err := configurations.Activate("../office"); err == nil {
			t.Fatal("Activate() accepted an invalid name")
		}
	})

	t.Run("missing alternative", func(t *testing.T) {
		configurations := &Configurations{activePath: filepath.Join(t.TempDir(), "client_configuration.json")}
		if err := configurations.Activate("missing"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Activate() error = %v, want os.ErrNotExist", err)
		}
	})

	t.Run("write active", func(t *testing.T) {
		activePath := filepath.Join(t.TempDir(), "client_configuration.json")
		if err := os.Mkdir(activePath, 0700); err != nil {
			t.Fatal(err)
		}
		writeConfiguration(t, activePath+".office", validTestConfiguration())
		configurations := &Configurations{activePath: activePath}
		if err := configurations.Activate("office"); err == nil {
			t.Fatal("Activate() succeeded when the active path was a directory")
		}
		if _, err := configurations.Active(); err == nil {
			t.Fatal("failed activation populated the cache")
		}
	})
}

func TestConfigurationsDeleteRejectsInvalidName(t *testing.T) {
	configurations := &Configurations{activePath: filepath.Join(t.TempDir(), "client_configuration.json")}
	if err := configurations.Delete("../office"); err == nil {
		t.Fatal("Delete() accepted an invalid name")
	}
}

func decodeFile(path string) (Configuration, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Configuration{}, err
	}
	return decode(data)
}
