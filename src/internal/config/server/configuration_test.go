package server

import (
	"net/netip"
	"strings"
	"testing"
	"time"
	"tungo/internal/protocol"

	"tungo/internal/config/settings"
)

// mkValid returns a fully valid configuration ready for validate().
// It uses the default configuration and enables all protocols.
func mkValid() *Configuration {
	cfg := newConfiguration()
	cfg.EnableTCP = true
	cfg.EnableUDP = true
	cfg.EnableWS = true

	// Keep default non-overlapping subnets and distinct ports:
	// TCP: 10.0.0.0/24 :8080
	// UDP: 10.0.1.0/24 :9090
	//  WS: 10.0.2.0/24 :1010
	return cfg
}

// --- Tests for defaultSettings and applyDefaults ---

func TestConfiguration_DefaultSettingsValues(t *testing.T) {
	c := &Configuration{}

	tcp := c.defaultSettings(settings.TCP, tcpTunName, "10.0.0.0/24", 8080)
	if tcp.TunName != tcpTunName ||
		tcp.IPv4Subnet.String() != "10.0.0.0/24" ||
		tcp.IPv4.String() != "10.0.0.1" ||
		tcp.Port != 8080 ||
		tcp.MTU != settings.DefaultEthernetMTU ||
		tcp.Protocol != settings.TCP ||
		tcp.Encryption != settings.ChaCha20Poly1305 ||
		tcp.DialTimeout != settings.HumanReadableDuration(5*time.Second) {
		t.Fatalf("unexpected default TCP settings: %+v", tcp)
	}
	// IPv6 is opt-in — no defaults
	if tcp.IPv6Subnet.IsValid() || tcp.IPv6.IsValid() {
		t.Fatalf("IPv6 should not have defaults: %+v", tcp)
	}
}

func TestConfiguration_EnsureDefaults_FillsZeroFieldsOnly(t *testing.T) {
	// Start with empty settings so every field should be filled from defaults.
	c := &Configuration{}
	c.applyDefaults()

	for _, tc := range []struct {
		name        string
		s           settings.Settings
		wantTunName string
	}{
		{"TCP", c.TCPSettings, tcpTunName},
		{"UDP", c.UDPSettings, udpTunName},
		{"WS", c.WSSettings, wsTunName},
	} {
		if tc.s.TunName != tc.wantTunName ||
			!tc.s.IPv4Subnet.IsValid() ||
			!tc.s.IPv4.IsValid() ||
			tc.s.Port == 0 ||
			tc.s.MTU == 0 ||
			tc.s.Protocol == settings.UNKNOWN ||
			tc.s.DialTimeout == 0 {
			t.Fatalf("applyDefaults did not fill %s zero fields: %+v", tc.name, tc.s)
		}
		// IPv6 is opt-in — applyDefaults must NOT populate it
		if tc.s.IPv6Subnet.IsValid() || tc.s.IPv6.IsValid() {
			t.Fatalf("applyDefaults should not set IPv6 defaults for %s: %+v", tc.name, tc.s)
		}
	}
}

func TestConfiguration_EnsureDefaults_DerivesIPv6FromSubnet(t *testing.T) {
	c := &Configuration{
		TCPSettings: settings.Settings{
			Network: settings.Network{
				IPv6Subnet: netip.MustParsePrefix("fd00::/64"),
				// IPv6 not set — should be derived as fd00::1
			},
		},
	}
	c.applyDefaults()

	if !c.TCPSettings.IPv6.IsValid() {
		t.Fatal("expected IPv6 to be derived from IPv6Subnet")
	}
	if c.TCPSettings.IPv6 != netip.MustParseAddr("fd00::1") {
		t.Fatalf("expected fd00::1, got %s", c.TCPSettings.IPv6)
	}
}

func TestConfiguration_EnsureDefaults_DoesNotOverrideExplicitFields(t *testing.T) {
	c := &Configuration{
		TCPSettings: settings.Settings{
			Network: settings.Network{
				TunName:    "custom0",
				IPv4Subnet: netip.MustParsePrefix("10.9.0.0/24"),
				IPv4:       netip.MustParseAddr("10.9.0.1"),
				Port:       1234,
			},
			MTU:         1400,
			Protocol:    settings.TCP,
			DialTimeout: settings.HumanReadableDuration(2500 * time.Millisecond),
		},
	}
	c.applyDefaults()

	// Ensure values were not overridden.
	if c.TCPSettings.TunName != "custom0" ||
		c.TCPSettings.IPv4Subnet.String() != "10.9.0.0/24" ||
		c.TCPSettings.IPv4.String() != "10.9.0.1" ||
		c.TCPSettings.Port != 1234 ||
		c.TCPSettings.MTU != 1400 ||
		c.TCPSettings.Protocol != settings.TCP ||
		c.TCPSettings.DialTimeout != settings.HumanReadableDuration(2500*time.Millisecond) {
		t.Fatalf("applyDefaults should not override explicit fields: %+v", c.TCPSettings)
	}
}

// --- Tests for validate() happy-path and all error branches ---

func TestValidate_HappyPath_AllEnabled(t *testing.T) {
	cfg := mkValid()
	if err := validate(*cfg); err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}
}

func TestValidate_SkipsDisabledProtocol(t *testing.T) {
	cfg := mkValid()
	// Make WS invalid but disabled; Validate should ignore WS and still pass.
	cfg.EnableWS = false
	cfg.WSSettings.IPv4Subnet = netip.Prefix{} // invalid, but skipped
	if err := validate(*cfg); err != nil {
		t.Fatalf("expected valid config with WS disabled, got: %v", err)
	}
}

func TestValidate_InterfaceNameEmpty(t *testing.T) {
	cfg := mkValid()
	cfg.TCPSettings.TunName = ""
	if err := validate(*cfg); err == nil {
		t.Fatalf("expected error for empty interface name")
	}
}

func TestValidate_InterfaceNameDuplicate(t *testing.T) {
	cfg := mkValid()
	cfg.UDPSettings.TunName = cfg.TCPSettings.TunName // duplicate
	if err := validate(*cfg); err == nil {
		t.Fatalf("expected error for duplicate interface name")
	}
}

func TestValidate_PortOutOfRangeLow(t *testing.T) {
	cfg := mkValid()
	cfg.UDPSettings.Port = 0
	if err := validate(*cfg); err == nil {
		t.Fatalf("expected error for port below range")
	}
}

func TestValidate_PortOutOfRangeHigh(t *testing.T) {
	cfg := mkValid()
	cfg.UDPSettings.Port = 70000
	if err := validate(*cfg); err == nil {
		t.Fatalf("expected error for port above range")
	}
}

func TestValidate_PortDuplicateAcrossAll(t *testing.T) {
	cfg := mkValid()
	// Make UDP use same port as TCP; ports must be globally unique per your rule.
	cfg.UDPSettings.Port = cfg.TCPSettings.Port
	if err := validate(*cfg); err == nil {
		t.Fatalf("expected error for duplicate port across protocols")
	}
}

func TestValidate_MTUTooSmall(t *testing.T) {
	cfg := mkValid()
	cfg.TCPSettings.MTU = 500 // below 576
	if err := validate(*cfg); err == nil {
		t.Fatalf("expected error for MTU too small")
	}
}

func TestValidate_IPv6MTUTooSmall(t *testing.T) {
	cfg := mkValid()
	cfg.TCPSettings.IPv6Subnet = netip.MustParsePrefix("fd00::/64")
	cfg.TCPSettings.IPv6 = netip.MustParseAddr("fd00::1")
	cfg.TCPSettings.MTU = settings.MinimumIPv6MTU - 1
	if err := validate(*cfg); err == nil {
		t.Fatal("expected error for IPv6 MTU below minimum")
	}
}

func TestValidate_MTUTooLarge(t *testing.T) {
	cfg := mkValid()
	cfg.TCPSettings.MTU = settings.MaximumMTU + 1
	if err := validate(*cfg); err == nil {
		t.Fatalf("expected error for MTU too large")
	}
}

func TestValidate_InvalidCIDR(t *testing.T) {
	cfg := mkValid()
	cfg.TCPSettings.IPv4Subnet = netip.Prefix{}
	if err := validate(*cfg); err == nil {
		t.Fatalf("expected error for invalid CIDR")
	}
}

func TestValidate_InvalidAddress(t *testing.T) {
	cfg := mkValid()
	cfg.TCPSettings.IPv4 = netip.Addr{}
	if err := validate(*cfg); err == nil {
		t.Fatalf("expected error for invalid address")
	}
}

func TestValidate_RejectsMismatchedAddressFamilies(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Configuration)
		want   string
	}{
		{
			name: "IPv4 subnet is IPv6",
			change: func(configuration *Configuration) {
				configuration.TCPSettings.IPv4Subnet = netip.MustParsePrefix("fd00::/64")
			},
			want: "expected an IPv4 prefix",
		},
		{
			name: "IPv4 address is IPv6",
			change: func(configuration *Configuration) {
				configuration.TCPSettings.IPv4 = netip.MustParseAddr("fd00::1")
			},
			want: "expected an IPv4 address",
		},
		{
			name: "IPv6 subnet is IPv4",
			change: func(configuration *Configuration) {
				configuration.TCPSettings.IPv6Subnet = netip.MustParsePrefix("10.0.0.0/24")
			},
			want: "expected an IPv6 prefix",
		},
		{
			name: "IPv6 address is IPv4",
			change: func(configuration *Configuration) {
				configuration.TCPSettings.IPv6Subnet = netip.MustParsePrefix("fd00::/64")
				configuration.TCPSettings.IPv6 = netip.MustParseAddr("10.0.0.1")
			},
			want: "expected an IPv6 address",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configuration := mkValid()
			test.change(configuration)
			err := validate(*configuration)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validate() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestValidate_AddressNotInCIDR(t *testing.T) {
	cfg := mkValid()
	cfg.TCPSettings.IPv4 = netip.MustParseAddr("10.0.9.9") // not in 10.0.0.0/24
	if err := validate(*cfg); err == nil {
		t.Fatalf("expected error for address not in CIDR")
	}
}

func TestValidate_SubnetOverlap(t *testing.T) {
	cfg := mkValid()
	// Force overlap: make UDP use same 10.0.0.0/24 as TCP.
	cfg.UDPSettings.IPv4Subnet = netip.MustParsePrefix("10.0.0.0/24")
	cfg.UDPSettings.IPv4 = netip.MustParseAddr("10.0.0.2")
	if err := validate(*cfg); err == nil {
		t.Fatalf("expected error for overlapping subnets")
	}
}

func TestValidate_IPv6_Invalid(t *testing.T) {
	cfg := mkValid()
	cfg.TCPSettings.IPv6Subnet = netip.MustParsePrefix("fd00::/64")
	// IPv6 left as zero value → invalid after Unmap
	if err := validate(*cfg); err == nil || !strings.Contains(err.Error(), "invalid 'IPv6'") {
		t.Fatalf("expected IPv6 validation error, got: %v", err)
	}
}

func TestValidate_IPv6_NotInSubnet(t *testing.T) {
	cfg := mkValid()
	cfg.TCPSettings.IPv6Subnet = netip.MustParsePrefix("fd00::/64")
	cfg.TCPSettings.IPv6 = netip.MustParseAddr("fd01::99") // outside fd00::/64
	if err := validate(*cfg); err == nil || !strings.Contains(err.Error(), "not in 'IPv6Subnet'") {
		t.Fatalf("expected IPv6 not-in-subnet error, got: %v", err)
	}
}

func TestValidate_IPv6_HappyPath(t *testing.T) {
	cfg := mkValid()
	cfg.TCPSettings.IPv6Subnet = netip.MustParsePrefix("fd00::/64")
	cfg.TCPSettings.IPv6 = netip.MustParseAddr("fd00::1")
	if err := validate(*cfg); err != nil {
		t.Fatalf("expected valid config with IPv6, got: %v", err)
	}
}

func TestOverlappingSubnets_NoOverlap(t *testing.T) {
	subs := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("10.0.1.0/24"),
	}
	if overlappingSubnets(subs) {
		t.Fatalf("expected no overlap, got true")
	}
}

// --- Tests for AllowedPeers validation ---

func TestValidateAllowedPeers_ValidConfig(t *testing.T) {
	cfg := mkValid()
	cfg.AllowedPeers = []AllowedPeer{
		{
			X25519PublicKey: make([]byte, 32),
			Enabled:         true,
			ClientID:        5,
		},
		{
			X25519PublicKey: func() []byte {
				k := make([]byte, 32)
				k[0] = 1
				return k
			}(),
			Enabled:  true,
			ClientID: 6,
		},
	}
	if err := validateAllowedPeers(cfg.AllowedPeers); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
}

func TestValidateAllowedPeers_InvalidKeyKind(t *testing.T) {
	x25519 := make([]byte, protocol.X25519PublicKeyLength)
	mlkem := make([]byte, protocol.MLKEM1024PublicKeyLength)
	psk := make([]byte, protocol.PresharedKeyLength)
	for _, tc := range []struct {
		name string
		peer AllowedPeer
	}{
		{"short X25519 key", AllowedPeer{X25519PublicKey: make([]byte, 16)}},
		{"no key", AllowedPeer{}},
		{"PSK only", AllowedPeer{PresharedKey: psk}},
		{"X25519 key with PSK", AllowedPeer{X25519PublicKey: x25519, PresharedKey: psk}},
		{"ML-KEM key without PSK", AllowedPeer{MLKEMPublicKey: mlkem}},
		{"ML-KEM key with short PSK", AllowedPeer{MLKEMPublicKey: mlkem, PresharedKey: make([]byte, 16)}},
		{"short ML-KEM key", AllowedPeer{MLKEMPublicKey: make([]byte, 32), PresharedKey: psk}},
		{"both keys", AllowedPeer{X25519PublicKey: x25519, MLKEMPublicKey: mlkem, PresharedKey: psk}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.peer.Enabled = true
			tc.peer.ClientID = 5
			err := validateAllowedPeers([]AllowedPeer{tc.peer})
			if err == nil || !strings.Contains(err.Error(), "expected X25519 PublicKey") {
				t.Fatalf("expected key kind error, got %v", err)
			}
		})
	}
}

func TestValidateAllowedPeers_MLKEMPeer(t *testing.T) {
	mlkem := make([]byte, protocol.MLKEM1024PublicKeyLength)
	peers := []AllowedPeer{
		{X25519PublicKey: make([]byte, protocol.X25519PublicKeyLength), Enabled: true, ClientID: 1},
		{MLKEMPublicKey: mlkem, PresharedKey: make([]byte, protocol.PresharedKeyLength), Enabled: true, ClientID: 2},
	}
	if err := validateAllowedPeers(peers); err != nil {
		t.Fatalf("IK and ML-KEM peers side by side must be valid, got %v", err)
	}

	duplicate := append(peers, AllowedPeer{
		MLKEMPublicKey: mlkem,
		PresharedKey:   make([]byte, protocol.PresharedKeyLength),
		Enabled:        true,
		ClientID:       3,
	})
	if err := validateAllowedPeers(duplicate); err == nil || !strings.Contains(err.Error(), "duplicate public key") {
		t.Fatalf("expected duplicate ML-KEM key error, got %v", err)
	}
}

func TestValidateAllowedPeers_InvalidClientID(t *testing.T) {
	cfg := mkValid()
	cfg.AllowedPeers = []AllowedPeer{
		{
			X25519PublicKey: make([]byte, 32),
			Enabled:         true,
			ClientID:        0, // invalid: must be > 0
		},
	}
	err := validateAllowedPeers(cfg.AllowedPeers)
	if err == nil {
		t.Fatal("expected error for invalid ClientID")
	}
	if !strings.Contains(err.Error(), "invalid ClientID") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateAllowedPeers_MissingClientID(t *testing.T) {
	cfg := mkValid()
	cfg.AllowedPeers = []AllowedPeer{
		{
			X25519PublicKey: make([]byte, 32),
			Enabled:         true,
			// ClientID defaults to 0 (zero value)
		},
	}
	err := validateAllowedPeers(cfg.AllowedPeers)
	if err == nil {
		t.Fatal("expected error for missing ClientID")
	}
	if !strings.Contains(err.Error(), "invalid ClientID") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateAllowedPeers_DuplicatePublicKey(t *testing.T) {
	cfg := mkValid()
	pubKey := make([]byte, 32)
	pubKey[0] = 42
	cfg.AllowedPeers = []AllowedPeer{
		{
			X25519PublicKey: pubKey,
			Enabled:         true,
			ClientID:        5,
		},
		{
			X25519PublicKey: pubKey, // Duplicate
			Enabled:         true,
			ClientID:        6,
		},
	}
	err := validateAllowedPeers(cfg.AllowedPeers)
	if err == nil {
		t.Fatal("expected error for duplicate public key")
	}
	if !strings.Contains(err.Error(), "duplicate public key") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateAllowedPeers_ClientIDConflict(t *testing.T) {
	cfg := mkValid()
	cfg.AllowedPeers = []AllowedPeer{
		{
			X25519PublicKey: make([]byte, 32),
			Enabled:         true,
			ClientID:        5,
		},
		{
			X25519PublicKey: func() []byte {
				k := make([]byte, 32)
				k[0] = 1
				return k
			}(),
			Enabled:  true,
			ClientID: 5, // Same index as peer 0
		},
	}
	err := validateAllowedPeers(cfg.AllowedPeers)
	if err == nil {
		t.Fatal("expected error for ClientID conflict")
	}
	if !strings.Contains(err.Error(), "ClientID conflict") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidate_PropagatesValidateAllowedPeersError(t *testing.T) {
	cfg := mkValid()
	cfg.AllowedPeers = []AllowedPeer{
		{
			X25519PublicKey: make([]byte, 31), // invalid
			Enabled:         true,
			ClientID:        5,
		},
	}
	if err := validate(*cfg); err == nil {
		t.Fatal("expected Validate to propagate ValidateAllowedPeers error")
	}
}
