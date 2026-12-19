package server

import (
	"fmt"
	"net/netip"
	"strings"

	"tungo/internal/config/settings"
	"tungo/internal/protocol"
)

// validate checks the server configuration for valid interface names, enabled
// profile settings, subnet relationships, MTU values, and allowed peers.
func validate(configuration Configuration) error {
	if configuration.Host != "" && strings.TrimSpace(configuration.Host) == "" {
		return fmt.Errorf("host is empty")
	}

	profiles := configuration.Profiles()
	ifNames := make(map[string]struct{}, len(profiles))
	ports := make(map[int]struct{}, len(profiles))
	subnets := make([]netip.Prefix, 0, len(profiles))

	for _, profile := range profiles {
		config := profile.Settings
		if config.TunName == "" {
			return fmt.Errorf("interface name is empty")
		}
		if _, ok := ifNames[config.TunName]; ok {
			return fmt.Errorf("duplicate interface name: %s", config.TunName)
		}
		ifNames[config.TunName] = struct{}{}

		if !profile.Enabled {
			continue
		}
		portNumber := config.Port
		if portNumber < 1 || portNumber > 65535 {
			return fmt.Errorf(
				"invalid 'Port': [%s/%s] invalid port %d: must be in 1..65535",
				config.Protocol,
				config.TunName,
				portNumber,
			)
		}
		if _, duplicate := ports[portNumber]; duplicate {
			return fmt.Errorf(
				"invalid 'Port': [%s/%s] duplicate port %d",
				config.Protocol,
				config.TunName,
				portNumber,
			)
		}
		ports[portNumber] = struct{}{}
		if err := validateSubnetContainsAddr("IPv4", config.IPv4Subnet, config.IPv4, config.Protocol, config.TunName); err != nil {
			return err
		}
		subnets = append(subnets, config.IPv4Subnet)

		if config.IPv6Subnet.IsValid() {
			if err := validateSubnetContainsAddr("IPv6", config.IPv6Subnet, config.IPv6, config.Protocol, config.TunName); err != nil {
				return err
			}
			subnets = append(subnets, config.IPv6Subnet)
		}
		minimumMTU := settings.MinimumIPv4MTU
		if config.IPv6Subnet.IsValid() {
			minimumMTU = settings.MinimumIPv6MTU
		}
		if config.MTU < minimumMTU || config.MTU > settings.MaximumMTU {
			return fmt.Errorf(
				"invalid 'MTU': [%s/%s] invalid MTU %d: expected %d..%d",
				config.Protocol,
				config.TunName,
				config.MTU,
				minimumMTU,
				settings.MaximumMTU,
			)
		}
	}

	if overlappingSubnets(subnets) {
		return fmt.Errorf("two or more subnets are overlapping")
	}

	return validateAllowedPeers(configuration.AllowedPeers)
}

func validateSubnetContainsAddr(
	family string,
	subnet netip.Prefix,
	addr netip.Addr,
	proto settings.Protocol,
	tunName string,
) error {
	if !subnet.IsValid() {
		return fmt.Errorf(
			"invalid '%sSubnet': [%s/%s] invalid CIDR %q",
			family, proto, tunName, subnet,
		)
	}
	wantIPv4 := family == "IPv4"
	if subnet.Addr().Is4() != wantIPv4 {
		return fmt.Errorf(
			"invalid '%sSubnet': [%s/%s] expected an %s prefix, got %s",
			family, proto, tunName, family, subnet,
		)
	}
	unmapped := addr.Unmap()
	if !unmapped.IsValid() {
		return fmt.Errorf(
			"invalid '%s': [%s/%s] invalid address %q",
			family, proto, tunName, addr,
		)
	}
	if unmapped.Is4() != wantIPv4 {
		return fmt.Errorf(
			"invalid '%s': [%s/%s] expected an %s address, got %s",
			family, proto, tunName, family, addr,
		)
	}
	if !subnet.Contains(unmapped) {
		return fmt.Errorf(
			"invalid '%s': [%s/%s] address %s not in '%sSubnet' %s",
			family, proto, tunName, addr, family, subnet,
		)
	}
	return nil
}

func overlappingSubnets(subnets []netip.Prefix) bool {
	for i := 0; i < len(subnets); i++ {
		for j := i + 1; j < len(subnets); j++ {
			a, b := subnets[i], subnets[j]
			if a.Overlaps(b) || b.Overlaps(a) {
				return true
			}
		}
	}
	return false
}

func validateAllowedPeers(peers []AllowedPeer) error {
	seenKeys := make(map[string]int)
	seenClientIDs := make(map[int]int)
	for i, peer := range peers {
		isKEM := len(peer.MLKEMPublicKey) == protocol.MLKEM1024PublicKeyLength &&
			len(peer.PresharedKey) == protocol.PresharedKeyLength &&
			len(peer.X25519PublicKey) == 0
		isX25519 := len(peer.X25519PublicKey) == protocol.X25519PublicKeyLength &&
			len(peer.MLKEMPublicKey) == 0 && len(peer.PresharedKey) == 0
		if !isKEM && !isX25519 {
			return fmt.Errorf(
				"peer %d: expected X25519 PublicKey (32 bytes) "+
					"or MLKEMPublicKey (1568 bytes) with PresharedKey (32 bytes)",
				i,
			)
		}
		if peer.ClientID <= 0 {
			return fmt.Errorf("peer %d: invalid ClientID %d: must be > 0", i, peer.ClientID)
		}
		if previous, exists := seenClientIDs[peer.ClientID]; exists {
			return fmt.Errorf(
				"ClientID conflict: peer %d and peer %d both have ClientID %d",
				previous, i, peer.ClientID,
			)
		}
		seenClientIDs[peer.ClientID] = i
		key := string(peer.X25519PublicKey)
		if isKEM {
			key = string(peer.MLKEMPublicKey)
		}
		if previous, exists := seenKeys[key]; exists {
			return fmt.Errorf("duplicate public key: peer %d and peer %d", previous, i)
		}
		seenKeys[key] = i
	}
	return nil
}
