package server

import (
	"bytes"
	"testing"

	serverconfig "tungo/internal/config/server"
	"tungo/internal/protocol"
)

func TestAllowedPeersUpdateReplacesLookup(t *testing.T) {
	oldKey := bytes.Repeat([]byte{1}, protocol.X25519PublicKeyLength)
	newKey := bytes.Repeat([]byte{2}, protocol.X25519PublicKeyLength)
	peers := newAllowedPeers([]serverconfig.AllowedPeer{{
		X25519PublicKey: oldKey,
		ClientID:        1,
		Enabled:         true,
	}})

	peers.Update([]serverconfig.AllowedPeer{{
		X25519PublicKey: newKey,
		ClientID:        2,
		Enabled:         false,
	}})

	if _, found := peers.Lookup(oldKey); found {
		t.Fatal("old peer remains after replacement")
	}
	peer, found := peers.Lookup(newKey)
	if !found || peer.Enabled || peer.ClientID != 2 {
		t.Fatalf("Lookup() = (%+v, %v), want ClientID 2, disabled, found", peer, found)
	}
}

// IK and KEM peers live in one lookup, each under the key of its kind.
func TestAllowedPeersLookupByKeyKind(t *testing.T) {
	x25519Key := bytes.Repeat([]byte{1}, protocol.X25519PublicKeyLength)
	mlkemKey := bytes.Repeat([]byte{2}, protocol.MLKEM1024PublicKeyLength)
	psk := bytes.Repeat([]byte{3}, protocol.PresharedKeyLength)
	peers := newAllowedPeers([]serverconfig.AllowedPeer{
		{X25519PublicKey: x25519Key, ClientID: 1, Enabled: true},
		{MLKEMPublicKey: mlkemKey, PresharedKey: psk, ClientID: 2, Enabled: true},
	})

	ik, found := peers.Lookup(x25519Key)
	if !found || ik.ClientID != 1 {
		t.Fatalf("IK peer: (%+v, %v)", ik, found)
	}
	kem, found := peers.Lookup(mlkemKey)
	if !found || kem.ClientID != 2 || !bytes.Equal(kem.PresharedKey, psk) {
		t.Fatalf("KEM peer: (%+v, %v)", kem, found)
	}
	if _, found := peers.Lookup(nil); found {
		t.Fatal("an empty key must not match any peer")
	}
}
