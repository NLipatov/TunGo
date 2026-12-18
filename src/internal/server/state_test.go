package server

import (
	"bytes"
	"net/netip"
	"testing"

	serverconfig "tungo/internal/config/server"
	"tungo/internal/protocol"
	"tungo/internal/server/session"
)

func TestServerUpdateReplacesAllowedPeers(t *testing.T) {
	publicKey := bytes.Repeat([]byte{1}, protocol.X25519PublicKeyLength)
	r := Server{
		allowedPeers: newAllowedPeers(nil),
	}
	r.Update([]serverconfig.AllowedPeer{{X25519PublicKey: publicKey, ClientID: 7, Enabled: true}})

	peer, found := r.allowedPeers.Lookup(publicKey)
	if !found || !peer.Enabled || peer.ClientID != 7 {
		t.Fatalf("Lookup() = (%+v, %v), want ClientID 7, enabled, found", peer, found)
	}
}

func TestRuntimeRegistersRepositories(t *testing.T) {
	r := Server{}
	r.register(session.NewRepository())

	if len(r.repositories) != 1 {
		t.Fatalf("repositories = %d, want 1", len(r.repositories))
	}
}

func TestServerRevokesSessionsAcrossProtocols(t *testing.T) {
	key := []byte("client-key")
	first := session.NewRepository()
	second := session.NewRepository()
	// One session is active and the other is only staged: revocation must
	// close both.
	active := session.NewPeerWithAuth(
		nil, nil, netip.MustParseAddr("10.0.0.2"), netip.MustParseAddrPort("192.0.2.1:1"), key, nil, nil,
	)
	first.Stage(active)
	if err := first.Promote(active); err != nil {
		t.Fatal(err)
	}
	second.Stage(session.NewPeerWithAuth(
		nil, nil, netip.MustParseAddr("10.0.0.3"), netip.MustParseAddrPort("192.0.2.2:2"), key, nil, nil,
	))
	server := Server{}
	server.register(first)
	server.register(second)

	if revoked := server.RevokeByPubKey(key); revoked != 2 {
		t.Fatalf("RevokeByPubKey() = %d, want 2", revoked)
	}
}
