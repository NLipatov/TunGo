package server

import (
	"sync/atomic"

	serverconfig "tungo/internal/config/server"
	"tungo/internal/protocol"
)

type allowedPeers struct {
	peers atomic.Pointer[map[string]serverconfig.AllowedPeer]
}

func newAllowedPeers(peers []serverconfig.AllowedPeer) *allowedPeers {
	lookup := &allowedPeers{}
	lookup.Update(peers)
	return lookup
}

func (a *allowedPeers) Lookup(clientPubKey []byte) (serverconfig.AllowedPeer, bool) {
	peers := a.peers.Load()
	if peers == nil {
		return serverconfig.AllowedPeer{}, false
	}
	peer, ok := (*peers)[string(clientPubKey)]
	if !ok {
		return serverconfig.AllowedPeer{}, false
	}
	return peer, true
}

func (a *allowedPeers) Update(peers []serverconfig.AllowedPeer) {
	m := make(map[string]serverconfig.AllowedPeer, len(peers))
	for _, peer := range peers {
		if len(peer.MLKEMPublicKey) == protocol.MLKEM1024PublicKeyLength {
			m[string(peer.MLKEMPublicKey)] = peer
		} else if len(peer.X25519PublicKey) == protocol.X25519PublicKeyLength {
			m[string(peer.X25519PublicKey)] = peer
		}
	}
	a.peers.Store(&m)
}
