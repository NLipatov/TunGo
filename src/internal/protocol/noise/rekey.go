package noise

import (
	"bytes"
	"fmt"

	serverconfig "tungo/internal/config/server"

	noiselib "github.com/flynn/noise"
)

// StartRekeyV3 writes the IKhfs msg1 of an in-tunnel rehandshake bound to
// prologue and keeps the initiator state until FinishRekeyV3.
func (h *IKHandshake) StartRekeyV3(prologue []byte) (msg1 []byte, err error) {
	pattern := NoiseIKnossPSK
	msg1, state, err := initiate(noiselib.DHKey{
		Private: h.clientPrivKey,
		Public:  h.clientPubKey,
	},
		h.peerPubKey,
		prologue,
		nil, // ts is only sent in the initial handshake; the tunnel AEAD already rejects rekey replays
		h.psk,
		pattern,
	)
	if err != nil {
		return nil, err
	}
	h.pendingRekey = state
	return msg1, nil
}

// RespondRekey consumes the initiator's Noise IK or IKhfs message, authenticates the
// same client as the original session, and returns msg2 plus new traffic keys.
func (h *IKHandshake) RespondRekey(prologue, msg1 []byte, pattern HandshakePattern) (
	msg2 []byte,
	c2s []byte,
	s2c []byte,
	err error,
) {
	serverPubKey, serverPrivKey, err := h.staticKeyPair(pattern)
	if err != nil {
		return nil, nil, nil, err
	}
	outcome, err := respond(
		noiselib.DHKey{
			Public:  serverPubKey,
			Private: serverPrivKey,
		},
		prologue,
		msg1,
		pattern,
		func(peerStaticPub, payload []byte) (peer serverconfig.AllowedPeer, reply []byte, err error) {
			peer, found := h.allowedPeers.Lookup(peerStaticPub)
			if !found {
				return serverconfig.AllowedPeer{}, nil, ErrUnknownPeer
			}
			if !peer.Enabled {
				return serverconfig.AllowedPeer{}, nil, ErrPeerDisabled
			}
			if !bytes.Equal(peerStaticPub, h.authenticatedClientPubKey) {
				return serverconfig.AllowedPeer{}, nil, ErrUnknownPeer
			}
			return peer, nil, nil
		},
	)
	if err != nil {
		return nil, nil, nil, err
	}
	return outcome.msg2, outcome.material.c2s, outcome.material.s2c, nil
}

// FinishRekeyV3 consumes the responder's msg2 and returns the new traffic keys.
// The pending state is used once and zeroized whether or not msg2 is valid.
func (h *IKHandshake) FinishRekeyV3(msg2 []byte) (c2s, s2c []byte, err error) {
	state := h.pendingRekey
	if state == nil {
		return nil, nil, fmt.Errorf("noise: no rekey in progress")
	}
	h.pendingRekey = nil
	defer zeroizeLocalEphemeral(state)
	_, material, err := finish(state, h.peerPubKey, msg2)
	if err != nil {
		return nil, nil, err
	}
	return material.c2s, material.s2c, nil
}
