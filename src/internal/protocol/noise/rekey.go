package noise

import (
	"bytes"
	"fmt"

	noiselib "github.com/NLipatov/noise"
)

// StartRekeyV3 writes the IKhfs msg1 of an in-tunnel rehandshake bound to
// prologue and keeps the initiator state until FinishRekeyV3.
func (h *IKHandshake) StartRekeyV3(prologue []byte) (msg1 []byte, err error) {
	pattern := NoiseIKhfs
	msg1, state, err := initiate(noiselib.DHKey{
		Private: h.clientPrivKey,
		Public:  h.clientPubKey,
	},
		h.peerPubKey,
		prologue,
		nil, // ts is only sent in the initial handshake; the tunnel AEAD already rejects rekey replays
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
	outcome, err := respond(
		noiselib.DHKey{
			Private: h.serverPrivKey,
			Public:  h.serverPubKey,
		},
		prologue,
		msg1,
		pattern,
		func(peerStaticPub, payload []byte) (peerID int, reply []byte, err error) {
			peerID, enabled, found := h.allowedPeers.Lookup(peerStaticPub)
			if !found {
				return 0, nil, ErrUnknownPeer
			}
			if !enabled {
				return 0, nil, ErrPeerDisabled
			}
			if !bytes.Equal(peerStaticPub, h.authenticatedClientPubKey) {
				return 0, nil, ErrUnknownPeer
			}
			return peerID, nil, nil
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
