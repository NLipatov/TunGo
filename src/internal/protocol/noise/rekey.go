package noise

import (
	"bytes"

	noiselib "github.com/NLipatov/noise"
)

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
