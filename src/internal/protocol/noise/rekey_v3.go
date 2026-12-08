package noise

import (
	"fmt"

	noiselib "github.com/NLipatov/noise"
)

func (h *IKHandshake) StartRekeyV3(prologue []byte) (msg1 []byte, err error) {
	pattern := NoiseIKhfs
	msg1, state, err := initiate(noiselib.DHKey{
		Private: h.clientPrivKey,
		Public:  h.clientPubKey,
	},
		h.peerPubKey,
		prologue,
		pattern,
	)
	if err != nil {
		return nil, err
	}
	h.pendingRekey = state
	return msg1, nil
}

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
