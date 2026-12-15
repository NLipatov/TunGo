package control

import (
	"fmt"
	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/servicepacket"
)

type assembler interface {
	Assemble(fragmentPayload []byte) ([]byte, bool, error)
}

type rekey interface {
	HandleRekeyAck(epoch uint16, plaindata []byte) (ok bool, err error)
}

type Handler struct {
	assembler assembler
	rekey     rekey
}

func NewHandler(
	assembler assembler,
	rekey rekey,
) *Handler {
	return &Handler{
		assembler: assembler,
		rekey:     rekey,
	}
}

func (h *Handler) Handle(
	epoch uint16,
	plaintext []byte,
) (handled bool, err error) {
	spType, spOk := servicepacket.Parse(plaintext)
	if !spOk {
		return false, nil
	}
	switch spType {
	case servicepacket.EpochExhausted:
		return true, chacha20.ErrEpochExhausted
	case servicepacket.RekeyAckV3:
		if _, err := h.rekey.HandleRekeyAck(epoch, plaintext); err != nil {
			return true, fmt.Errorf("service packet RekeyAck handling failed: %w", err)
		}
		return true, nil
	case servicepacket.Fragment:
		assembled, done, err := h.assembler.Assemble(plaintext[servicepacket.HeaderLen:])
		if err != nil {
			return true, fmt.Errorf("service packet assemble failed: %w", err)
		}
		if !done {
			return true, nil
		}
		if kind, ok := servicepacket.Parse(assembled); !ok || kind == servicepacket.Fragment {
			return true, nil
		}
		return h.Handle(epoch, assembled)
	default:
		// ignore unknown service_packet packets (including Pong)
		return true, nil
	}
}
