package rekey

import (
	"fmt"
	"io"
	"sync"
	"time"

	"tungo/internal/protocol/securemem"
	"tungo/internal/protocol/servicepacket"
)

type clientRekeyController interface {
	ReadyForRekey() bool
	SendEpoch() uint16
	CurrentKeys() (clientToServer, serverToClient []byte)
	StartRekey(c2s, s2c []byte) (uint16, error)
	ActivateSendEpoch(epoch uint16)
	ObservePeerEpoch(epoch uint16)
}

type rekeyV3Initiator interface {
	StartRekeyV3(prologue []byte) (msg1 []byte, err error)
	FinishRekeyV3(msg2 []byte) (c2s, s2c []byte, err error)
}

// ClientRekeyCoordinator owns the client-side RekeyInit/RekeyAck exchange.
// It is shared by the TUN and transport handlers of one connection.
type ClientRekeyCoordinator struct {
	mu sync.Mutex

	controller clientRekeyController
	interval   time.Duration
	rotateAt   time.Time

	pendingCarrierEpoch uint16
	pendingV3Init       []byte

	rekeyV3Initiator rekeyV3Initiator
}

func NewClientRekeyCoordinator(
	controller clientRekeyController,
	interval time.Duration,
	now time.Time,
	rekeyV3Initiator rekeyV3Initiator,
) *ClientRekeyCoordinator {
	return &ClientRekeyCoordinator{
		controller:       controller,
		interval:         interval,
		rotateAt:         now.Add(interval),
		rekeyV3Initiator: rekeyV3Initiator,
	}
}

// MaybeBuildRekeyInit returns the negotiated rekey-init service packet in dst.
// ok=false means "do nothing".
func (c *ClientRekeyCoordinator) MaybeBuildRekeyInit(
	now time.Time,
	dst []byte,
) (payload []byte, ok bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.controller == nil {
		return nil, false, nil
	}
	if now.Before(c.rotateAt) {
		return nil, false, nil
	}
	// We are due; schedule next attempt regardless of outcome.
	c.rotateAt = now.Add(c.interval)
	if !c.controller.ReadyForRekey() {
		return nil, false, nil
	}
	if c.pendingV3Init == nil {
		prologue := rekeyPrologue(c.controller, "tungo-rekey-v3")
		msg1, err := c.rekeyV3Initiator.StartRekeyV3(prologue[:])
		if err != nil {
			return nil, false, err
		}
		c.pendingV3Init = msg1
		c.pendingCarrierEpoch = c.controller.SendEpoch()
	} else if c.pendingCarrierEpoch != c.controller.SendEpoch() {
		return nil, false, fmt.Errorf("pending rekey carrier epoch changed")
	}
	msg1 := c.pendingV3Init
	packetLen := serviceHeaderLen + len(msg1)
	if len(dst) < packetLen {
		return nil, false, io.ErrShortBuffer
	}
	payload = dst[:packetLen]
	copy(payload[serviceHeaderLen:], msg1)
	if err := servicepacket.Encode(servicepacket.RekeyInitV3, payload); err != nil {
		return nil, false, err
	}
	return payload, true, nil
}

// HandleRekeyAck completes the client-side exchange and promotes the new send epoch.
func (c *ClientRekeyCoordinator) HandleRekeyAck(
	carrierEpoch uint16,
	plaindata []byte,
) (ok bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pendingV3Init == nil || c.pendingCarrierEpoch != carrierEpoch {
		return false, nil // stale or duplicate ack: ignore, don't tear down
	}
	c2s, s2c, err := c.rekeyV3Initiator.FinishRekeyV3(plaindata[serviceHeaderLen:])
	c.pendingV3Init = nil
	c.pendingCarrierEpoch = 0
	if err != nil {
		return false, err
	}
	defer securemem.ZeroBytes(c2s)
	defer securemem.ZeroBytes(s2c)
	epoch, err := c.controller.StartRekey(c2s, s2c)
	if err != nil {
		return false, err
	}
	c.controller.ActivateSendEpoch(epoch)
	return true, nil
}

func (c *ClientRekeyCoordinator) ObservePeerEpoch(epoch uint16) {
	if c != nil && c.controller != nil {
		c.controller.ObservePeerEpoch(epoch)
	}
}

func (c *ClientRekeyCoordinator) ActivateSendEpoch(epoch uint16) {
	if c != nil && c.controller != nil {
		c.controller.ActivateSendEpoch(epoch)
	}
}
