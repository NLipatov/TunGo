package noise

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"
	"tungo/internal/protocol/securemem"
	transport "tungo/internal/transport"

	noiselib "github.com/NLipatov/noise"
)

type HandshakeTransport interface {
	io.ReadWriter
	RemoteAddr() net.Addr
}

// AllowedPeersLookup provides lookup functionality for AllowedPeers.
type AllowedPeersLookup interface {
	// Lookup returns peer authz data for the given public key.
	// found=false means unknown peer.
	Lookup(pubKey []byte) (clientID int, enabled bool, found bool)
}

// IKHandshake implements Noise IK handshake with DoS protection.
type IKHandshake struct {
	id  [32]byte
	c2s []byte
	s2c []byte

	// Server-side fields
	serverPubKey  []byte
	serverPrivKey []byte
	allowedPeers  AllowedPeersLookup
	cookieManager *CookieManager
	loadMonitor   *LoadMonitor
	replayGuard   *ReplayGuard

	// Client-side fields
	clientPubKey  []byte
	clientPrivKey []byte
	peerPubKey    []byte // Server's public key (client perspective)

	// Authentication result (server-side)
	authenticatedClientPubKey []byte
	allowedIPs                []netip.Prefix

	cookie []byte

	// pendingRekey keeps the initiator state between Init and Ack.
	pendingRekey *noiselib.HandshakeState
}

type sessionMaterial struct {
	id  [32]byte
	c2s []byte
	s2c []byte
}

type respondOutcome struct {
	clientID     int
	clientPubKey []byte
	msg2         []byte
	material     sessionMaterial
}

// NewIKHandshakeServer creates a new IK handshake for server-side use.
func NewIKHandshakeServer(
	serverPubKey, serverPrivKey []byte,
	allowedPeers AllowedPeersLookup,
	cookieManager *CookieManager,
	loadMonitor *LoadMonitor,
	replayGuard *ReplayGuard,
) *IKHandshake {
	return &IKHandshake{
		serverPubKey:  serverPubKey,
		serverPrivKey: serverPrivKey,
		allowedPeers:  allowedPeers,
		cookieManager: cookieManager,
		loadMonitor:   loadMonitor,
		replayGuard:   replayGuard,
	}
}

// NewIKHandshakeClient creates a new IK handshake for client-side use.
func NewIKHandshakeClient(
	clientPubKey, clientPrivKey []byte,
	serverPubKey []byte,
) *IKHandshake {
	return &IKHandshake{
		clientPubKey:  clientPubKey,
		clientPrivKey: clientPrivKey,
		peerPubKey:    serverPubKey,
	}
}

func (h *IKHandshake) ID() [32]byte              { return h.id }
func (h *IKHandshake) KeyClientToServer() []byte { return h.c2s }
func (h *IKHandshake) KeyServerToClient() []byte { return h.s2c }

// ClientPubKey returns the authenticated client's static public key.
func (h *IKHandshake) ClientPubKey() []byte {
	return h.authenticatedClientPubKey
}

// AllowedIPs returns additional source prefixes authorized for the client.
func (h *IKHandshake) AllowedIPs() []netip.Prefix {
	return h.allowedIPs
}

func (h *IKHandshake) ServerSideHandshake(conn HandshakeTransport) (int, error) {
	raw, err := readMsg(conn)
	if err != nil {
		return 0, fmt.Errorf("noise: read msg1: %w", err)
	}
	msg1Envelope, err := unsealMsg1(raw, h.serverPubKey)
	if err != nil {
		return 0, fmt.Errorf("noise: unseal msg1: %w", err)
	}
	msg1, mac1, mac2, pattern := msg1Envelope.msg1, msg1Envelope.mac1, msg1Envelope.mac2, msg1Envelope.pattern
	h.loadMonitor.RecordHandshake()
	if err := h.enforceCookieIfNeeded(conn, msg1, mac1, mac2, pattern); err != nil {
		return 0, err
	}
	outcome, err := respond(noiselib.DHKey{
		Private: h.serverPrivKey,
		Public:  h.serverPubKey,
	},
		nil,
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
			switch pattern {
			case NoiseIK:
				if slices.Contains(payload, byte(CapabilityRekeyV2)) {
					reply = []byte{byte(CapabilityRekeyV2)}
				}
			case NoiseIKhfs:
				// IKhfs msg1 payload: uint64 (8 bytes) big-endian Unix milliseconds
				if len(payload) != 8 {
					return 0, nil, ErrInvalidTimestamp
				}
				timestamp := binary.BigEndian.Uint64(payload)
				if err := h.replayGuard.Accept(
					peerStaticPub,
					timestamp,
				); err != nil {
					return 0, nil, err
				}
			}
			return peerID, reply, nil
		})
	if err != nil {
		return 0, err
	}
	if _, err := conn.Write(outcome.msg2); err != nil {
		return 0, fmt.Errorf("noise: send msg2: %w", err)
	}
	h.applySessionMaterial(outcome.material)
	h.authenticatedClientPubKey = append(h.authenticatedClientPubKey[:0], outcome.clientPubKey...)
	return outcome.clientID, nil
}

func (h *IKHandshake) enforceCookieIfNeeded(
	conn HandshakeTransport,
	msg1, mac1, mac2 []byte,
	pattern HandshakePattern,
) error {
	if !h.loadMonitor.UnderLoad() {
		return nil
	}
	clientEphemeral := ExtractClientEphemeral(msg1)
	clientIP, err := transport.NetipAddrFrom(conn.RemoteAddr())
	if err != nil {
		return err
	}
	if h.cookieManager.VerifyMAC2ForClient(msg1, mac1, mac2, clientIP, pattern) {
		return nil
	}

	reply, err := h.cookieManager.CreateCookieReply(clientIP, clientEphemeral, h.serverPubKey, pattern)
	if err != nil {
		return fmt.Errorf("noise: create cookie reply: %w", err)
	}
	if _, err := conn.Write(reply); err != nil {
		return fmt.Errorf("noise: send cookie reply: %w", err)
	}
	return ErrCookieRequired
}

func respond(
	responderStaticPair noiselib.DHKey,
	prologue, msg1 []byte,
	handshakePattern HandshakePattern,
	validatePeer func(peerStaticPub, payload []byte) (
		peerID int,
		reply []byte,
		err error,
	),
) (respondOutcome, error) {
	pattern, suite, err := toPatternSuite(handshakePattern)
	if err != nil {
		return respondOutcome{}, err
	}
	state, err := noiselib.NewHandshakeState(noiselib.Config{
		CipherSuite:   suite,
		Pattern:       pattern,
		Initiator:     false,
		StaticKeypair: responderStaticPair,
		Prologue:      prologue,
	})
	if err != nil {
		return respondOutcome{}, fmt.Errorf("noise: handshake state: %w", err)
	}
	defer zeroizeLocalEphemeral(state)
	payload, _, _, err := state.ReadMessage(nil, msg1)
	if err != nil {
		return respondOutcome{}, fmt.Errorf("noise: read msg1: %w", err)
	}
	peerID, reply, err := validatePeer(state.PeerStatic(), payload)
	if err != nil {
		return respondOutcome{}, err
	}
	msg2, cs1, cs2, err := state.WriteMessage(nil, reply)
	if err != nil {
		return respondOutcome{}, fmt.Errorf("noise: write msg2: %w", err)
	}
	if cs1 == nil || cs2 == nil {
		return respondOutcome{}, fmt.Errorf("noise: handshake not complete after msg2")
	}
	return respondOutcome{
		clientID:     peerID,
		clientPubKey: state.PeerStatic(),
		msg2:         msg2,
		material:     extractSessionMaterial(cs1, cs2, state.ChannelBinding()),
	}, nil
}

func (h *IKHandshake) ClientSideHandshake(conn net.Conn) error {
	handshakePattern := NoiseIKhfs
	initiatorStaticKeyPair := noiselib.DHKey{
		Private: h.clientPrivKey,
		Public:  h.clientPubKey,
	}
	msg1, state, err := initiate(
		initiatorStaticKeyPair,
		h.peerPubKey,
		nil, // no prologue
		binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixMilli())), // ts in payload
		handshakePattern,
	)
	if err != nil {
		return err
	}
	defer zeroizeLocalEphemeral(state)
	sealedMsg1 := sealMsg1(msg1, h.peerPubKey, h.cookie, handshakePattern)
	if _, err := conn.Write(sealedMsg1); err != nil {
		return fmt.Errorf("noise: send msg1: %w", err)
	}
	response, err := readMsg(conn)
	if err != nil {
		return fmt.Errorf("noise: read msg2: %w", err)
	}
	if IsCookieReply(response) {
		if h.cookie != nil {
			return fmt.Errorf("noise: unexpected cookie reply on retry")
		}
		cookie, err := DecryptCookieReply(response, state.LocalEphemeral().Public, h.peerPubKey, handshakePattern)
		if err != nil {
			return fmt.Errorf("noise: decrypt cookie: %w", err)
		}
		h.cookie = cookie
		zeroizeLocalEphemeral(state)
		return h.ClientSideHandshake(conn)
	}
	_, material, err := finish(state, h.peerPubKey, response)
	if err != nil {
		return err
	}
	h.applySessionMaterial(material)
	return nil
}

func toPatternSuite(pattern HandshakePattern) (noiselib.HandshakePattern, noiselib.CipherSuite, error) {
	var none noiselib.HandshakePattern
	switch pattern {
	case NoiseIK:
		suite := noiselib.NewCipherSuite(noiselib.DH25519, noiselib.CipherChaChaPoly, noiselib.HashSHA256)
		return noiselib.HandshakeIK, suite, nil
	case NoiseIKhfs:
		suite := noiselib.NewKEMCipherSuite(noiselib.DH25519, noiselib.KEMMLKEM768, noiselib.CipherChaChaPoly, noiselib.HashSHA256)
		return noiselib.HandshakeIKhfs, suite, nil
	default:
		return none, nil, ErrUnsupportedHandshakePattern
	}
}

func initiate(
	initiatorStaticKeyPair noiselib.DHKey,
	peerStaticPubKey []byte,
	prologue []byte,
	payload []byte,
	handshakePattern HandshakePattern,
) (msg1 []byte, state *noiselib.HandshakeState, err error) {
	pattern, suite, err := toPatternSuite(handshakePattern)
	if err != nil {
		return nil, nil, err
	}
	state, err = noiselib.NewHandshakeState(noiselib.Config{
		CipherSuite:   suite,
		Pattern:       pattern,
		Initiator:     true,
		StaticKeypair: initiatorStaticKeyPair,
		PeerStatic:    peerStaticPubKey,
		Prologue:      prologue,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("noise: handshake state: %w", err)
	}
	msg1, _, _, err = state.WriteMessage(nil, payload)
	if err != nil {
		zeroizeLocalEphemeral(state)
		return nil, nil, fmt.Errorf("noise: write msg1: %w", err)
	}
	return msg1, state, nil
}

func finish(
	state *noiselib.HandshakeState,
	peerPubKey []byte,
	msg2 []byte,
) (payload []byte, material sessionMaterial, err error) {
	payload, cs1, cs2, err := state.ReadMessage(nil, msg2)
	if err != nil {
		return nil, sessionMaterial{}, fmt.Errorf("noise: read msg2: %w", err)
	}
	if cs1 == nil || cs2 == nil {
		return nil, sessionMaterial{}, fmt.Errorf("noise: handshake not complete after msg2")
	}
	if !bytes.Equal(state.PeerStatic(), peerPubKey) {
		return nil, sessionMaterial{}, fmt.Errorf("noise: server static key mismatch")
	}
	return payload, extractSessionMaterial(cs1, cs2, state.ChannelBinding()), nil
}

func extractSessionMaterial(
	cs1, cs2 *noiselib.CipherState,
	channelBinding []byte,
) sessionMaterial {
	c2sKey := cs1.UnsafeKey()
	s2cKey := cs2.UnsafeKey()

	material := sessionMaterial{
		c2s: make([]byte, 32),
		s2c: make([]byte, 32),
	}
	copy(material.c2s, c2sKey[:])
	copy(material.s2c, s2cKey[:])
	securemem.ZeroBytes(c2sKey[:])
	securemem.ZeroBytes(s2cKey[:])
	copy(material.id[:], channelBinding[:32])
	return material
}

func (h *IKHandshake) applySessionMaterial(material sessionMaterial) {
	h.c2s = material.c2s
	h.s2c = material.s2c
	h.id = material.id
}

func readMsg(
	conn HandshakeTransport,
) ([]byte, error) {
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func zeroizeLocalEphemeral(hs *noiselib.HandshakeState) {
	localEph := hs.LocalEphemeral()
	securemem.ZeroBytes(localEph.Private)
	localKEMEph := hs.LocalKEMEphemeral()
	securemem.ZeroBytes(localKEMEph.Private)
}
