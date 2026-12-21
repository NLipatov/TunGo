package noise

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"slices"
	"tungo/internal/protocol/securemem"
	transport "tungo/internal/transport"

	serverConfig "tungo/internal/config/server"

	noiselib "github.com/flynn/noise"
)

type ClientTransport interface {
	io.Writer
	MessageReader
}

type ServerTransport interface {
	io.Writer
	RemoteAddr() net.Addr
	MessageReader
}

// MessageReader returns one whole message as a new slice owned by the caller
type MessageReader interface {
	ReadMessage() ([]byte, error)
}

// AllowedPeersLookup provides lookup functionality for AllowedPeers.
type AllowedPeersLookup interface {
	// Lookup returns peer authz data for the given public key.
	// found=false means unknown peer.
	Lookup(clientPubKey []byte) (peer serverConfig.AllowedPeer, found bool)
}

type Handshake struct {
	id  [32]byte
	c2s []byte
	s2c []byte

	// Server-side fields
	serverMLKEM1024PubKey  []byte
	serverMLKEM1024PrivKey []byte
	serverX25519PubKey     []byte
	serverX25519PrivKey    []byte
	allowedPeers           AllowedPeersLookup
	cookieManager          *CookieManager
	loadMonitor            *LoadMonitor

	// Client-side fields
	clientPubKey  []byte
	clientPrivKey []byte
	psk           []byte
	serverPubKey  []byte

	// Authentication result (server-side)
	authenticatedClientPubKey []byte

	cookie []byte

	// pendingRekey keeps the initiator state between Init and Ack.
	pendingRekey *noiselib.HandshakeState

	fragmentWriter func(io.Writer) io.Writer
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

// NewHandshakeServer creates a new handshake for server-side use.
func NewHandshakeServer(
	serverMLKEM1024PubKey, serverMLKEM1024PrivKey []byte,
	serverX25519PubKey, serverX25519PrivKey []byte,
	allowedPeers AllowedPeersLookup,
	cookieManager *CookieManager,
	loadMonitor *LoadMonitor,
	fragmentWriter func(io.Writer) io.Writer,
) *Handshake {
	return &Handshake{
		serverMLKEM1024PubKey:  serverMLKEM1024PubKey,
		serverMLKEM1024PrivKey: serverMLKEM1024PrivKey,
		serverX25519PubKey:     serverX25519PubKey,
		serverX25519PrivKey:    serverX25519PrivKey,
		allowedPeers:           allowedPeers,
		cookieManager:          cookieManager,
		loadMonitor:            loadMonitor,
		fragmentWriter:         fragmentWriter,
	}
}

// NewHandshakeClient creates a new handshake for client-side use.
func NewHandshakeClient(
	clientPubKey, clientPrivKey, psk []byte,
	serverPubKey []byte,
) *Handshake {
	return &Handshake{
		clientPubKey:  clientPubKey,
		clientPrivKey: clientPrivKey,
		psk:           psk,
		serverPubKey:  serverPubKey,
	}
}

func (h *Handshake) ID() [32]byte              { return h.id }
func (h *Handshake) KeyClientToServer() []byte { return h.c2s }
func (h *Handshake) KeyServerToClient() []byte { return h.s2c }

// ClientPubKey returns the authenticated client's static public key.
func (h *Handshake) ClientPubKey() []byte {
	return h.authenticatedClientPubKey
}

func (h *Handshake) serverStaticKeyPair(pattern HandshakePattern) (pubKey []byte, privKey []byte, err error) {
	switch pattern {
	case NoiseIK:
		return h.serverX25519PubKey, h.serverX25519PrivKey, nil
	case NoiseIKnossPSK:
		return h.serverMLKEM1024PubKey, h.serverMLKEM1024PrivKey, nil
	}
	return nil, nil, ErrUnsupportedHandshakePattern
}

func (h *Handshake) ServerSideHandshake(conn ServerTransport) (int, error) {
	sealedMsg1, err := readMsg(conn)
	if err != nil {
		return 0, fmt.Errorf("noise: read msg1: %w", err)
	}
	if len(sealedMsg1) == 0 {
		return 0, fmt.Errorf("noise: empty msg1")
	}
	pattern := HandshakePattern(sealedMsg1[0])
	serverPubKey, serverPrivKey, err := h.serverStaticKeyPair(pattern)
	if err != nil {
		return 0, fmt.Errorf("noise: could not get server key pair: %w", err)
	}
	msg1Envelope, err := unsealMsg1(sealedMsg1, serverPubKey, pattern)
	if err != nil {
		return 0, fmt.Errorf("noise: unseal msg1: %w", err)
	}
	writer := io.Writer(conn)
	if pattern == NoiseIKnossPSK {
		writer = h.fragmentWriter(conn) // KEM clients reassemble; legacy IK replies stay raw
	}
	msg1, mac1, mac2, pattern := msg1Envelope.msg1, msg1Envelope.mac1, msg1Envelope.mac2, msg1Envelope.pattern
	h.loadMonitor.RecordHandshake()
	if err := h.enforceCookieIfNeeded(writer, conn.RemoteAddr(), msg1, mac1, mac2, pattern); err != nil {
		return 0, err
	}
	outcome, err := respond(noiselib.DHKey{
		Private: serverPrivKey,
		Public:  serverPubKey,
	},
		nil,
		msg1,
		pattern,
		func(clientPubKey, payload []byte) (peer serverConfig.AllowedPeer, reply []byte, err error) {
			peer, found := h.allowedPeers.Lookup(clientPubKey)
			if !found {
				return serverConfig.AllowedPeer{}, nil, ErrUnknownPeer
			}
			if !peer.Enabled {
				return serverConfig.AllowedPeer{}, nil, ErrPeerDisabled
			}
			if pattern == NoiseIK && slices.Contains(payload, byte(CapabilityRekeyV2)) {
				reply = []byte{byte(CapabilityRekeyV2)}
			}
			return peer, reply, nil
		})
	if err != nil {
		return 0, err
	}
	if _, err := writer.Write(outcome.msg2); err != nil {
		return 0, fmt.Errorf("noise: send msg2: %w", err)
	}
	h.applySessionMaterial(outcome.material)
	h.authenticatedClientPubKey = append(h.authenticatedClientPubKey[:0], outcome.clientPubKey...)
	return outcome.clientID, nil
}

func (h *Handshake) enforceCookieIfNeeded(
	writer io.Writer,
	remoteAddr net.Addr,
	msg1, mac1, mac2 []byte,
	pattern HandshakePattern,
) error {
	if !h.loadMonitor.UnderLoad() {
		return nil
	}
	clientEphemeral, err := ExtractClientEphemeral(msg1, pattern)
	if err != nil {
		return err
	}
	clientIP, err := transport.NetipAddrFrom(remoteAddr)
	if err != nil {
		return err
	}
	if h.cookieManager.VerifyMAC2ForClient(msg1, mac1, mac2, clientIP, pattern) {
		return nil
	}
	serverPubKey, _, err := h.serverStaticKeyPair(pattern)
	if err != nil {
		return err
	}
	cookieReply, err := h.cookieManager.CreateCookieReply(clientIP, clientEphemeral, serverPubKey, pattern)
	if err != nil {
		return fmt.Errorf("noise: create cookie reply: %w", err)
	}
	if _, err := writer.Write(cookieReply); err != nil {
		return fmt.Errorf("noise: send cookie reply: %w", err)
	}
	return ErrCookieRequired
}

func respond(
	serverStaticKeyPair noiselib.DHKey,
	prologue, msg1 []byte,
	pattern HandshakePattern,
	validatePeer func(clientPubKey, payload []byte) (
		peer serverConfig.AllowedPeer,
		reply []byte,
		err error,
	),
) (respondOutcome, error) {
	state, err := newHandshakeState(
		pattern,
		noiselib.Config{
			Initiator:     false,
			StaticKeypair: serverStaticKeyPair,
			Prologue:      prologue,
		},
	)
	if err != nil {
		return respondOutcome{}, fmt.Errorf("noise: handshake state: %w", err)
	}
	if pattern == NoiseIK {
		defer zeroizeLocalEphemeral(state)
	}
	payload, _, _, err := state.ReadMessage(nil, msg1)
	if err != nil {
		return respondOutcome{}, fmt.Errorf("noise: read msg1: %w", err)
	}
	peer, reply, err := validatePeer(state.PeerStatic(), payload)
	if err != nil {
		return respondOutcome{}, err
	}
	if pattern == NoiseIKnossPSK {
		if err := state.SetPresharedKey(peer.PresharedKey); err != nil {
			return respondOutcome{}, fmt.Errorf("noise: set psk: %w", err)
		}
	}
	msg2, cs1, cs2, err := state.WriteMessage(nil, reply)
	if err != nil {
		return respondOutcome{}, fmt.Errorf("noise: write msg2: %w", err)
	}
	if cs1 == nil || cs2 == nil {
		return respondOutcome{}, fmt.Errorf("noise: handshake not complete after msg2")
	}
	return respondOutcome{
		clientID:     peer.ClientID,
		clientPubKey: state.PeerStatic(),
		msg2:         msg2,
		material:     extractSessionMaterial(cs1, cs2, state.ChannelBinding()),
	}, nil
}

func (h *Handshake) ClientSideHandshake(conn ClientTransport) error {
	pattern := NoiseIKnossPSK
	clientStaticKeyPair := noiselib.DHKey{
		Private: h.clientPrivKey,
		Public:  h.clientPubKey,
	}
	msg1, state, err := initiate(
		clientStaticKeyPair,
		h.serverPubKey,
		nil, // no prologue
		nil, // no payload
		h.psk,
		pattern,
	)
	if err != nil {
		return err
	}
	defer zeroizeLocalEphemeral(state)
	sealedMsg1 := sealMsg1(msg1, h.serverPubKey, h.cookie, pattern)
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
		clientEphemeral, err := ExtractClientEphemeral(msg1, pattern)
		if err != nil {
			return err
		}
		cookie, err := DecryptCookieReply(response, clientEphemeral, h.serverPubKey, pattern)
		if err != nil {
			return fmt.Errorf("noise: decrypt cookie: %w", err)
		}
		h.cookie = cookie
		zeroizeLocalEphemeral(state)
		return h.ClientSideHandshake(conn)
	}
	_, material, err := finish(state, h.serverPubKey, response)
	if err != nil {
		return err
	}
	h.applySessionMaterial(material)
	return nil
}

func newHandshakeState(pattern HandshakePattern, c noiselib.Config) (*noiselib.HandshakeState, error) {
	switch pattern {
	case NoiseIK:
		if len(c.PresharedKey) > 0 || c.PresharedKeyPlacement != 0 {
			return nil, ErrUnexpectedPSK
		}
		c.CipherSuite = noiselib.NewCipherSuite(
			noiselib.DH25519,
			noiselib.CipherChaChaPoly,
			noiselib.HashSHA256,
		)
		c.Pattern = noiselib.HandshakeIK
		return noiselib.NewHandshakeState(c)
	case NoiseIKnossPSK:
		if c.Initiator && len(c.PresharedKey) == 0 {
			return nil, ErrMissingPSK
		}
		c.CipherSuite = noiselib.NewKEMCipherSuite(
			noiselib.MLKEM1024,
			noiselib.CipherChaChaPoly,
			noiselib.HashSHA256,
		)
		c.PresharedKeyPlacement = 2
		return noiselib.NewKEMHandshakeState(noiselib.KEMPatternIKnoss, c)
	default:
		return nil, ErrUnsupportedHandshakePattern
	}
}

func initiate(
	clientStaticKeyPair noiselib.DHKey,
	serverPubKey []byte,
	prologue, payload, psk []byte,
	pattern HandshakePattern,
) (msg1 []byte, state *noiselib.HandshakeState, err error) {
	state, err = newHandshakeState(pattern,
		noiselib.Config{
			Initiator:     true,
			StaticKeypair: clientStaticKeyPair,
			PeerStatic:    serverPubKey,
			Prologue:      prologue,
			PresharedKey:  psk,
		},
	)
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
	serverPubKey []byte,
	msg2 []byte,
) (payload []byte, material sessionMaterial, err error) {
	payload, cs1, cs2, err := state.ReadMessage(nil, msg2)
	if err != nil {
		return nil, sessionMaterial{}, fmt.Errorf("noise: read msg2: %w", err)
	}
	if cs1 == nil || cs2 == nil {
		return nil, sessionMaterial{}, fmt.Errorf("noise: handshake not complete after msg2")
	}
	if !bytes.Equal(state.PeerStatic(), serverPubKey) {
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

func (h *Handshake) applySessionMaterial(material sessionMaterial) {
	h.c2s = material.c2s
	h.s2c = material.s2c
	h.id = material.id
}

func readMsg(
	mr MessageReader,
) ([]byte, error) {
	data, err := mr.ReadMessage()
	if err != nil {
		return nil, err
	}
	return data, nil
}

func zeroizeLocalEphemeral(hs *noiselib.HandshakeState) {
	localEph := hs.LocalEphemeral()
	securemem.ZeroBytes(localEph.Private)
}
