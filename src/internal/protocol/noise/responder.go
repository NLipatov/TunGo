package noise

import (
	"context"
	"errors"
	"io"
	"time"
)

type HandshakeTransportCloser interface {
	HandshakeTransport
	io.Closer
}

type Responder struct {
	serverMLKEM1024PubKey  []byte
	serverMLKEM1024PrivKey []byte
	serverX25519PubKey     []byte
	serverX25519PrivKey    []byte
	allowedPeers           AllowedPeersLookup
	cookieManager          *CookieManager
	loadMonitor            *LoadMonitor
	fragmentWriter         func(io.Writer) io.Writer
}

func NewResponder(
	serverMLKEM1024PubKey []byte,
	serverMLKEM1024PrivKey []byte,
	serverX25519PubKey []byte,
	serverX25519PrivKey []byte,
	allowedPeers AllowedPeersLookup,
	cookieManager *CookieManager,
	loadMonitor *LoadMonitor,
	fragmentWriter func(io.Writer) io.Writer,
) *Responder {
	return &Responder{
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

// Respond is used to respond to client's handshake request.
// On failure it closes the transport.
func (r *Responder) Respond(
	ctx context.Context,
	budget time.Duration,
	transport HandshakeTransportCloser,
) (int, *Handshake, error) {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = transport.Close() })
	id, h, err := r.attempt(transport)
	if errors.Is(err, ErrCookieRequired) {
		id, h, err = r.attempt(transport)
	}
	if !stop() {
		return 0, nil, ctx.Err()
	}
	if err != nil {
		_ = transport.Close()
		return 0, nil, err
	}
	return id, h, nil
}

func (r *Responder) attempt(transport HandshakeTransport) (int, *Handshake, error) {
	h := NewHandshakeServer(
		r.serverMLKEM1024PubKey,
		r.serverMLKEM1024PrivKey,
		r.serverX25519PubKey,
		r.serverX25519PrivKey,
		r.allowedPeers,
		r.cookieManager,
		r.loadMonitor,
		r.fragmentWriter,
	)
	id, err := h.ServerSideHandshake(transport)
	if err != nil {
		return 0, nil, err
	}
	return id, h, nil
}
