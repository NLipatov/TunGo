package chacha20

import (
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// UDP wire:
	// | 0-7b     | 8-19b (last 2b - epoch) | 20-1519b (<= MTU) | 1520+b            |
	// | Route ID | Nonce (8-19b)           | Payload           | AEAD tag headroom |

	// UDPRouteIDSize is a number of bytes storing of RouteID used in UDP connections.
	UDPRouteIDSize = 8

	// UDPOverhead includes route-id (8 bytes), nonce (12 bytes), and AEAD tag (16 bytes).
	UDPOverhead      = UDPRouteIDSize + chacha20poly1305.NonceSize + chacha20poly1305.Overhead
	UDPPayloadOffset = UDPRouteIDSize + chacha20poly1305.NonceSize

	// ToDo: TCP wire:

	// TCPEpochPrefixSize is the number of bytes prepended to every encrypted frame.
	TCPEpochPrefixSize = 2
	// TCPOverhead is the 2-byte epoch prefix plus the poly1305 tag added
	// to every TCP frame. Nonce is not on the wire — it is derived from the
	// deterministic counter incremented based on strict TCP-delivery order.
	TCPOverhead = chacha20poly1305.Overhead + TCPEpochPrefixSize
)
