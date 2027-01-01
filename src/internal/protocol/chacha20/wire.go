package chacha20

import (
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// UDP wire:
	// | 8B       | 12B (last 2B - epoch) | NB       | 16B      |
	// | Route ID | Nonce                 | Payload  | AEAD tag |

	// UDPRouteIDSize is a number of bytes storing of RouteID used in UDP connections.
	UDPRouteIDSize = 8

	// AEAD tag (16 bytes)
	UDPAEADTag = chacha20poly1305.Overhead
	// UDPOverhead includes route-id (8 bytes), nonce (12 bytes), and AEAD tag (16 bytes).
	UDPOverhead      = UDPRouteIDSize + chacha20poly1305.NonceSize + UDPAEADTag
	UDPPayloadOffset = UDPRouteIDSize + chacha20poly1305.NonceSize

	// TCP wire:
	// | 2B    | NB      | 16B      |
	// | Epoch | Payload | AEAD tag |

	// TCPEpochPrefixSize is the number of bytes prepended to every encrypted frame.
	TCPEpochPrefixSize = 2
	// TCPOverhead is the 2-byte epoch prefix plus the poly1305 tag added
	// to every TCP frame. Nonce is not on the wire — it is derived from the
	// deterministic counter incremented based on strict TCP-delivery order.
	TCPOverhead = chacha20poly1305.Overhead + TCPEpochPrefixSize
)
