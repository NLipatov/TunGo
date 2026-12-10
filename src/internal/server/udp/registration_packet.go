package udp

import transport "tungo/internal/transport/udp"

// registrationPacket holds one handshake message for a registering client:
// either a datagram queued as is (a legacy IK msg1) or a message assembled
// from fragments. MaxFragmentedMessageSize bounds every legitimate message,
// as long as it stays above the legacy IK msg1 size; a larger untagged
// datagram is junk and is dropped by enqueue.
// The buffer is pre-allocated and reused, so no per-packet allocations happen
// once the queue is created.
type registrationPacket struct {
	n      int
	buffer [transport.MaxFragmentedMessageSize]byte
}
