package fragment

import (
	"errors"
	"math/rand/v2"
	"slices"
)

// Fragmented message wire format: [id - 1b][cur - 1b][total - 1b][payload]
// id    - random per send; tells the current attempt apart from an earlier one, not unique
// cur   - index of the current fragment, 0-based.
// total - number of fragments in the message
//
// MaxFragments and MaxFragmentedMessageSize are receiver limits, not part of
// the wire format: they bound memory spent on unauthenticated assemblies and
// can be raised without changing the format.
const (
	FragmentHeaderSize            = 3 // id, cur, total
	MaxFragments                  = 16
	MaxFragmentedMessageSize      = 1024 * 5 // 5KB
	Marker                   byte = 0
)

var (
	ErrInvalidFragment           = errors.New("invalid fragment")
	ErrFragmentedMessageTooLarge = errors.New("fragmented message too large")
)

// Split cuts data into fragments of at most maxFragmentSize bytes each,
// header included, so the caller passes its datagram budget minus its own
// framing. Every call picks a fresh random id, so a retransmission never mixes
// with leftovers of an earlier send.
//
// It fails with ErrFragmentedMessageTooLarge when data exceeds
// MaxFragmentedMessageSize, and with ErrInvalidFragment when data is empty,
// maxFragmentSize leaves no room for payload or the message would need more
// than MaxFragments fragments.
func Split(data []byte, maxFragmentSize int) ([][]byte, error) {
	if len(data) == 0 {
		return nil, ErrInvalidFragment
	}
	if len(data) > MaxFragmentedMessageSize {
		return nil, ErrFragmentedMessageTooLarge
	}
	maxPayloadSize := maxFragmentSize - FragmentHeaderSize
	if maxPayloadSize <= 0 {
		return nil, ErrInvalidFragment
	}
	total := len(data) / maxPayloadSize
	if len(data)%maxPayloadSize != 0 {
		total++
	}
	if total > MaxFragments {
		return nil, ErrInvalidFragment
	}
	fragments := make([][]byte, total)
	remaining := data
	id := rand.IntN(256)
	var cur int
	for len(remaining) > 0 {
		n := min(maxPayloadSize, len(remaining))
		fragment := make([]byte, n+FragmentHeaderSize)
		fragment[0] = byte(id)
		fragment[1] = byte(cur)
		fragment[2] = byte(total)
		copy(fragment[FragmentHeaderSize:], remaining)
		fragments[cur] = fragment
		remaining = remaining[n:]
		cur++
	}
	return fragments, nil
}

// Assembler collects the fragments of one message at a time from a single
// source: one per handshake registration, one per tunnel session. A sender
// has at most one fragmented message in flight, so a fragment with a new id
// means the previous attempt was abandoned and drops its unfinished assembly.
//
// The zero value is an empty assembler ready to use. Not safe for concurrent
// use.
type Assembler struct {
	id        int
	fragments [][]byte
	size      int
}

// Assemble adds one fragment and returns the message once all of its
// fragments have arrived; until then it returns done == false. Fragments may
// arrive in any order; a duplicate is ignored and the first copy wins. The
// payload is copied, so the caller may reuse its read buffer.
//
// A malformed fragment fails with ErrInvalidFragment and leaves the assembly
// in progress untouched, so junk datagrams cannot break a real message. A
// fragment that reuses the current id with a different total fails with
// ErrInvalidFragment, and exceeding MaxFragmentedMessageSize fails with
// ErrFragmentedMessageTooLarge; both drop the assembly. After returning a
// message the assembler is empty again.
func (a *Assembler) Assemble(fragment []byte) ([]byte, bool, error) {
	if len(fragment) <= FragmentHeaderSize {
		return nil, false, ErrInvalidFragment
	}
	id := int(fragment[0])
	cur := int(fragment[1])
	total := int(fragment[2])
	if total > MaxFragments {
		return nil, false, ErrInvalidFragment
	}
	if cur >= total {
		return nil, false, ErrInvalidFragment
	}
	payload := fragment[FragmentHeaderSize:]
	if a.id == id && len(a.fragments) != total && a.size > 0 {
		*a = Assembler{}
		return nil, false, ErrInvalidFragment
	}
	if a.id != id || len(a.fragments) != total {
		a.id = id
		a.fragments = make([][]byte, total)
		a.size = 0
	}
	// duplicate: the first copy wins; accepted fragments are never empty
	if len(a.fragments[cur]) > 0 {
		return nil, false, nil
	}
	a.size += len(payload)
	if a.size > MaxFragmentedMessageSize {
		*a = Assembler{}
		return nil, false, ErrFragmentedMessageTooLarge
	}
	a.fragments[cur] = make([]byte, len(payload))
	copy(a.fragments[cur], payload)
	if slices.ContainsFunc(a.fragments, func(fragment []byte) bool {
		return len(fragment) == 0
	}) {
		return nil, false, nil
	}
	result := make([]byte, 0, a.size)
	for _, fragment := range a.fragments {
		result = append(result, fragment...)
	}
	*a = Assembler{}
	return result, true, nil
}
