package session

import (
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"tungo/internal/protocol/chacha20"
	"tungo/internal/protocol/keys"
	"tungo/internal/transport/fragment"
)

// PeerSender is the egress path of a Peer.
//
// Close must not return while any encryption started outside Send is still
// in flight: Repository zeroes key material right after Close.
type PeerSender interface {
	Send(plaintext []byte) error
	Append(plaintext []byte) error
	Flush() error
	Close() error
}

type peerRekey interface {
	Handle(uint16, keys.KeyDeriver, []byte) ([]byte, uint16, bool, error)
	ObservePeerEpoch(uint16)
	ActivateSendEpoch(uint16)
}

// Peer is a session paired with its egress path — the unit stored in Repository.
//
// LIFECYCLE INVARIANT: The closed flag is set BEFORE zeroing crypto.
// Send and Decrypt hold cryptoMu from the closed check until they return,
// preventing concurrent zeroization. Encryption a sender performs after Send
// returns is stopped by PeerSender.Close before zeroization.
type Peer struct {
	crypto       chacha20.Crypto
	rekey        peerRekey
	sender       PeerSender
	internalIP   netip.Addr
	externalIP   netip.AddrPort
	clientPubKey []byte
	allowedAddrs map[netip.Addr]struct{}
	closed       atomic.Bool
	lastActivity atomic.Int64 // unix seconds
	roamedAddr   atomic.Pointer[netip.AddrPort]
	cryptoMu     sync.RWMutex // protects crypto from concurrent zeroize
	assembler    fragment.Assembler
	isPromoted   atomic.Bool
}

func NewPeer(
	crypto chacha20.Crypto,
	rekey peerRekey,
	internalIP netip.Addr,
	externalIP netip.AddrPort,
	peerSender PeerSender,
) *Peer {
	return NewPeerWithAuth(crypto, rekey, internalIP, externalIP, nil, nil, peerSender)
}

func NewPeerWithAuth(
	crypto chacha20.Crypto,
	rekey peerRekey,
	internalIP netip.Addr,
	externalIP netip.AddrPort,
	clientPubKey []byte,
	allowedIPs []netip.Prefix,
	peerSender PeerSender,
) *Peer {
	return newPeerWithAuth(
		crypto, rekey, internalIP, externalIP, clientPubKey, allowedIPs, peerSender,
	)
}

func newPeer(
	crypto chacha20.Crypto,
	rekey peerRekey,
	internalIP netip.Addr,
	externalIP netip.AddrPort,
	sender PeerSender,
) *Peer {
	return newPeerWithAuth(crypto, rekey, internalIP, externalIP, nil, nil, sender)
}

func newPeerWithAuth(
	crypto chacha20.Crypto,
	rekey peerRekey,
	internalIP netip.Addr,
	externalIP netip.AddrPort,
	clientPubKey []byte,
	allowedIPs []netip.Prefix,
	sender PeerSender,
) *Peer {
	allowedAddrs := make(map[netip.Addr]struct{}, len(allowedIPs))
	for _, prefix := range allowedIPs {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits())
		if prefix.IsSingleIP() {
			allowedAddrs[prefix.Addr()] = struct{}{}
			continue
		}
	}

	p := &Peer{
		crypto:       crypto,
		rekey:        rekey,
		sender:       sender,
		internalIP:   internalIP.Unmap(),
		externalIP:   externalIP,
		clientPubKey: append([]byte(nil), clientPubKey...),
		allowedAddrs: allowedAddrs,
	}
	p.lastActivity.Store(time.Now().Unix())
	return p
}

func (p *Peer) InternalAddr() netip.Addr {
	return p.internalIP
}

func (p *Peer) HandleRekey(
	carrierEpoch uint16,
	deriver keys.KeyDeriver,
	plaintext []byte,
) ([]byte, uint16, bool, error) {
	if p.rekey == nil {
		return nil, 0, false, nil
	}
	return p.rekey.Handle(carrierEpoch, deriver, plaintext)
}

func (p *Peer) ObservePeerEpoch(epoch uint16) {
	if p.rekey != nil {
		p.rekey.ObservePeerEpoch(epoch)
	}
}

func (p *Peer) ActivateSendEpoch(epoch uint16) {
	if p.rekey != nil {
		p.rekey.ActivateSendEpoch(epoch)
	}
}

func (p *Peer) IsSourceAllowed(srcIP netip.Addr) bool {
	srcIP = srcIP.Unmap()
	if srcIP == p.internalIP {
		return true
	}
	if _, ok := p.allowedAddrs[srcIP]; ok {
		return true
	}
	return false
}

// ExternalAddrPort returns the roamed address if set, otherwise the registration address.
func (p *Peer) ExternalAddrPort() netip.AddrPort {
	if addr := p.roamedAddr.Load(); addr != nil {
		return *addr
	}
	return p.externalIP
}

// SetExternalAddrPort atomically updates the external address after NAT roaming.
func (p *Peer) SetExternalAddrPort(addr netip.AddrPort) {
	p.roamedAddr.Store(&addr)
}

// IsClosed returns true if this peer has been marked for deletion.
func (p *Peer) IsClosed() bool {
	return p.closed.Load()
}

// TouchActivity records the current time as the last activity for this peer.
// Called after successful packet decryption (not on invalid/garbage packets).
func (p *Peer) TouchActivity() {
	p.lastActivity.Store(time.Now().Unix())
}

// LastActivity returns when data was last received from this peer.
func (p *Peer) LastActivity() time.Time {
	return time.Unix(p.lastActivity.Load(), 0)
}

// Decrypt decrypts data while protecting session crypto from concurrent
// lifecycle teardown and zeroization.
func (p *Peer) Decrypt(data []byte) ([]byte, uint16, error) {
	p.cryptoMu.RLock()
	defer p.cryptoMu.RUnlock()

	if p.closed.Load() {
		return nil, 0, ErrPeerClosed
	}
	return p.crypto.Decrypt(data)
}

// Send passes data to the egress sender while protecting session crypto from
// concurrent lifecycle teardown and zeroization.
func (p *Peer) Send(plaintext []byte) error {
	p.cryptoMu.RLock()
	defer p.cryptoMu.RUnlock()
	if p.closed.Load() {
		return ErrPeerClosed
	}
	return p.sender.Send(plaintext)
}

func (p *Peer) Append(plaintext []byte) error {
	p.cryptoMu.RLock()
	defer p.cryptoMu.RUnlock()
	if p.closed.Load() {
		return ErrPeerClosed
	}
	return p.sender.Append(plaintext)
}

func (p *Peer) Flush() error {
	p.cryptoMu.RLock()
	defer p.cryptoMu.RUnlock()
	if p.closed.Load() {
		return ErrPeerClosed
	}
	return p.sender.Flush()
}

// updateEgressAddr updates the egress writer's destination address after NAT roaming.
// Called by repository during UpdateExternalAddr.
func (p *Peer) updateEgressAddr(addr netip.AddrPort) {
	type addrPortSetter interface {
		SetAddrPort(netip.AddrPort)
	}
	if u, ok := p.sender.(addrPortSetter); ok {
		u.SetAddrPort(addr)
	}
}

// markClosed sets the closed flag. Called by repository during Delete.
// After this returns, crypto will be zeroed; callers must not use it.
func (p *Peer) markClosed() {
	p.closed.Store(true)
}

// AssembleFragment adds the body of one Fragment service frame and returns
// the service packet once all of its fragments have arrived (see
// fragment.Assembler.Assemble). The assembler is not safe for concurrent use.
func (p *Peer) AssembleFragment(fragment []byte) ([]byte, bool, error) {
	return p.assembler.Assemble(fragment)
}

func (p *Peer) IsPromoted() bool {
	return p.isPromoted.Load()
}

func (p *Peer) LogValue() slog.Value {
	ext := p.ExternalAddrPort()
	return slog.GroupValue(
		slog.Any("external_addr", UnmapAddrPort(ext)),
		slog.Any("internal_ip", p.InternalAddr().Unmap()),
	)
}

func UnmapAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
