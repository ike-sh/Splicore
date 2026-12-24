package wireguardendpoint

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"

	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/engine/clientio"
	"github.com/ike-sh/Splicore/internal/splicore/nativetun"
)

// One WireGuard device and protected UDP bind serve the endpoint. Each managed
// peer has its own IP stack. An old TCP tuple, UDP association or reassembly
// queue can never be looked up in another peer's stack after address reuse.
type peerRouter struct {
	admitted atomic.Bool
	table    atomic.Pointer[peerTable]
	outgoing chan peerFrame
}
type peerTable struct {
	links   map[string]*peerLink
	routes  map[netip.Prefix]*peerLink
	lengths []int
}
type peerFrame struct {
	link *peerLink
	data []byte
}
type peerLink struct {
	packets     *clientio.Owner
	e           *Endpoint
	peer        E.WireGuardPeer
	addresses   []netip.Addr
	device      *memoryTUN
	stack       *nativetun.Runtime
	allow, deny []netip.Prefix
}

func newPeerRouter() *peerRouter {
	r := &peerRouter{outgoing: make(chan peerFrame, 256)}
	r.table.Store(&peerTable{links: map[string]*peerLink{}})
	return r
}

// A present prefix with a nil link is reserved, but cannot forward traffic.
// During a change reserve both the previous and proposed addresses. Disabled
// peers keep their reservations across restarts and server key rotations.
func (r *peerRouter) publish(links map[string]*peerLink, configs ...[]E.WireGuardPeer) {
	t := &peerTable{links: links, routes: make(map[netip.Prefix]*peerLink)}
	var seen [129]bool
	for _, peers := range configs {
		for _, peer := range peers {
			for _, raw := range peer.AllowedIPs {
				prefix := netip.MustParsePrefix(raw).Masked()
				t.routes[prefix] = links[peer.ID]
				bits := prefix.Bits()
				if !seen[bits] {
					seen[bits] = true
					t.lengths = append(t.lengths, bits)
				}
			}
		}
	}
	slices.Sort(t.lengths)
	slices.Reverse(t.lengths)
	r.table.Store(t)
}

func (t *peerTable) route(ip netip.Addr) (*peerLink, bool) {
	for _, bits := range t.lengths {
		if bits <= ip.BitLen() {
			if l, found := t.routes[netip.PrefixFrom(ip, bits).Masked()]; found {
				return l, true
			}
		}
	}
	return nil, false
}

func (r *peerRouter) lookup(ip netip.Addr) *peerLink {
	if !r.admitted.Load() || !ip.IsValid() {
		return nil
	}
	link, _ := r.table.Load().route(ip)
	return link
}

func (l *peerLink) close() error {
	l.packets.Close()
	return l.stack.Close()
}

// The WireGuard device has already authenticated the packet and checked its
// inner source against AllowedIPs. Only inspect the fixed IP address fields.
func frameAddress(b []byte, source bool) netip.Addr {
	if len(b) == 0 {
		return netip.Addr{}
	}
	var offset, size int
	switch b[0] >> 4 {
	case 4:
		offset, size = 12, 4
	case 6:
		offset, size = 8, 16
	default:
		return netip.Addr{}
	}
	if len(b) < offset+2*size {
		return netip.Addr{}
	}
	if !source {
		offset += size
	}
	a, _ := netip.AddrFromSlice(b[offset : offset+size])
	return a
}

func (r *peerRouter) deliver(b []byte) {
	l := r.lookup(frameAddress(b, true))
	if l == nil {
		return
	}
	// The queue is owned by this generation alone. One congested peer must
	// not stall device retirement or traffic for unrelated peers.
	select {
	case <-l.device.done:
	case l.device.decrypted <- b:
	default:
	}
}
func (r *peerRouter) read(done <-chan struct{}, dst []byte, sizes []int) (int, error) {
	for {
		select {
		case <-done:
			return 0, net.ErrClosed
		case f := <-r.outgoing:
			if r.lookup(frameAddress(f.data, false)) != f.link {
				continue
			}
			if len(dst) < len(f.data) {
				return 0, io.ErrShortBuffer
			}
			sizes[0] = copy(dst, f.data)
			return 1, nil
		}
	}
}

type peerDevice struct {
	stackDevice
	link *peerLink
}

func (d peerDevice) Write(b []byte) (int, error) {
	if len(b) > d.tun.innerMTU() {
		return 0, io.ErrShortBuffer
	}
	select {
	case <-d.tun.done:
		return 0, net.ErrClosed
	case d.link.e.managed.outgoing <- peerFrame{d.link, append([]byte(nil), b...)}:
		return len(b), nil
	}
}

func (e *Endpoint) prepareLink(p E.WireGuardPeer) (*peerLink, error) {
	return e.prepareLinkFor(p, e.addresses, e.config.InnerMTU())
}

func (e *Endpoint) prepareLinkFor(p E.WireGuardPeer, addresses []netip.Addr, mtu int) (*peerLink, error) {
	l := &peerLink{packets: clientio.New(), e: e, peer: p, addresses: addresses, device: newMemoryTUN(mtu)}
	if p.Policy != nil {
		for _, s := range p.Policy.Allow {
			l.allow = append(l.allow, netip.MustParsePrefix(s))
		}
		for _, s := range p.Policy.Deny {
			l.deny = append(l.deny, netip.MustParsePrefix(s))
		}
	}
	stack, err := nativetun.New(e.ctx, peerDevice{stackDevice{l.device}, l}, nativetun.Options{MTU: uint32(mtu), Addresses: addresses, Dispatcher: l})
	if err != nil {
		_ = l.device.Close()
		return nil, err
	}
	l.stack = stack
	if err = stack.Start(); err != nil {
		_ = stack.Close()
		_ = l.device.Close()
		return nil, err
	}
	return l, nil
}

func (l *peerLink) admit(ctx context.Context, source, dest netip.AddrPort) (context.Context, bool) {
	src, ip := source.Addr(), dest.Addr()
	router := l.e.managed
	if !router.admitted.Load() || !src.IsValid() || !ip.IsValid() || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() {
		return ctx, false
	}
	table := router.table.Load()
	if owner, _ := table.route(src); owner != l {
		return ctx, false
	}
	if other, reserved := table.route(ip); reserved && other != l {
		return ctx, false
	}
	local := ip.IsLoopback()
	for _, addr := range l.addresses {
		if addr == src {
			return ctx, false
		}
		local = local || ip == addr
	}
	if p := l.peer.Policy; p != nil {
		if (p.DenyLocal || p.PublicOnly) && (local || hostAddress(ip)) {
			return ctx, false
		}
		if p.PublicOnly && (!ip.IsGlobalUnicast() || ip.IsPrivate() || nonPublic(ip)) {
			return ctx, false
		}
		for _, prefix := range l.deny {
			if prefix.Contains(ip) {
				return ctx, false
			}
		}
		ok := len(l.allow) == 0
		for _, prefix := range l.allow {
			if prefix.Contains(ip) {
				ok = true
				break
			}
		}
		if !ok {
			return ctx, false
		}
	}
	return context.WithValue(ctx, identityKey{}, Identity{EndpointTag: l.e.config.Tag, PeerPublicKey: l.peer.PublicKey, PeerID: l.peer.ID}), true
}

var specialUsePrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("100::/64"),
}

// Inspect local interface ownership only for the policies that require it.
func hostAddress(ip netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, addr := range addrs {
		if network, ok := addr.(*net.IPNet); ok {
			if actual, ok := netip.AddrFromSlice(network.IP); ok && actual.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

func nonPublic(ip netip.Addr) bool {
	for _, prefix := range specialUsePrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (l *peerLink) TCP(ctx context.Context, c net.Conn, src, dst netip.AddrPort) {
	ctx, ok := l.admit(ctx, src, dst)
	if !ok {
		_ = c.Close()
		return
	}
	l.e.options.Dispatcher.TCP(ctx, c, src, dst)
}
func (l *peerLink) UDP(ctx context.Context, c net.Conn, src, dst netip.AddrPort) {
	ctx, ok := l.admit(ctx, src, dst)
	if !ok {
		_ = c.Close()
		return
	}
	l.e.options.Dispatcher.UDP(ctx, c, src, dst)
}
