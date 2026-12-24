// Package wireguardendpoint owns a symmetric userspace L3 WireGuard endpoint.
// The official engine authenticates packets; Splicore owns DNS, IP flows and
// their routing, lifecycle and credential metadata.
package wireguardendpoint

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/engine/clientio"
	"github.com/ike-sh/Splicore/internal/splicore/nativetun"
	"github.com/ike-sh/Splicore/internal/splicore/underlay"
	"golang.zx2c4.com/wireguard/device"
)

type Identity struct {
	PeerID        string `json:"peer_id,omitempty"`
	EndpointTag   string `json:"endpoint_tag"`
	PeerPublicKey string `json:"peer_public_key"`
}
type identityKey struct{}

func PeerIdentity(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

type Options struct {
	LookupHost     func(context.Context, string) ([]netip.Addr, error)
	LookupEndpoint func(context.Context, string) ([]netip.Addr, error)
	Dispatcher     nativetun.Dispatcher
	Underlay       *underlay.Factory
}
type State string

const (
	Created  State = "CREATED"
	Starting State = "STARTING"
	Active   State = "ACTIVE"
	Closing  State = "CLOSING"
	Closed   State = "CLOSED"
)

type route struct {
	prefix    netip.Prefix
	publicKey string
}
type Endpoint struct {
	managed       *peerRouter
	revision      identity.Revision
	wantActive    bool
	resolved      map[string]E.WireGuardPeer
	operation     sync.Mutex
	pending       *clientio.Owner
	config        E.WireGuard
	options       Options
	ctx           context.Context
	cancel        context.CancelFunc
	done          chan struct{}
	state         State
	device        *device.Device
	bind          *udpBind
	tun           *memoryTUN
	stack         *nativetun.Runtime
	backend       WireGuardBackend
	backendStatus BackendStatus
	kernelFactory func(*Endpoint, E.WireGuard) (WireGuardBackend, error)
	routes        []route
	addresses     []netip.Addr
	err           error
}

func tunnelAddresses(config E.WireGuard) []netip.Addr {
	addresses := make([]netip.Addr, len(config.Addresses))
	for i, raw := range config.Addresses {
		addresses[i] = netip.MustParsePrefix(raw).Addr()
	}
	return addresses
}

func New(parent context.Context, config E.WireGuard, options Options) (*Endpoint, error) {
	config, err := config.PrepareManaged(time.Now())
	if err != nil {
		return nil, err
	}
	if (!nativetun.Included && config.RequestedBackend() == E.Userspace) || options.Dispatcher == nil || options.Underlay == nil {
		return nil, nativetun.ErrUnavailable
	}
	ctx, cancel := context.WithCancel(parent)
	e := &Endpoint{config: config, options: options, ctx: ctx, cancel: cancel, done: make(chan struct{}), state: Created, pending: clientio.New(), backendStatus: BackendStatus{Requested: config.RequestedBackend(), PeerCount: len(config.Peers)}}
	e.addresses = tunnelAddresses(config)
	if config.Managed {
		e.managed = newPeerRouter()
		e.revision = 1
		e.backendStatus.PeerCount = len(config.ActivePeers())
	} else {
		for _, peer := range config.Peers {
			for _, raw := range peer.AllowedIPs {
				e.routes = append(e.routes, route{netip.MustParsePrefix(raw).Masked(), peer.PublicKey})
			}
		}
	}
	go e.shutdown()
	return e, nil
}

func (e *Endpoint) Start(ctx context.Context) error {
	e.operation.Lock()
	if e.state != Created {
		e.operation.Unlock()
		return errors.New("WireGuard endpoint already started or closed")
	}
	e.wantActive = true
	err := e.startLocked(ctx)
	if e.managed != nil {
		e.managed.admitted.Store(err == nil && e.state == Active)
	}
	e.operation.Unlock()
	if err != nil {
		_ = e.Close()
	}
	return err
}

func (e *Endpoint) startLocked(ctx context.Context) error {
	if e.state != Created || e.ctx.Err() != nil {
		return net.ErrClosed
	}
	if e.managed != nil && len(e.config.ActivePeers()) == 0 {
		return ctx.Err()
	}
	e.state = Starting
	request, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(e.ctx, cancel)
	defer func() { stop(); cancel() }()
	resolved := e.config.Clone()
	if e.managed != nil {
		resolved.Peers = resolved.ActivePeers()
	}
	for i, peer := range resolved.Peers {
		p, err := e.resolvePeer(request, peer)
		if err != nil {
			return err
		}
		resolved.Peers[i] = p
	}
	e.backendStatus = BackendStatus{Requested: e.config.RequestedBackend(), PeerCount: len(resolved.Peers)}
	if e.config.RequestedBackend() != E.Userspace {
		factory := e.kernelFactory
		if factory == nil {
			factory = newKernelBackend
		}
		b, err := factory(e, resolved)
		if err == nil && b == nil {
			err = &BackendError{Class: RuntimeFailure, Operation: "nil kernel backend"}
		}
		if err == nil {
			e.backend = b
			err = b.Prepare(request)
			if err == nil {
				err = b.Start(request)
			}
		}
		if err == nil {
			e.backendStatus.Selected = E.Kernel
			e.backendStatus.Availability = Supported
			e.state = Active
			return nil
		}
		e.backendStatus.Availability = backendAvailability(err)
		if b != nil {
			if cleanup := b.Close(); cleanup != nil {
				err = errors.Join(err, &BackendError{Class: CleanupFailure, Operation: "rollback", Cause: cleanup})
				e.backendStatus.Availability = backendAvailability(err)
				return err
			}
		}
		e.backend = nil
		if e.config.RequestedBackend() != E.Auto || !fallbackEligible(err) {
			return err
		}
	}
	if !nativetun.Included {
		return nativetun.ErrUnavailable
	}
	e.backend = &userspaceBackend{e: e, config: resolved}
	if err := e.backend.Prepare(request); err != nil {
		return err
	}
	if err := e.backend.Start(request); err != nil {
		return err
	}
	e.backendStatus.Selected = E.Userspace
	e.state = Active
	return nil
}

func (e *Endpoint) startUserspace(request context.Context, config E.WireGuard) error {
	var configuration strings.Builder
	key := config.PrivateKey.Reveal()
	fmt.Fprintf(&configuration, "private_key=%s\nlisten_port=%d\nreplace_peers=true\n", hex.EncodeToString(key[:]), config.ListenPort)
	for _, peer := range config.Peers {
		writePeer(&configuration, peer)
	}
	if err := request.Err(); err != nil {
		return err
	}
	protected, err := e.options.Underlay.New(underlay.Scope{Purpose: underlay.ProxyUnderlay})
	if err != nil {
		return err
	}
	e.tun = newMemoryTUN(e.config.InnerMTU())
	e.tun.managed = e.managed
	e.bind = &udpBind{protected: protected, ctx: e.ctx}
	// Upstream UAPI errors and debug messages can contain configuration material.
	// Keep this logger silent and expose only the typed operational status below.
	logger := &device.Logger{Verbosef: func(string, ...any) {}, Errorf: func(string, ...any) {}}
	e.device = device.NewDevice(e.tun, e.bind, logger)
	if err = e.device.IpcSet(configuration.String()); err != nil {
		return errors.New("WireGuard engine configuration rejected")
	}
	if e.managed != nil {
		e.resolved = make(map[string]E.WireGuardPeer)
		links := make(map[string]*peerLink)
		for _, peer := range config.Peers {
			l, err := e.prepareLink(peer)
			if err != nil {
				for _, prev := range links {
					_ = prev.close()
				}
				return err
			}
			links[peer.ID] = l
			e.resolved[peer.ID] = peer
		}
		e.managed.publish(links, e.config.Peers)
	} else {
		e.stack, err = nativetun.New(e.ctx, stackDevice{e.tun}, nativetun.Options{MTU: uint32(e.config.InnerMTU()), Addresses: e.addresses, Dispatcher: authenticatedDispatcher{e}})
		if err != nil {
			return err
		}
		if err = e.stack.Start(); err != nil {
			return err
		}
	}
	if err = e.device.Up(); err != nil {
		return errors.New("WireGuard UDP bind unavailable")
	}
	if err = request.Err(); err != nil {
		return err
	}
	e.state = Active
	return nil
}

func (e *Endpoint) shutdown() {
	<-e.ctx.Done()
	e.pending.Close()
	e.operation.Lock()
	defer e.operation.Unlock()
	e.state = Closing
	if e.backend != nil {
		e.err = errors.Join(e.err, e.backend.Close())
	}
	e.state = Closed
	close(e.done)
}

func (e *Endpoint) closeUserspace() error {
	var err error
	if e.managed != nil {
		e.managed.admitted.Store(false)
		links := e.managed.table.Load().links
		e.managed.publish(nil)
		for _, link := range links {
			err = errors.Join(err, link.close())
		}
		e.resolved = nil
	}
	if e.stack != nil {
		err = errors.Join(err, e.stack.Close())
	}
	if e.device != nil {
		e.device.Close()
		<-e.device.Wait()
		e.device = nil
	}
	if e.tun != nil {
		_ = e.tun.Close()
		e.tun.drain()
	}
	if e.bind != nil {
		err = errors.Join(err, e.bind.Close())
	}
	e.stack = nil
	e.tun = nil
	e.bind = nil
	return err
}
func (e *Endpoint) Close() error                        { e.cancel(); <-e.done; return e.err }
func (e *Endpoint) SupportsNetwork(network string) bool { return network == "tcp" || network == "udp" }

func (e *Endpoint) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return e.resolveWith(ctx, host, e.options.LookupHost)
}

func (e *Endpoint) resolveWith(ctx context.Context, host string, lookup func(context.Context, string) ([]netip.Addr, error)) ([]netip.Addr, error) {
	request, done, err := e.pending.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	bounded, cancel := context.WithTimeout(request, 5*time.Second)
	defer cancel()
	ctx = bounded
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if lookup == nil {
		lookup = e.options.LookupHost
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if lookup == nil {
		return nil, errors.New("WireGuard requires Core DNS for domain resolution")
	}
	ips, err := lookup(ctx, host)
	if err != nil {
		return nil, &resolutionError{err}
	}
	result := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if ip.IsValid() && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() {
			result = append(result, ip.Unmap())
		}
	}
	if len(result) == 0 {
		return nil, errors.New("WireGuard Core DNS returned no usable address")
	}
	return result, nil
}

// peerFor is used only behind the official authenticated TUN ingress, or for
// outbound route selection. Managed routes use immutable snapshots. Static endpoints
// keep the same routes throughout the device lifetime. The engine has already proved
// that its cryptographic peer equals the source's longest-prefix owner.
func (e *Endpoint) peerFor(ip netip.Addr) (string, bool) {
	if e.managed != nil {
		if l := e.managed.lookup(ip); l != nil {
			return l.peer.PublicKey, true
		}
		return "", false
	}
	best := -1
	key := ""
	for _, r := range e.routes {
		if r.prefix.Bits() > best && r.prefix.Contains(ip) {
			best = r.prefix.Bits()
			key = r.publicKey
		}
	}
	return key, key != ""
}

func (e *Endpoint) target(ctx context.Context, target access.Endpoint) (netip.AddrPort, netip.Addr, *peerLink, error) {
	if target.Validate() != nil {
		return netip.AddrPort{}, netip.Addr{}, nil, E.ErrInvalid
	}
	ips, err := e.resolve(ctx, target.Host)
	if err != nil {
		return netip.AddrPort{}, netip.Addr{}, nil, err
	}
	for _, ip := range ips {
		// Pin the local addresses and the stack to the same generation.
		var link *peerLink
		var addresses []netip.Addr
		if e.managed != nil {
			link = e.managed.lookup(ip)
			if link == nil {
				continue
			}
			addresses = link.addresses
		} else {
			addresses = e.addresses
		}
		local := netip.Addr{}
		own := false
		for _, address := range addresses {
			if address == ip {
				own = true
			}
			if !local.IsValid() && address.Is4() == ip.Is4() {
				local = address
			}
		}
		if own || !local.IsValid() {
			continue
		}
		if link != nil {
			return netip.AddrPortFrom(ip, target.Port), local, link, nil
		}
		if _, ok := e.peerFor(ip); ok {
			return netip.AddrPortFrom(ip, target.Port), local, nil, nil
		}
	}
	return netip.AddrPort{}, netip.Addr{}, nil, errors.New("WireGuard destination has no AllowedIPs route")
}

type outboundStack interface {
	DialTCP(context.Context, netip.Addr, netip.AddrPort) (net.Conn, error)
	ListenUDP(context.Context, netip.Addr) (net.PacketConn, error)
}

type outboundRoute struct {
	stack  outboundStack
	link   *peerLink
	remote netip.AddrPort
	local  netip.Addr
}

func (e *Endpoint) outbound(ctx context.Context, target access.Endpoint) (outboundRoute, error) {
	var route outboundRoute
	// A managed mutation holds operation while joining retired dispatchers.
	// A dispatcher routing back through this endpoint must never wait on it.
	// Pin the stack selected by the same snapshot that resolved the route.
	if e.managed != nil {
		if !e.managed.admitted.Load() || e.ctx.Err() != nil {
			return route, net.ErrClosed
		}
	} else {
		e.operation.Lock()
		if e.state == Active && e.ctx.Err() == nil {
			route.stack = e.backend
		}
		e.operation.Unlock()
		if route.stack == nil {
			return route, net.ErrClosed
		}
	}
	var err error
	route.remote, route.local, route.link, err = e.target(ctx, target)
	if route.link != nil {
		route.stack = route.link.stack
	}
	return route, err
}

func (e *Endpoint) DialContext(ctx context.Context, target access.Endpoint) (net.Conn, error) {
	request, done, err := e.pending.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	route, err := e.outbound(request, target)
	if err != nil {
		return nil, err
	}
	return route.stack.DialTCP(request, route.local, route.remote)
}

func (e *Endpoint) ListenPacket(ctx context.Context, target access.Endpoint) (net.PacketConn, error) {
	request, done, err := e.pending.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	route, err := e.outbound(request, target)
	if err != nil {
		return nil, err
	}
	packet, err := route.stack.ListenUDP(request, route.local)
	if err != nil {
		return nil, err
	}
	return newOwnedPacket(packet, e, route.local, route.link)
}

// Keep resolver diagnostics out of status/errors while preserving error identity.
type resolutionError struct{ cause error }

func (e *resolutionError) Error() string { return "WireGuard Core DNS resolution failed" }
func (e *resolutionError) Unwrap() error { return e.cause }

type authenticatedDispatcher struct{ endpoint *Endpoint }

func (d authenticatedDispatcher) identity(ctx context.Context, source netip.AddrPort) (context.Context, bool) {
	for _, local := range d.endpoint.addresses {
		if source.Addr() == local {
			return ctx, false
		}
	}
	key, ok := d.endpoint.peerFor(source.Addr())
	if !ok {
		return ctx, false
	}
	return context.WithValue(ctx, identityKey{}, Identity{EndpointTag: d.endpoint.config.Tag, PeerPublicKey: key}), true
}

func (d authenticatedDispatcher) TCP(ctx context.Context, c net.Conn, source, destination netip.AddrPort) {
	ctx, ok := d.identity(ctx, source)
	if !ok {
		_ = c.Close()
		return
	}
	d.endpoint.options.Dispatcher.TCP(ctx, c, source, destination)
}

func (d authenticatedDispatcher) UDP(ctx context.Context, c net.Conn, source, destination netip.AddrPort) {
	ctx, ok := d.identity(ctx, source)
	if !ok {
		_ = c.Close()
		return
	}
	d.endpoint.options.Dispatcher.UDP(ctx, c, source, destination)
}

type PeerStatus struct {
	ID                 string        `json:"id,omitempty"`
	Name               string        `json:"name,omitempty"`
	Enabled            bool          `json:"enabled"`
	CreatedAt          time.Time     `json:"created_at,omitzero"`
	Policy             *E.PeerPolicy `json:"policy,omitempty"`
	HasPSK             bool          `json:"has_psk"`
	PublicKey          string        `json:"public_key"`
	ConfiguredEndpoint string        `json:"configured_endpoint,omitempty"`
	CurrentEndpoint    string        `json:"current_endpoint,omitempty"`
	LastHandshake      time.Time     `json:"last_handshake,omitzero"`
	RXBytes            uint64        `json:"rx_bytes"`
	TXBytes            uint64        `json:"tx_bytes"`
	Keepalive          int           `json:"persistent_keepalive_interval"`
	AllowedIPs         []string      `json:"allowed_ips"`
}
type Status struct {
	Managed        bool              `json:"managed,omitempty"`
	Revision       identity.Revision `json:"revision,omitempty"`
	StartRequested bool              `json:"start_requested,omitempty"`
	BackendStatus
	Tag           string       `json:"tag"`
	State         State        `json:"state"`
	Addresses     []string     `json:"addresses"`
	MTU           int          `json:"mtu"`
	ListenPort    int          `json:"listen_port"`
	UDPResources  int          `json:"udp_resources"`
	QueuedPackets int          `json:"queued_packets"`
	Peers         []PeerStatus `json:"peers"`
}

func (e *Endpoint) Status() Status {
	e.operation.Lock()
	defer e.operation.Unlock()
	status := Status{Managed: e.managed != nil, Revision: e.revision, StartRequested: e.managed != nil && e.wantActive, BackendStatus: e.backendStatus, Tag: e.config.Tag, State: e.state, Addresses: append([]string(nil), e.config.Addresses...), MTU: e.config.InnerMTU(), ListenPort: e.config.ListenPort, Peers: make([]PeerStatus, len(e.config.Peers))}
	for i, p := range e.config.Clone().Peers {
		status.Peers[i] = PeerStatus{ID: p.ID, Name: p.Name, Enabled: p.IsEnabled(), CreatedAt: p.CreatedAt, Policy: p.Policy, HasPSK: p.PreSharedKey.Present(), PublicKey: p.PublicKey, ConfiguredEndpoint: p.Endpoint, Keepalive: p.PersistentKeepaliveInterval, AllowedIPs: p.AllowedIPs}
	}
	if e.backend != nil && e.state != Closed {
		e.backend.Status(&status)
	}
	return status
}

func (e *Endpoint) userspaceStatus(status *Status) {
	peers := map[string]*PeerStatus{}
	for i, p := range status.Peers {
		key, _ := E.DecodeKey(p.PublicKey)
		peers[hex.EncodeToString(key[:])] = &status.Peers[i]
	}
	if e.bind != nil {
		status.UDPResources = e.bind.resources()
	}
	if e.tun != nil {
		status.QueuedPackets = len(e.tun.decrypted) + len(e.tun.plaintext)
		if e.managed != nil {
			status.QueuedPackets += len(e.managed.outgoing)
			for _, link := range e.managed.table.Load().links {
				status.QueuedPackets += len(link.device.decrypted)
			}
		}
	}
	if e.device == nil || e.state == Closed {
		return
	}
	raw, err := e.device.IpcGet()
	if err != nil {
		return
	}
	var current *PeerStatus
	var seconds int64
	for line := range strings.SplitSeq(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "listen_port":
			status.ListenPort, _ = strconv.Atoi(v)
		case "public_key":
			current = peers[v]
			seconds = 0
		case "endpoint":
			if current != nil {
				current.CurrentEndpoint = v
			}
		case "rx_bytes":
			if current != nil {
				current.RXBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "tx_bytes":
			if current != nil {
				current.TXBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "last_handshake_time_sec":
			seconds, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nanoseconds, _ := strconv.ParseInt(v, 10, 64)
			if current != nil && seconds != 0 {
				current.LastHandshake = time.Unix(seconds, nanoseconds)
			}
		}
	}
}
