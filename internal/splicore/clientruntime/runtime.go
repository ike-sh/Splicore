// Package clientruntime owns local sockets, sessions and immutable routing generations.
package clientruntime

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/client"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	P "github.com/ike-sh/Splicore/internal/splicore/domain/networkpolicy"
	"github.com/ike-sh/Splicore/internal/splicore/engine/clientio"
	"github.com/ike-sh/Splicore/internal/splicore/networkruntime"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	httpproxy "github.com/ike-sh/Splicore/internal/splicore/protocol/http"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/socks"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/socks5"
	"github.com/ike-sh/Splicore/internal/splicore/registry"
	"github.com/ike-sh/Splicore/internal/splicore/underlay"
)

type counter struct {
	guard                                       tunnelCounter
	errors                                      atomic.Int64
	upload, download, total, active             atomic.Int64
	udpTotal, udpActive, packetsUp, packetsDown atomic.Int64
}
type passiveHealth struct {
	available bool
	lastError string
	at        time.Time
}

var (
	succeededHealth = &passiveHealth{available: true}
	failedHealth    = &passiveHealth{lastError: "outbound_connection_failed"}
)

func (c *counter) stats() TrafficStats {
	return TrafficStats{Errors: c.errors.Load(), Stats: ports.Stats{Upload: c.upload.Load(), Download: c.download.Load(), Sessions: c.total.Load(), Active: c.active.Load()}, UDPAssociations: c.udpTotal.Load(), UDPActive: c.udpActive.Load(), PacketsUpload: c.packetsUp.Load(), PacketsDownload: c.packetsDown.Load()}
}

type snapshot struct {
	accountCounters                       map[identity.ID]*counter
	auth                                  map[identity.ID][]proxyIdentity
	underlay                              *underlay.Lease
	onReleased                            func()
	onCleanup                             func(error)
	network                               *networkruntime.Engine
	state                                 client.ProfileState
	outbounds                             map[identity.ID]ports.ClientDialer
	routes                                map[identity.ID]identity.ID
	refs                                  atomic.Int64
	inCounters, outCounters, nodeCounters map[identity.ID]*counter
}

func (s *snapshot) release() error {
	if s.refs.Add(-1) == 0 {
		var err error
		if s.network != nil {
			s.network.Close()
		}
		for _, o := range s.outbounds {
			if o != nil {
				err = errors.Join(err, o.Close())
			}
		}
		if s.underlay != nil {
			if err == nil {
				err = s.underlay.Close()
			} else {
				s.underlay.RetainDebt()
			}
		}
		if s.onReleased != nil {
			s.onReleased()
		}
		if err != nil && s.onCleanup != nil {
			s.onCleanup(err)
		}
		return err
	}
	return nil
}

type localListener struct {
	tun    *tunIngress
	spec   client.LocalInbound
	socket net.Listener
	ready  atomic.Bool
	done   chan struct{}
}
type session struct {
	endpointTag, peerID, peerPublicKey string
	account                            identity.ID
	id                                 identity.ID
	inbound, outbound, node            identity.ID
	packetLocal                        io.Closer
	local                              net.Conn
	remote                             net.Conn       // assigned only while holding Manager.mu
	packet                             net.PacketConn // assigned only while holding Manager.mu
	kind                               string
	dialer                             ports.ClientDialer
	cancel                             context.CancelFunc
	stats                              counter
}
type Manager struct {
	targetOwner    *clientio.Owner
	endpointLookup func(string) (ports.ClientDialer, error)
	accountLookup  func(context.Context, identity.ID) (access.Account, error)
	accountStats   map[identity.ID]*counter
	underlay       *underlay.Factory
	host           *hostController
	// routeMu protects acquiring a generation reference versus retirement, never payload I/O.
	routeMu                      sync.RWMutex
	current                      atomic.Pointer[snapshot]
	mu                           sync.Mutex
	listeners                    map[identity.ID]*localListener
	networkOwners                map[*networkruntime.Engine]bool
	sessions                     map[identity.ID]*session
	inStats, outStats, nodeStats map[identity.ID]*counter
	wg                           sync.WaitGroup
	closed                       bool
	tunnelActive                 int   // admitted tunnel sessions, protected by mu
	cleanupError                 error // retained retirement debt; protected by mu
	changed                      chan struct{}
	udpIdle                      time.Duration
}

func New() *Manager { return NewWithUnderlay(underlay.New()) }
func NewWithUnderlay(f *underlay.Factory) *Manager {
	return &Manager{targetOwner: clientio.New(), underlay: f, listeners: map[identity.ID]*localListener{}, networkOwners: map[*networkruntime.Engine]bool{}, sessions: map[identity.ID]*session{}, inStats: map[identity.ID]*counter{}, outStats: map[identity.ID]*counter{}, nodeStats: map[identity.ID]*counter{}, changed: make(chan struct{}), udpIdle: 2 * time.Minute}
}

type Prepared struct {
	mu              sync.Mutex // candidate consumption only; never session payload I/O
	base            *snapshot
	activated       bool
	m               *Manager
	s               *snapshot
	listeners       map[identity.ID]*localListener
	newListeners    []*localListener
	used            bool
	restartSessions bool
}

// RestartSessions rebuilds outbound generations and terminates existing sessions
// after commit; unchanged healthy listeners can retain their bound sockets.
func (p *Prepared) RestartSessions() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.used {
		p.restartSessions = true
	}
}

func Validate(state client.ProfileState, credentials map[identity.ID]access.Credential, registry *registry.Outbounds) error {
	if err := state.Validate(); err != nil {
		return err
	}
	if err := validateProxyAuth(state, credentials); err != nil {
		return err
	}
	if err := validateNetworkCapabilities(state, registry); err != nil {
		return err
	}
	nodes := map[identity.ID]client.RemoteNode{}
	for _, n := range state.Nodes {
		nodes[n.ID] = n
		// All nodes require a supported client protocol, even before an outbound references them.
		supported := false
		for _, cap := range registry.Capabilities() {
			if cap.Protocol == n.Protocol.Protocol {
				f, _ := registry.Get(cap.Protocol, cap.Engine)
				if err := f.Validate(n, credentials[n.CredentialID]); err != nil {
					return err
				}
				supported = true
				break
			}
		}
		if !supported {
			return identity.Err(identity.UnsupportedEngineForProtocol, "client protocol is unavailable")
		}
	}
	for _, o := range state.Outbounds {
		if o.Kind == "direct" || o.Kind == "endpoint" {
			continue
		}
		f, err := registry.Get(nodes[*o.NodeID].Protocol.Protocol, o.Engine)
		if err != nil {
			return err
		}
		n := nodes[*o.NodeID]
		if err = f.Validate(n, credentials[n.CredentialID]); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) Prepare(ctx context.Context, state client.ProfileState, credentials map[identity.ID]access.Credential, registry *registry.Outbounds) (p *Prepared, err error) {
	return m.PrepareWithRestart(ctx, state, credentials, registry, false)
}

func (m *Manager) PrepareWithRestart(ctx context.Context, state client.ProfileState, credentials map[identity.ID]access.Credential, registry *registry.Outbounds, restart bool) (p *Prepared, err error) {
	m.mu.Lock()
	closed, base := m.closed, m.current.Load()
	m.mu.Unlock()
	if closed || ctx.Err() != nil {
		return nil, identity.Err(identity.Unavailable, "client runtime closed or canceled")
	}
	if err = Validate(state, credentials, registry); err != nil {
		return nil, err
	}
	s := &snapshot{state: state.Clone(), outbounds: map[identity.ID]ports.ClientDialer{}, routes: map[identity.ID]identity.ID{}}
	s.onCleanup = func(e error) {
		m.mu.Lock()
		m.cleanupError = errors.Join(m.cleanupError, e)
		m.mu.Unlock()
	}
	s.refs.Store(1)
	p = &Prepared{m: m, s: s, base: base, listeners: map[identity.ID]*localListener{}}
	p.restartSessions = restart
	m.prepareCounters(s)
	if err = m.prepareProxyAuth(ctx, s, credentials); err != nil {
		return p, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, p.Abort())
		}
	}()
	ctx = underlay.WithFactory(ctx, m.underlay)
	required := state.Enabled && tunSpec(state) != nil
	if err = m.validateHostChange(state, nil); err != nil {
		return p, err
	}
	s.underlay, err = m.underlay.Begin(ctx, required)
	if err != nil {
		return p, err
	}
	localIDs := make([]identity.ID, 0, len(state.LocalInbounds))
	declared := map[identity.ID]ports.ClientDialer{}
	for _, o := range state.Outbounds {
		declared[o.ID] = nil
	}
	for _, i := range state.LocalInbounds {
		localIDs = append(localIDs, i.ID)
	}
	bootstrap, err := networkruntime.NewWithUnderlay(m.underlay, s.underlay.ID, state.Network, declared, nil, localIDs...)
	if err != nil {
		return p, err
	}
	defer bootstrap.Close()
	m.mu.Lock()
	closed = m.closed
	m.mu.Unlock()
	if closed {
		return p, identity.Err(identity.Unavailable, "client runtime closed")
	}
	if !state.Enabled {
		s.network, err = networkruntime.NewWithUnderlay(m.underlay, s.underlay.ID, state.Network, declared, func(id identity.ID) networkruntime.Passive {
			lease, ok := s.outbounds[id].(*dialerLease)
			if !ok {
				return networkruntime.Passive{State: "unknown"}
			}
			h := lease.health.Load()
			if h == nil {
				return networkruntime.Passive{State: "unknown"}
			}
			if h.available {
				return networkruntime.Passive{State: "healthy", At: h.at}
			}
			return networkruntime.Passive{State: "unhealthy", At: h.at}
		}, localIDs...)
		if err != nil {
			return p, err
		}

		return p, err
	}
	nodes := map[identity.ID]client.RemoteNode{}
	for _, n := range state.Nodes {
		nodes[n.ID] = n
	}
	oldGeneration := m.acquire()
	if oldGeneration != nil {
		defer oldGeneration.release()
	}
	if err = m.validateHostChange(state, oldGeneration); err != nil {
		return p, err
	}
	if required {
		if err = p.prepareInfrastructure(ctx, bootstrap); err != nil {
			return p, err
		}
	}
	for _, o := range state.Outbounds {
		var n client.RemoteNode
		if o.NodeID != nil {
			n = nodes[*o.NodeID]
		}
		if n.Disabled || n.State == "invalid" || n.State == "unavailable" {
			lease := &dialerLease{dialer: unavailableDialer{}, key: effectiveKey(o, n)}
			lease.refs.Store(1)
			lease.health.Store(failedHealth)
			s.outbounds[o.ID] = lease
			continue
		}
		key := effectiveKey(o, n)
		buildNode := n
		if o.Kind == "proxy" {
			ips, resolveErr := resolveNode(ctx, bootstrap, n.Endpoint.Host, required || state.Network.DNS.Enabled)
			if resolveErr != nil {
				return p, resolveErr
			}
			if len(ips) > 0 {
				if err = s.underlay.AddEndpoint(ctx, underlay.Scope{Purpose: underlay.ProxyUnderlay, Runtime: o.ID}, ips); err != nil {
					return p, err
				}
				buildNode.Endpoint.Host = ips[0].String()
				key += resolvedKey(ips)
			}
		}
		key += bootstrapKey(state.Network, n)
		if !restart && oldGeneration != nil {
			if lease, ok := oldGeneration.outbounds[o.ID].(*dialerLease); ok && lease.key == key {
				lease.refs.Add(1)
				s.outbounds[o.ID] = lease
				continue
			}
		}
		var d ports.ClientDialer
		switch o.Kind {
		case "endpoint":
			if m.endpointLookup == nil {
				return p, identity.Err(identity.Unavailable, "network endpoint registry unavailable")
			}
			d, err = m.endpointLookup(o.EndpointTag)
			if err != nil {
				return p, err
			}
		case "direct":
			protected, buildErr := m.underlay.New(underlay.Scope{Purpose: underlay.DirectEgress, Runtime: o.ID, Generation: s.underlay.ID})
			if buildErr != nil {
				return p, buildErr
			}
			d = directDialer{protected: protected}
		default:
			n := buildNode
			f, _ := registry.Get(n.Protocol.Protocol, o.Engine)
			buildCtx := underlay.WithScope(ctx, underlay.Scope{Purpose: underlay.ProxyUnderlay, Runtime: o.ID, Generation: s.underlay.ID})
			d, err = f.Build(buildCtx, n, credentials[n.CredentialID])
			if err != nil {
				return p, err
			}
		}
		lease := &dialerLease{dialer: d, key: key}
		lease.refs.Store(1)
		s.outbounds[o.ID] = lease
	}
	s.network, err = networkruntime.NewWithUnderlay(m.underlay, s.underlay.ID, state.Network, s.outbounds, func(id identity.ID) networkruntime.Passive {
		lease, ok := s.outbounds[id].(*dialerLease)
		if !ok {
			return networkruntime.Passive{State: "unknown"}
		}
		h := lease.health.Load()
		if h == nil {
			return networkruntime.Passive{State: "unknown"}
		}
		if h.available {
			return networkruntime.Passive{State: "healthy", At: h.at}
		}
		return networkruntime.Passive{State: "unhealthy", At: h.at}
	}, localIDs...)
	if err != nil {
		return p, err
	}

	if oldGeneration != nil {
		s.network.Inherit(oldGeneration.network)
	}
	for _, i := range state.LocalInbounds {
		selected := i.SelectedOutbound
		if selected == "" {
			selected = state.Route.DefaultOutbound
		}
		s.routes[i.ID] = selected
		m.mu.Lock()
		old := m.listeners[i.ID]
		m.mu.Unlock()
		if old != nil && old.ready.Load() && old.spec.Listen == i.Listen && old.spec.Kind == i.Kind && reflect.DeepEqual(old.spec.TUN, i.TUN) {
			p.listeners[i.ID] = old
			continue
		}
		if i.Kind == "tun" || i.Kind == "endpoint" {
			continue
		}
		var l net.Listener
		l, err = (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(i.Listen.Host, strconv.Itoa(int(i.Listen.Port))))
		if err != nil {
			var op *net.OpError
			if errors.As(err, &op) && op.Op == "listen" {
				return p, identity.Err(identity.PortConflict, "local listener cannot bind")
			}
			return p, identity.Err(identity.Unavailable, "local listener start failed")
		}
		h := &localListener{spec: i, socket: l, done: make(chan struct{})}
		p.listeners[i.ID] = h
		p.newListeners = append(p.newListeners, h)
	}
	if err = p.prepareHost(ctx); err != nil {
		return p, err
	}
	if ctx.Err() != nil {
		return p, identity.Err(identity.Unavailable, "client start canceled")
	}
	return p, nil
}

func (p *Prepared) Abort() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used {
		return nil
	}
	p.used = true
	err := p.abortHost()
	return errors.Join(err, p.s.release())
}

// Activate is called only after SQLite commit. Existing sessions own their old generation.
func (p *Prepared) Activate() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used {
		if p.activated {
			return nil
		}
		return identity.Err(identity.Unavailable, "client candidate already aborted")
	}
	p.used = true
	m := p.m
	m.mu.Lock()
	if m.closed || m.current.Load() != p.base {
		closed := m.closed
		m.mu.Unlock()
		code := identity.Conflict
		if closed {
			code = identity.Unavailable
		}
		return errors.Join(identity.Err(code, "client candidate no longer owns activation"), p.abortHost(), p.s.release())
	}
	p.activated = true
	m.networkOwners[p.s.network] = true
	p.s.onReleased = func() { m.mu.Lock(); delete(m.networkOwners, p.s.network); m.mu.Unlock() }
	removed := []*localListener{}
	for id, l := range m.listeners {
		if p.listeners[id] != l {
			l.ready.Store(false)
			removed = append(removed, l)
		}
	}
	m.listeners = p.listeners
	m.inStats, m.outStats, m.nodeStats = p.s.inCounters, p.s.outCounters, p.s.nodeCounters
	m.accountStats = p.s.accountCounters
	m.routeMu.Lock()
	old := m.current.Swap(p.s)
	m.routeMu.Unlock()
	for _, l := range p.newListeners {
		if l.tun != nil {
			l.tun.activate()
			continue
		}
		m.wg.Add(1)
		l.ready.Store(true)
		go m.accept(l)
	}
	closing := []*session{}
	for _, s := range m.sessions {
		if p.restartSessions {
			closing = append(closing, s)
			continue
		}
		for _, l := range removed {
			if s.inbound == l.spec.ID {
				closing = append(closing, s)
				break
			}
		}
	}
	m.mu.Unlock()
	if p.s.state.Enabled {
		p.s.network.Start()
	}
	var hostErr error
	cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, l := range removed {
		hostErr = errors.Join(hostErr, m.closeListener(cleanup, l))
	}
	for _, s := range closing {
		m.closeSession(s)
	}
	if old != nil {
		if !p.s.state.Enabled || p.restartSessions {
			old.network.Close()
		} else {
			old.network.StopScheduler()
		}
		old.release()
	}
	return hostErr
}

func (m *Manager) acquire() *snapshot {
	m.routeMu.RLock()
	s := m.current.Load()
	if s != nil {
		s.refs.Add(1)
	}
	m.routeMu.RUnlock()
	return s
}

func (m *Manager) accept(l *localListener) {
	defer m.wg.Done()
	defer close(l.done)
	for {
		c, err := l.socket.Accept()
		if err != nil {
			l.ready.Store(false)
			return
		}
		m.mu.Lock()
		if m.closed || !l.ready.Load() || len(m.sessions) >= 4096 || l.spec.Kind == "tunnel" && m.tunnelActive >= 512 {
			m.mu.Unlock()
			_ = c.Close()
			continue
		}
		id, err := identity.NewID()
		if err != nil {
			m.mu.Unlock()
			_ = c.Close()
			continue
		}
		ctx, cancel := context.WithCancel(context.Background())
		s := &session{id: id, inbound: l.spec.ID, local: c, cancel: cancel}
		m.sessions[id] = s
		if l.spec.Kind == "tunnel" {
			m.tunnelActive++
		}
		m.wg.Add(1)
		m.mu.Unlock()
		go m.serve(ctx, s, l.spec.Kind)
	}
}

func (m *Manager) closeSession(s *session) {
	s.cancel()
	if s.local != nil {
		_ = s.local.Close()
	}
	if s.packetLocal != nil {
		_ = s.packetLocal.Close()
	}
	m.mu.Lock()
	remote := s.remote
	packet := s.packet
	m.mu.Unlock()
	if remote != nil {
		_ = remote.Close()
	}
	if packet != nil {
		_ = packet.Close()
	}
}

func (m *Manager) serve(ctx context.Context, s *session, kind string) {
	defer m.wg.Done()
	var gen *snapshot
	defer func() {
		m.closeSession(s)
		// Conn.Close may return pooled resources to its adapter. Keep the generation
		// alive until that connection cleanup is finished, including retired adapters.
		if gen != nil {
			gen.release()
		}
		m.mu.Lock()
		delete(m.sessions, s.id)
		if kind == "tunnel" {
			m.tunnelActive--
		}
		close(m.changed)
		m.changed = make(chan struct{})
		m.mu.Unlock()
	}()
	_ = s.local.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(s.local)
	gen = m.acquire()
	if gen == nil {
		return
	}
	if kind == "tunnel" {
		m.serveTunnel(ctx, s, gen)
		return
	}
	if kind == "mixed" {
		detected, err := httpproxy.Detect(reader)
		if err != nil {
			m.proxyFailure(s, gen)
			return
		}
		kind = detected
	}
	if kind == "http" {
		m.serveHTTP(ctx, s, reader, gen)
		return
	}
	m.serveSOCKS(ctx, s, reader, gen)
}

func (m *Manager) serveSOCKS(ctx context.Context, s *session, reader *bufio.Reader, gen *snapshot) {
	if err := socks5.AcceptAuthWithVerifier(reader, s.local, m.proxyVerifier(s, gen)); err != nil {
		m.proxyFailure(s, gen)
		return
	}
	command, target, err := socks.ReadCommand(reader)
	if err != nil {
		m.proxyFailure(s, gen)
		_ = socks.Respond(s.local, socks.UnsupportedAddress, s.local.LocalAddr())
		return
	}
	reply := func(code byte) { m.proxyFailure(s, gen); _ = socks.Respond(s.local, code, s.local.LocalAddr()) }
	if command != socks.Connect && command != socks.UDPAssociate {
		reply(socks.UnsupportedCommand)
		return
	}
	if command == socks.Connect && target.Validate() != nil {
		reply(socks.UnsupportedAddress)
		return
	}
	oid, ok := gen.routes[s.inbound]
	if !ok || gen.outbounds[oid] == nil {
		reply(socks.Failure)
		return
	}
	if command == socks.UDPAssociate {
		m.mu.Lock()
		s.kind = "udp_association"
		m.mu.Unlock()
		m.serveUDP(ctx, s, reader, target, gen)
		return
	}
	m.serveStream(ctx, s, gen, target, reader, reply, func() error {
		return socks.Respond(s.local, socks.Succeeded, s.local.LocalAddr())
	})
}

// Every TCP ingress retains one immutable policy generation through connection cleanup.
func (m *Manager) serveStream(ctx context.Context, s *session, gen *snapshot, target access.Endpoint, reader io.Reader, reply func(byte), connected func() error) {
	selected, resolved, routeErr := selectRoute(ctx, gen, s.inbound, target, "tcp", nil)
	if routeErr != nil {
		reply(socks.Failure)
		return
	}
	if selected.Selected.Kind == P.Reject {
		reply(socks.NotAllowed)
		return
	}
	m.serveSelectedStream(ctx, s, gen, selected, resolved, reader, reply, connected)
}

// Reuse the ordinary native outbound, accounting, cancellation and half-close
// path after an ingress has obtained its own routing metadata.
func (m *Manager) serveSelectedStream(ctx context.Context, s *session, gen *snapshot, selected networkruntime.Explanation, target access.Endpoint, reader io.Reader, reply func(byte), connected func() error) {
	oid := selectedOutbound(selected.Selected)
	var node identity.ID
	for _, o := range gen.state.Outbounds {
		if o.ID == oid && o.NodeID != nil {
			node = *o.NodeID
		}
	}
	m.mu.Lock()
	s.outbound = oid
	s.node = node
	s.dialer = gen.outbounds[oid]
	s.kind = "tcp"
	oc := gen.outCounters[oid]
	ic := gen.inCounters[s.inbound]
	nc := gen.nodeCounters[node]
	m.mu.Unlock()
	adapter := gen.outbounds[oid].(*dialerLease)
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	remote, err := gen.outbounds[oid].DialContext(dialCtx, target)
	cancel()
	if err != nil {
		adapter.failed()
		reply(socks.ErrorReply(err))
		return
	}
	m.mu.Lock()
	s.remote = remote
	closed := m.closed || ctx.Err() != nil
	m.mu.Unlock()
	if closed {
		_ = remote.Close()
		return
	}
	ac := gen.accountCounters[s.account]
	for _, c := range []*counter{&s.stats, ic, oc, nc, ac} {
		if c != nil {
			c.total.Add(1)
			c.active.Add(1)
		}
	}
	defer func() {
		for _, c := range []*counter{&s.stats, ic, oc, nc, ac} {
			if c != nil {
				c.active.Add(-1)
			}
		}
	}()
	if err = connected(); err != nil {
		return
	}
	_ = s.local.SetDeadline(time.Time{})
	counters := []*counter{&s.stats, ic, oc, nc, ac}
	done := make(chan error, 2)
	copyStream := func(dst net.Conn, src io.Reader, upload bool) {
		_, e := io.Copy(&countWriter{writer: dst, counters: counters, upload: upload, onRead: adapter.success}, src)
		if e == nil {
			if h, ok := dst.(interface{ CloseWrite() error }); ok {
				e = h.CloseWrite()
			} else {
				_ = dst.Close()
			}
		}
		done <- e
	}
	go copyStream(remote, reader, true)
	go copyStream(s.local, remote, false)
	first := <-done
	if first != nil {
		if ctx.Err() == nil && s.stats.download.Load() == 0 {
			adapter.failed()
		}
		m.closeSession(s)
	}
	second := <-done
	if second != nil && ctx.Err() == nil && s.stats.download.Load() == 0 {
		adapter.failed()
	}
	if ctx.Err() == nil && s.stats.download.Load() == 0 {
		adapter.failed()
	}
}

type countWriter struct {
	writer   io.Writer
	counters []*counter
	upload   bool
	onRead   func()
}

func (w *countWriter) Write(b []byte) (int, error) {
	n, err := w.writer.Write(b)
	for _, c := range w.counters {
		if c != nil {
			if w.upload {
				c.upload.Add(int64(n))
			} else {
				c.download.Add(int64(n))
			}
		}
	}
	if n > 0 && !w.upload {
		w.onRead()
	}
	return n, err
}

type directDialer struct{ protected *underlay.Dialer }

func (d directDialer) DialContext(ctx context.Context, e access.Endpoint) (net.Conn, error) {
	return d.protected.DialContext(ctx, "tcp", net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port))))
}
func (directDialer) Close() error { return nil }
func (m *Manager) Close(ctx context.Context) error {
	m.targetOwner.Close()
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		for _, l := range m.listeners {
			l.ready.Store(false)
		}
	}
	listeners := make([]*localListener, 0, len(m.listeners))
	for _, l := range m.listeners {
		listeners = append(listeners, l)
	}
	m.listeners = map[identity.ID]*localListener{}
	sessions := make([]*session, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	owners := make([]*networkruntime.Engine, 0, len(m.networkOwners))
	for owner := range m.networkOwners {
		owners = append(owners, owner)
	}
	m.mu.Unlock()
	var hostErr error
	for _, l := range listeners {
		hostErr = errors.Join(hostErr, m.closeListener(ctx, l))
	}
	for _, s := range sessions {
		m.closeSession(s)
	}
	// Also cancel control queries retaining a retired generation after a route update.
	for _, owner := range owners {
		owner.Close()
	}
	m.routeMu.Lock()
	old := m.current.Swap(nil)
	m.routeMu.Unlock()
	if old != nil {
		old.network.StopScheduler()
		old.release()
	}
	done := make(chan struct{})
	go func() { m.wg.Wait(); close(done) }()
	select {
	case <-done:
		if m.host != nil {
			hostErr = errors.Join(hostErr, m.host.platform.Close(), m.host.manager.Close())
		}
		m.mu.Lock()
		hostErr = errors.Join(hostErr, m.cleanupError)
		m.mu.Unlock()
		return hostErr
	case <-ctx.Done():
		return errors.Join(hostErr, identity.Err(identity.Unavailable, "client shutdown timed out"))
	}
}
