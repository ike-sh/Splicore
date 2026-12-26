package native

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/engine/relay"
	"github.com/ike-sh/Splicore/internal/splicore/engine/traffic"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/address"
	module "github.com/ike-sh/Splicore/internal/splicore/protocol/tsudoku"
	"github.com/ike-sh/Splicore/internal/splicore/underlay"
	"github.com/ike-sh/Splicore/protocol/tsudoku/datagram"
	"github.com/ike-sh/Splicore/protocol/tsudoku/mux"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
	"github.com/quic-go/quic-go"
)

type TSudokuCompiler struct{}

func (TSudokuCompiler) ProtocolID() string { return "tsudoku" }
func (TSudokuCompiler) Supports(in ports.RuntimeIntent) error {
	_, e := (module.Module{}).BuildRuntime(context.Background(), in)
	return e
}
func (c TSudokuCompiler) Compile(ctx context.Context, in ports.RuntimeIntent) (ports.PreparedRuntime, error) {
	if e := c.Supports(in); e != nil {
		return nil, e
	}
	d, e := underlay.DialerFrom(ctx, underlay.ServerTarget)
	if e != nil {
		return nil, e
	}
	s, _ := module.Decode(in.Inbound.Settings.Data)
	ep := in.Inbound.Listeners[0].Endpoint
	h := &tsHandle{addr: net.JoinHostPort(ep.Host, portString(ep.Port)), s: s, targets: ports.RoutedTargetDialer(ctx, d), users: make(map[session.UID]*traffic.Counter), bindings: make(map[identity.ID]*traffic.Counter), done: make(chan struct{}), sessions: make(chan struct{}, s.MaxSessions), pending: make(chan struct{}, s.MaxSessions*3+16)}
	var keys []string
	for i, b := range in.Bindings {
		k := in.Credentials[i].Payload.(access.PSKPayload).Key.Reveal()
		uid, _ := session.CredentialUID(k)
		h.users[uid] = &traffic.Counter{}
		h.bindings[b.ID] = h.users[uid]
		keys = append(keys, k)
	}
	priv := in.ServerCredentials[0].Payload.(access.PrivateKeyPayload).Material.Reveal()
	h.hs, e = session.NewServer(priv, keys, s.PaddingRate)
	if e != nil {
		return nil, identity.Err(identity.Invalid, "invalid tsudoku identity")
	}
	h.ctx, h.cancel = context.WithCancel(context.WithoutCancel(ctx))
	pub, _ := session.PublicKey(priv)
	h.setupWeb(pub, d)
	return h, nil
}

type tsHandle struct {
	mu                sync.Mutex
	ctx               context.Context
	cancel            context.CancelFunc
	addr              string
	s                 module.Settings
	hs                *session.Server
	targets           ports.TargetDialer
	tcp               net.Listener
	udp               *datagram.Listener
	web               tsWeb
	users             map[session.UID]*traffic.Counter
	bindings          map[identity.ID]*traffic.Counter
	total             traffic.Counter
	sessions, pending chan struct{}
	wg                sync.WaitGroup
	done              chan struct{}
	running, admitted atomic.Bool
	closed            bool
}

func (h *tsHandle) Start(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || ctx.Err() != nil {
		return identity.Err(identity.Unavailable, "tsudoku runtime closed or canceled")
	}
	if h.tcp != nil || h.udp != nil {
		return h.Health(ctx)
	}
	lc := net.ListenConfig{}
	var err error
	if h.s.UDP != "force" {
		h.tcp, err = lc.Listen(ctx, "tcp", h.addr)
	}
	if err == nil && h.s.UDP != "off" {
		var pc net.PacketConn
		pc, err = lc.ListenPacket(ctx, "udp", h.addr)
		if err == nil {
			h.udp, err = datagram.Listen(pc.(*net.UDPConn), h.hs, h.admitted.Load, h.s.MaxSessions)
		}
	}
	if err != nil {
		if h.tcp != nil {
			h.tcp.Close()
			h.tcp = nil
		}
		if addressInUse(err) {
			return identity.Err(identity.PortConflict, "tsudoku listener port is already in use")
		}
		return identity.Err(identity.Unavailable, "tsudoku listener start failed")
	}
	h.running.Store(true)
	if h.tcp != nil {
		h.wg.Go(func() { h.accept(h.tcp, false) })
	}
	if h.web.tunnel != nil {
		h.wg.Go(func() { _ = h.web.server.Serve(h.web.listener); h.running.Store(false) })
		h.wg.Go(func() { h.accept(h.web.tunnel, true) })
	}
	if h.udp != nil {
		h.wg.Go(h.acceptQUIC)
	}
	return nil
}
func (h *tsHandle) Activate() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed && h.running.Load() {
		h.admitted.Store(true)
	}
}
func (h *tsHandle) Health(ctx context.Context) error {
	if ctx.Err() != nil || !h.running.Load() {
		return identity.Err(identity.Unavailable, "tsudoku listener unavailable")
	}
	return nil
}
func (h *tsHandle) Stats() ports.Stats { return h.total.Snapshot() }
func (h *tsHandle) BindingStats(id identity.ID) ports.Stats {
	if c := h.bindings[id]; c != nil {
		return c.Snapshot()
	}
	return ports.Stats{}
}
func (h *tsHandle) Close(ctx context.Context) error {
	h.mu.Lock()
	if !h.closed {
		h.closed = true
		h.admitted.Store(false)
		h.running.Store(false)
		h.cancel()
		if h.tcp != nil {
			h.tcp.Close()
		}
		h.web.close()
		// Canceled AcceptStream workers send CONNECTION_CLOSE over the live
		// socket. Closing the socket first strands clients on retired sessions.
		go func() {
			h.wg.Wait()
			if h.udp != nil {
				h.udp.Close()
			}
			close(h.done)
		}()
	}
	h.mu.Unlock()
	select {
	case <-h.done:
		return nil
	case <-ctx.Done():
		return identity.Err(identity.Unavailable, "tsudoku shutdown pending")
	}
}
func (h *tsHandle) accept(l net.Listener, tunnel bool) {
	defer h.running.Store(false)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		if !h.admitted.Load() {
			c.Close()
			continue
		}
		select {
		case h.pending <- struct{}{}:
			h.wg.Go(func() {
				defer func() { <-h.pending }()
				defer c.Close()
				stop := context.AfterFunc(h.ctx, func() { c.Close() })
				defer stop()
				h.serve(c, tunnel)
			})
		default:
			c.Close()
		}
	}
}

func (h *tsHandle) serve(c net.Conn, tunnel bool) {
	p := &tsProbe{Conn: c, start: time.Now(), decided: tunnel}
	timer := time.AfterFunc(30*time.Second, func() { c.Close() })
	sc, uid, err := h.hs.Handshake(p)
	if !timer.Stop() || !h.admitted.Load() {
		return
	}
	if err != nil {
		if !tunnel {
			h.web.failed(h.ctx, c, p.sent)
		}
		return
	}
	p.pass()
	u := h.users[uid]
	if u == nil {
		return
	}
	select {
	case h.sessions <- struct{}{}:
		defer func() { <-h.sessions }()
	default:
		return
	}
	s := mux.Server(sc)
	ctx, cancel := context.WithCancel(h.ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	defer s.Close()
	slots := make(chan struct{}, h.s.MaxStreams)
	for {
		st, err := s.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				defer st.Close()
				r := bytes.NewReader(st.Addr())
				h.proxy(ctx, st, st.Kind(), r, u)
			})
		default:
			st.Close()
		}
	}
}
func (h *tsHandle) acceptQUIC() {
	defer h.running.Store(false)
	for {
		qc, id, err := h.udp.Accept(h.ctx)
		if err != nil {
			return
		}
		u := h.users[id]
		if u == nil || !h.admitted.Load() {
			h.udp.Release(qc)
			continue
		}
		select {
		case h.sessions <- struct{}{}:
			h.wg.Go(func() { defer func() { <-h.sessions }(); h.serveQUIC(qc, u) })
		default:
			h.udp.Release(qc)
		}
	}
}
func (h *tsHandle) serveQUIC(qc *quic.Conn, u *traffic.Counter) {
	var wg sync.WaitGroup
	defer wg.Wait()
	defer h.udp.Release(qc)
	slots := make(chan struct{}, h.s.MaxStreams)
	ctx, cancel := context.WithCancel(h.ctx)
	defer cancel()
	for {
		st, err := qc.AcceptStream(ctx)
		if err != nil {
			return
		}
		c := &datagram.Stream{Stream: st, Conn: qc}
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				var k [1]byte
				if _, err := io.ReadFull(c, k[:]); err == nil {
					h.proxy(ctx, c, k[0], c, u)
				}
			})
		default:
			c.Close()
		}
	}
}
func (h *tsHandle) proxy(ctx context.Context, c net.Conn, kind byte, header io.Reader, u *traffic.Counter) {
	dial := func(ctx context.Context, network string, ep access.Endpoint) (net.Conn, error) {
		limited, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return h.targets.DialContext(limited, network, net.JoinHostPort(ep.Host, portString(ep.Port)))
	}
	// A mux address is a complete frame. QUIC leaves the payload on the same reader.
	valid := func() bool { r, ok := header.(*bytes.Reader); return !ok || r.Len() == 0 }
	switch kind {
	case mux.KindStream:
		dst, err := address.ReadSOCKS(header)
		if err != nil || !valid() || dst.Validate() != nil {
			return
		}
		c.SetReadDeadline(time.Time{})
		t, err := dial(ctx, "tcp", dst)
		if err != nil {
			return
		}
		relay.Join(ctx, traffic.Conn(c, &h.total, u), t)
	case mux.KindExpose:
		// This profile publishes no reverse services. tsudoku/1 requires
		// an explicit refusal for each well-formed name on a tsumux stream.
		// QUIC never admits this stream kind.
		st, ok := c.(*mux.Stream)
		if !ok {
			return
		}
		names := st.Addr()
		var count int
		for len(names) > 0 {
			n := int(names[0])
			if n == 0 || len(names) < n+1 {
				return
			}
			names = names[n+1:]
			count++
		}
		if count == 0 {
			return
		}
		_ = st.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := st.Write(bytes.Repeat([]byte{1}, count)); err == nil {
			_ = st.CloseWrite()
			// Give the peer an opportunity to withdraw the rejected claims.
			_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
			var one [1]byte
			_, _ = st.Read(one[:])
		}
	case mux.KindDatagram:
		if !valid() {
			return
		}
		p := traffic.Packet(&tsPacket{Conn: c}, &h.total, u)
		defer p.Close()
		_ = relay.Packets(ctx, p, func(ctx context.Context, dst access.Endpoint) (net.Conn, error) { return dial(ctx, "udp", dst) }, 60*time.Second)
	}
}
