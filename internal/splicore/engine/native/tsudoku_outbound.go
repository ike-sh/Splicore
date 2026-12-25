package native

import (
	"context"
	"net"
	"sync/atomic"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/client"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/engine/clientconfig"
	"github.com/ike-sh/Splicore/internal/splicore/engine/clientio"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/address"
	module "github.com/ike-sh/Splicore/internal/splicore/protocol/tsudoku"
	"github.com/ike-sh/Splicore/internal/splicore/underlay"
	"github.com/ike-sh/Splicore/protocol/tsudoku/datagram"
	"github.com/ike-sh/Splicore/protocol/tsudoku/httpht"
	"github.com/ike-sh/Splicore/protocol/tsudoku/mux"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
	"github.com/ike-sh/Splicore/protocol/tsudoku/sudoku"
	"github.com/quic-go/quic-go"
)

type TSudokuOutboundFactory struct{}

func (TSudokuOutboundFactory) Capability() ports.OutboundCapability {
	return clientconfig.Capability("tsudoku", false, true, false)
}
func (TSudokuOutboundFactory) Validate(n client.RemoteNode, c access.Credential) error {
	return module.ValidateClientNode(n, c)
}
func (f TSudokuOutboundFactory) Build(ctx context.Context, n client.RemoteNode, c access.Credential) (ports.ClientDialer, error) {
	if err := f.Validate(n, c); err != nil {
		return nil, err
	}
	d, err := underlay.DialerFrom(ctx, underlay.PurposeFrom(ctx, underlay.ProxyUnderlay))
	if err != nil {
		return nil, err
	}
	o, _ := module.DecodeClientOptions(n.Options.Data)
	hs, err := session.NewClient(o.ServerKey, c.Payload.(access.PrivateKeyPayload).Material.Reveal(), o.PaddingRate)
	if err != nil {
		return nil, identity.Err(identity.Invalid, "invalid tsudoku client identity")
	}
	if o.LowEntropy {
		hs.Layout = sudoku.LowEntropy
	}
	x := &tsClient{owner: clientio.New(), hs: hs, mode: o.UDP, server: net.JoinHostPort(n.Endpoint.Host, portString(n.Endpoint.Port)), dialer: d, slots: make([]tsSlot, o.Conns), qgate: make(chan struct{}, 1)}
	for i := range x.slots {
		x.slots[i].gate = make(chan struct{}, 1)
	}
	if o.HTTPHT != "" {
		dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, x.server)
		}
		if o.UDP == "force" {
			x.http = httpht.NewH3Dialer(o.HTTPHT, o.ServerKey, dial)
		} else {
			x.http = httpht.NewDialer(o.HTTPHT, o.ServerKey, dial)
		}
	}
	return x, nil
}

type tsClient struct {
	owner        *clientio.Owner
	hs           *session.Client
	server, mode string
	dialer       *underlay.Dialer
	http         *httpht.Dialer
	slots        []tsSlot
	next         atomic.Uint32
	qgate        chan struct{}
	qc           *quic.Conn
}
type tsSlot struct {
	gate chan struct{}
	sess *mux.Session
}

func (x *tsClient) Close() error {
	x.owner.Close()
	if x.http != nil {
		return x.http.Close()
	}
	return nil
}
func (x *tsClient) SupportsNetwork(network string) bool { return network == "tcp" || network == "udp" }
func (x *tsClient) DialContext(ctx context.Context, dst access.Endpoint) (net.Conn, error) {
	if dst.Validate() != nil {
		return nil, address.ErrAddress
	}
	a, err := address.MarshalSOCKS(dst)
	if err != nil {
		return nil, err
	}
	ctx, end, err := x.owner.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer end()
	c, err := x.open(ctx, mux.KindStream, a)
	if err != nil {
		return nil, err
	}
	return x.owner.Conn(c)
}
func (x *tsClient) ListenPacket(ctx context.Context, dst access.Endpoint) (net.PacketConn, error) {
	if dst.Validate() != nil {
		return nil, address.ErrAddress
	}
	ctx, end, err := x.owner.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer end()
	c, err := x.open(ctx, mux.KindDatagram, nil)
	if err != nil {
		return nil, err
	}
	return x.owner.Packet(&tsPacket{Conn: c})
}
func (x *tsClient) open(ctx context.Context, kind byte, a []byte) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if x.http == nil && (x.mode == "force" || x.mode == "on" && kind == mux.KindDatagram) {
		qc, err := x.quic(ctx)
		if err != nil {
			return nil, err
		}
		st, err := qc.OpenStreamSync(ctx)
		if err != nil {
			return nil, err
		}
		sc := &datagram.Stream{Stream: st, Conn: qc}
		stop := context.AfterFunc(ctx, func() { sc.Close() })
		_, err = st.Write(append([]byte{kind}, a...))
		if !stop() || err != nil {
			sc.Close()
			if err != nil {
				return nil, err
			}
			return nil, ctx.Err()
		}
		return sc, nil
	}
	sl := &x.slots[(x.next.Add(1)-1)%uint32(len(x.slots))]
	select {
	case sl.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-sl.gate }()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if sl.sess != nil {
		if st, err := sl.sess.Open(kind, a); err == nil {
			return st, nil
		}
	}
	var c net.Conn
	var err error
	if x.http != nil {
		c, err = x.http.Dial()
	} else {
		c, err = x.dialer.DialContext(ctx, "tcp", x.server)
	}
	if err != nil {
		return nil, err
	}
	hs, err := x.hs.Handshake(c)
	if err != nil {
		c.Close()
		return nil, err
	}
	// The client hello rides on the first write. Never wait for a response before opening a stream.
	timer := time.AfterFunc(30*time.Second, func() { c.Close() })
	hs.OnHello = func(error) { timer.Stop() }
	s := mux.Client(hs)
	untrack, err := x.owner.Track(s)
	if err != nil {
		timer.Stop()
		s.Close()
		return nil, err
	}
	go func() { <-s.Done(); timer.Stop(); untrack() }()
	sl.sess = s
	return s.Open(kind, a)
}

type tsQUICOwner struct{ conn *quic.Conn }

func (o *tsQUICOwner) Close() error { return o.conn.CloseWithError(0, "") }
func (x *tsClient) quic(ctx context.Context) (*quic.Conn, error) {
	select {
	case x.qgate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-x.qgate }()
	if x.qc != nil && x.qc.Context().Err() == nil {
		return x.qc, nil
	}
	raw, err := x.dialer.DialContext(ctx, "udp", x.server)
	if err != nil {
		return nil, err
	}
	qc, err := datagram.Dial(ctx, raw, x.hs)
	if err != nil {
		return nil, err
	}
	o := &tsQUICOwner{qc}
	untrack, err := x.owner.Track(o)
	if err != nil {
		o.Close()
		return nil, err
	}
	go func() { <-qc.Context().Done(); untrack() }()
	x.qc = qc
	return qc, nil
}
