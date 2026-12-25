package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/client"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/domain/secret"
	"github.com/ike-sh/Splicore/internal/splicore/engine/netaddr"
	"github.com/ike-sh/Splicore/internal/splicore/engine/testfixture"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/address"
	module "github.com/ike-sh/Splicore/internal/splicore/protocol/tsudoku"
	"github.com/ike-sh/Splicore/internal/splicore/underlay"
	"github.com/ike-sh/Splicore/protocol/tsudoku/mux"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

func tsIntent(t *testing.T, mode string, web bool) (ports.RuntimeIntent, []string) {
	t.Helper()
	s := module.Settings{UDP: mode, HTTPHT: web, PaddingRate: 0.05}
	in := testfixture.MieruIntent(t, s.Transports()[0])
	in.Inbound.Protocol = module.Key()
	in.Inbound.Settings.Data, _ = json.Marshal(s)
	if mode == "on" {
		l := in.Inbound.Listeners[0]
		l.ID, _ = identity.NewID()
		l.Transport = "udp"
		in.Inbound.Listeners = append(in.Inbound.Listeners, l)
	}
	priv, _ := session.GenerateKey()
	srv := in.Credentials[0]
	srv.Kind = access.PrivateKey
	srv.OwnerAccountID = nil
	srv.ID, _ = identity.NewID()
	srv.OwnerInboundID = &in.Inbound.ID
	srv.Payload = access.PrivateKeyPayload{Algorithm: "x25519", Material: secret.New(priv)}
	in.ServerCredentials = []access.Credential{srv}
	var keys []string
	for i := range in.Credentials {
		k, _ := session.GenerateKey()
		cred, _ := session.Credential(k)
		keys = append(keys, k)
		in.Credentials[i].Kind = access.PSK
		in.Credentials[i].Payload = access.PSKPayload{Key: secret.New(cred)}
	}
	return in, keys
}
func tsStart(t *testing.T, ctx context.Context, in ports.RuntimeIntent) *tsHandle {
	t.Helper()
	p, e := (TSudokuCompiler{}).Compile(ctx, in)
	if e != nil {
		t.Fatal(e)
	}
	h := p.(*tsHandle)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if e := h.Close(ctx); e != nil {
			t.Error(e)
		}
	})
	if e = h.Start(ctx); e != nil {
		t.Fatal(e)
	}
	h.Activate()
	return h
}
func tsNode(t *testing.T, in ports.RuntimeIntent, key string, low bool) (client.RemoteNode, access.Credential) {
	t.Helper()
	s, _ := module.Decode(in.Inbound.Settings.Data)
	pk, _ := session.PublicKey(in.ServerCredentials[0].Payload.(access.PrivateKeyPayload).Material.Reveal())
	id, _ := identity.NewID()
	cid, _ := identity.NewID()
	ep := in.Inbound.Listeners[0].Endpoint
	o := module.ClientOptions{ServerKey: pk, UDP: s.UDP, LowEntropy: low, Conns: 1}
	if s.HTTPHT {
		o.HTTPHT = "http://" + net.JoinHostPort(ep.Host, portString(ep.Port)) + "/test"
	}
	data, _ := json.Marshal(o)
	n := client.RemoteNode{ID: id, Name: "test-tsudoku", Protocol: module.Key(), Endpoint: ep, CredentialID: cid, Transport: client.Transport{Kind: o.Carrier()}, Security: client.Security{Kind: "none"}, Options: client.Options{Schema: 1, Data: data}}
	c := in.ServerCredentials[0]
	c.ID = cid
	c.OwnerInboundID = nil
	c.OwnerNodeID = &id
	c.Payload = access.PrivateKeyPayload{Algorithm: "x25519", Material: secret.New(key)}
	return n, c
}
func tsDialer(t *testing.T, ctx context.Context, in ports.RuntimeIntent, k string, low bool) ports.ClientDialer {
	t.Helper()
	n, c := tsNode(t, in, k, low)
	d, e := (TSudokuOutboundFactory{}).Build(ctx, n, c)
	if e != nil {
		t.Fatal("build", e, n.Validate(), c.Validate())
	}
	t.Cleanup(func() { d.Close() })
	return d
}
func TestTSudokuNativeLoopback(t *testing.T) {
	for _, mode := range []string{"off", "on", "force", "httpht"} {
		t.Run(mode, func(t *testing.T) {
			web := mode == "httpht"
			if web {
				mode = "off"
			}
			ctx := underlay.WithFactory(t.Context(), underlay.New())
			in, keys := tsIntent(t, mode, web)
			h := tsStart(t, ctx, in)
			tcp := netaddrEndpoint(testfixture.TCP(t).Addr())
			udp := trojanUDP(t)
			for i, k := range keys {
				d := tsDialer(t, ctx, in, k, i == 1)
				tsTransfer(t, d, tcp, udp)
				anytlsUDP(t, d, udp, 1, 64, 1200)
				if st := h.BindingStats(in.Bindings[i].ID); st.Upload == 0 || st.Download == 0 {
					t.Fatal("missing per-user traffic")
				}
				d.Close()
			}
			if e := h.Close(ctx); e != nil || h.Stats().Active != 0 {
				t.Fatal("shutdown", e)
			}
		})
	}
}

func tsTransfer(t *testing.T, d ports.ClientDialer, tcp, udp access.Endpoint) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, e := d.DialContext(ctx, tcp)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	data := bytes.Repeat([]byte("tsudoku-payload"), 8192)
	result := make(chan error, 1)
	go func() { _, e := c.Write(data); result <- e }()
	got := make([]byte, len(data))
	if _, e = io.ReadFull(c, got); e != nil || !bytes.Equal(got, data) {
		t.Fatal("TCP response", e)
	}
	if e = <-result; e != nil {
		t.Fatal(e)
	}
	p, e := d.(ports.ClientPacketDialer).ListenPacket(ctx, udp)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	p.SetDeadline(time.Now().Add(10 * time.Second))
	// The 16 KiB wire limit includes the SOCKS address.
	header, err := address.MarshalSOCKS(udp)
	if err != nil {
		t.Fatal(err)
	}
	limit := mux.MaxDatagram - len(header)
	sizes := []int{1, 512, 8192}
	// Darwin defaults to a 9216-byte OS datagram limit. Linux tests the full wire limit.
	if runtime.GOOS == "linux" {
		sizes = append(sizes, limit)
	}
	for _, size := range sizes {
		if n, e := p.WriteTo(data[:size], netaddr.UDP(udp)); e != nil || n != size {
			t.Fatal("UDP send", size, e)
		}
		n, a, e := p.ReadFrom(got)
		if e != nil || n != size || !bytes.Equal(got[:n], data[:size]) || netaddrEndpoint(a) != udp {
			t.Fatal("UDP receive", size, n, e)
		}
	}
	if _, e = p.WriteTo(data[:limit+1], netaddr.UDP(udp)); e == nil {
		t.Fatal("oversized message accepted")
	}
}

func TestTSudokuAdmissionAndRollback(t *testing.T) {
	ctx := underlay.WithFactory(t.Context(), underlay.New())
	in, _ := tsIntent(t, "on", false)
	ep := in.Inbound.Listeners[0].Endpoint
	addr := net.JoinHostPort(ep.Host, portString(ep.Port))
	pc, e := net.ListenPacket("udp", addr)
	if e != nil {
		t.Fatal(e)
	}
	defer pc.Close()
	p, e := (TSudokuCompiler{}).Compile(ctx, in)
	if e != nil {
		t.Fatal(e)
	}
	h := p.(*tsHandle)
	defer h.Close(context.Background())
	if e = h.Start(ctx); e == nil {
		t.Fatal("missed UDP conflict")
	}
	ln, e := net.Listen("tcp", addr)
	if e != nil {
		t.Fatal("leaked TCP listener", e)
	}
	ln.Close()
	pc.Close()
	if e = h.Start(ctx); e != nil {
		t.Fatal(e)
	}
	c, e := net.DialTimeout("tcp", addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	if _, e = c.Read(b[:]); e == nil || os.IsTimeout(e) {
		t.Fatal("uncommitted listener admitted a connection")
	}
	h.Activate()
	if h.Health(ctx) != nil {
		t.Fatal("listener not healthy")
	}
	if h.Close(ctx) != nil || h.Close(ctx) != nil || h.Health(ctx) == nil || h.Start(ctx) == nil {
		t.Fatal("lifecycle failure")
	}
	for _, kind := range []string{"tcp", "udp"} {
		if kind == "tcp" {
			ln, e = net.Listen(kind, addr)
			if e != nil {
				t.Fatal(e)
			}
			ln.Close()
		} else {
			pc, e = net.ListenPacket(kind, addr)
			if e != nil {
				t.Fatal(e)
			}
			pc.Close()
		}
	}
}
func TestTSudokuNegativeAndShutdown(t *testing.T) {
	ctx := underlay.WithFactory(t.Context(), underlay.New())
	var calls atomic.Int64
	ctx = ports.WithTargetRouter(ctx, func(ctx context.Context, n, a string, d ports.TargetDialer) (net.Conn, error) {
		calls.Add(1)
		return d.DialContext(ctx, n, a)
	})
	in, keys := tsIntent(t, "on", false)
	h := tsStart(t, ctx, in)
	addr := h.addr
	target := netaddrEndpoint(testfixture.TCP(t).Addr())
	wrong, _ := session.GenerateKey()
	bad := tsDialer(t, ctx, in, wrong, false)
	c, e := bad.DialContext(ctx, target)
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte("not authorized"))
	var buf [32]byte
	if n, e := c.Read(buf[:]); n != 0 || e == nil || os.IsTimeout(e) {
		t.Fatal("wrong identity did not fail closed")
	}
	c.Close()
	bad.Close()
	socket, e := net.Dial("udp", addr)
	if e != nil {
		t.Fatal(e)
	}
	defer socket.Close()
	socket.SetDeadline(time.Now().Add(100 * time.Millisecond))
	socket.Write([]byte("invalid"))
	if _, e = socket.Read(buf[:]); !os.IsTimeout(e) {
		t.Fatal("invalid packet elicited a reply")
	}
	good := tsDialer(t, ctx, in, keys[1], true)
	muxOnly := in
	muxOnly.Inbound.Settings.Data = []byte(`{"udp":"off"}`)
	streamClient := tsDialer(t, ctx, muxOnly, keys[1], false)
	// Malformed addresses and unrequested reverse exposure cannot reach a target.
	for _, op := range []struct {
		kind byte
		addr []byte
	}{{mux.KindStream, []byte{1, 127, 0, 0, 1, 0, 0}}, {mux.KindStream, []byte{1, 127, 0, 0, 1, 0, 1, 42}}, {mux.KindExpose, []byte("test")}, {mux.KindDatagram, []byte{0}}} {
		st, e := streamClient.(*tsClient).open(ctx, op.kind, op.addr)
		if e != nil {
			t.Fatal(e)
		}
		st.SetDeadline(time.Now().Add(3 * time.Second))
		if _, e = st.Read(buf[:]); e == nil || os.IsTimeout(e) {
			t.Fatal("invalid stream not rejected", op.kind)
		}
		st.Close()
	}
	expose, err := streamClient.(*tsClient).open(ctx, mux.KindExpose, []byte{3, 's', 's', 'h', 1, '/'})
	if err != nil {
		t.Fatal(err)
	}
	expose.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = io.ReadFull(expose, buf[:2]); err != nil || !bytes.Equal(buf[:2], []byte{1, 1}) {
		t.Fatal("missing explicit service refusals", err)
	}
	expose.Close()
	if calls.Load() != 0 {
		t.Fatal("routed an unauthorized target")
	}
	tsTransfer(t, good, target, trojanUDP(t))
	if calls.Load() != 2 {
		t.Fatal("wrong route count", calls.Load())
	}
	c, e = good.DialContext(ctx, target)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	c.Write([]byte("x"))
	if _, e = io.ReadFull(c, buf[:1]); e != nil {
		t.Fatal(e)
	}
	pending, e := net.DialTimeout("tcp", addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer pending.Close()
	limit, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if h.Close(limit) != nil || h.Stats().Active != 0 {
		t.Fatal("shutdown failed to drain")
	}
	if _, e = c.Read(buf[:]); e == nil || os.IsTimeout(e) {
		t.Fatal("existing session survived shutdown")
	}
}

func TestTSudokuConcurrentRouting(t *testing.T) {
	for _, mode := range []string{"on", "off", "force"} {
		t.Run(mode, func(t *testing.T) {
			tcp := testfixture.TCP(t).Addr().String()
			udp := trojanUDP(t)
			var mapped atomic.Int64
			ctx := underlay.WithFactory(context.Background(), underlay.New())
			ctx = ports.WithTargetRouter(ctx, func(ctx context.Context, n, addr string, protected ports.TargetDialer) (net.Conn, error) {
				host, port, e := net.SplitHostPort(addr)
				if e != nil || host != "target.example" && host != "2001:db8::1" || port != "5353" {
					return nil, net.ErrClosed
				}
				mapped.Add(1)
				if n == "udp" {
					return protected.DialContext(ctx, n, netaddr.UDP(udp).String())
				}
				return protected.DialContext(ctx, n, tcp)
			})
			in, keys := tsIntent(t, mode, false)
			h := tsStart(t, ctx, in)
			d := tsDialer(t, ctx, in, keys[0], false)
			const count = 12
			jobs := make(chan error, count)
			for i := range count {
				go func() {
					ep := access.Endpoint{Host: []string{"target.example", "2001:db8::1"}[i%2], Port: 5353}
					deadline, cancel := context.WithTimeout(ctx, 10*time.Second)
					defer cancel()
					c, e := d.DialContext(deadline, ep)
					if e != nil {
						jobs <- e
						return
					}
					defer c.Close()
					data := bytes.Repeat([]byte{byte(i + 1)}, 2048)
					got := make([]byte, len(data))
					c.SetDeadline(time.Now().Add(10 * time.Second))
					if _, e = c.Write(data); e != nil {
						jobs <- e
						return
					}
					if _, e = io.ReadFull(c, got); e != nil || !bytes.Equal(got, data) {
						jobs <- errors.New("mixed or missing TCP reply")
						return
					}
					p, e := d.(ports.ClientPacketDialer).ListenPacket(deadline, ep)
					if e != nil {
						jobs <- e
						return
					}
					defer p.Close()
					p.SetDeadline(time.Now().Add(10 * time.Second))
					if _, e = p.WriteTo(data, netaddr.UDP(ep)); e != nil {
						jobs <- e
						return
					}
					clear(got)
					n, source, e := p.ReadFrom(got)
					if e != nil || n != len(data) || netaddrEndpoint(source) != udp || !bytes.Equal(got, data) {
						jobs <- errors.New("mixed or missing UDP reply")
						return
					}
					jobs <- nil
				}()
			}
			for range count {
				if e := <-jobs; e != nil {
					t.Error(e)
				}
			}
			st := h.BindingStats(in.Bindings[0].ID)
			if mapped.Load() != 2*count || st.TCPSessions != count || st.UDPSessions != count || h.BindingStats(in.Bindings[1].ID).Sessions != 0 {
				t.Fatal("incorrect routes or ownership", mapped.Load(), st)
			}
		})
	}
}
func TestTSudokuFallback(t *testing.T) {
	ctx := underlay.WithFactory(t.Context(), underlay.New())
	dest := testfixture.TCP(t).Addr().String()
	in, _ := tsIntent(t, "off", false)
	in.Inbound.Settings.Data, _ = json.Marshal(module.Settings{UDP: "off", Fallback: dest})
	h := tsStart(t, ctx, in)
	c, e := net.DialTimeout("tcp", h.addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	data := []byte{0x16, 3, 1, 0, 4, 1, 2, 3, 4}
	if _, e = c.Write(data); e != nil {
		t.Fatal(e)
	}
	got := make([]byte, len(data))
	if _, e = io.ReadFull(c, got); e != nil || !bytes.Equal(got, data) {
		t.Fatal("fallback lost prefix", e)
	}
	if h.Stats().Sessions != 0 {
		t.Fatal("unauthenticated traffic attributed")
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.URL.Path) }))
	defer backend.Close()
	in, _ = tsIntent(t, "off", true)
	in.Inbound.Settings.Data, _ = json.Marshal(module.Settings{UDP: "off", HTTPHT: true, Fallback: backend.URL})
	web := tsStart(t, ctx, in)
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	res, e := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Get("http://" + web.addr + "/ordinary")
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	b, e := io.ReadAll(res.Body)
	if e != nil || res.StatusCode != 200 || string(b) != "/ordinary" || web.Stats().Sessions != 0 {
		t.Fatal("HTTP fallback", e)
	}
}
