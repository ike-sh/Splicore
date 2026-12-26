package native

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/engine/netaddr"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/address"
	"github.com/ike-sh/Splicore/internal/splicore/underlay"
	"github.com/ike-sh/Splicore/protocol/tsudoku/mux"
)

func TestTSudokuUDPTargetIsolation(t *testing.T) {
	for _, mode := range []string{"off", "on", "force", "httpht"} {
		t.Run(mode, func(t *testing.T) {
			udp := trojanUDP(t)
			refused := access.Endpoint{Host: "refused.example", Port: 5353}
			var denied, allowed atomic.Int32
			ctx := ports.WithTargetRouter(underlay.WithFactory(t.Context(), underlay.New()), func(ctx context.Context, network, addr string, d ports.TargetDialer) (net.Conn, error) {
				if network == "udp" && addr == netaddr.UDP(udp).String() {
					allowed.Add(1)
					return d.DialContext(ctx, network, addr)
				}
				denied.Add(1)
				return nil, errors.New("target rejected by route")
			})
			web := mode == "httpht"
			if web {
				mode = "off"
			}
			in, keys := tsIntent(t, mode, web)
			h := tsStart(t, ctx, in)
			d := tsDialer(t, ctx, in, keys[0], false)
			p, err := d.(ports.ClientPacketDialer).ListenPacket(ctx, udp)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			p.SetDeadline(time.Now().Add(5 * time.Second))
			for i := range 3 {
				if i != 0 {
					if _, err = p.WriteTo([]byte("denied"), netaddr.UDP(refused)); err != nil {
						t.Fatal(err)
					}
				}
				b := []byte{byte(i), 1, 2, 3}
				if _, err = p.WriteTo(b, netaddr.UDP(udp)); err != nil {
					t.Fatal(err)
				}
				var got [16]byte
				if n, a, err := p.ReadFrom(got[:]); err != nil || netaddrEndpoint(a) != udp || !bytes.Equal(b, got[:n]) {
					t.Fatal("unrelated target lost", err)
				}
			}
			if allowed.Load() != 1 || denied.Load() != 2 || h.Stats().UDPSessions != 1 {
				t.Fatal("unexpected redial or routing bypass")
			}
		})
	}
}

func TestTSudokuPartialDatagramTimeout(t *testing.T) {
	ep := access.Endpoint{Host: "127.0.0.1", Port: 53}
	header, _ := address.MarshalSOCKS(ep)
	body := append(header, []byte("complete")...)
	wire := append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...)
	for _, split := range []int{1, 2, len(wire) - 1} {
		a, b := net.Pipe()
		c := &tsPacket{Conn: a}
		var out [64]byte
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = b.Write(wire[:split])
			_ = a.SetReadDeadline(time.Now().Add(-time.Second))
		}()
		if _, _, err := c.ReadFrom(out[:]); !os.IsTimeout(err) {
			t.Fatal("missing mid-frame deadline", err)
		}
		<-done
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		go func() { defer b.Close(); _, _ = b.Write(wire[split:]); _, _ = b.Write(wire) }()
		for range 2 {
			n, addr, err := c.ReadFrom(out[:])
			if err != nil || netaddrEndpoint(addr) != ep || string(out[:n]) != "complete" {
				t.Fatal("lost datagram alignment", split, err)
			}
		}
		c.Close()
	}
	a, b := net.Pipe()
	defer b.Close()
	c := &tsPacket{Conn: a}
	defer c.Close()
	go b.Write(binary.BigEndian.AppendUint16(nil, mux.MaxDatagram+1))
	if _, _, err := c.ReadFrom(make([]byte, 1)); err == nil {
		t.Fatal("oversized frame admitted")
	}
}

type tsReplyConn struct {
	net.Conn
	remote net.Addr
}

func (c tsReplyConn) RemoteAddr() net.Addr { return c.remote }

func TestTSudokuOversizedReply(t *testing.T) {
	dst := access.Endpoint{Host: "192.0.2.29", Port: 5353}
	var calls atomic.Int32
	ctx := ports.WithTargetRouter(underlay.WithFactory(t.Context(), underlay.New()), func(_ context.Context, network, addr string, _ ports.TargetDialer) (net.Conn, error) {
		if network != "udp" || addr != netaddr.UDP(dst).String() || calls.Add(1) != 1 {
			return nil, net.ErrClosed
		}
		a, b := net.Pipe()
		// A pipe isolates the frame limit from the host OS datagram ceiling.
		go func() {
			defer b.Close()
			var request [1]byte
			if _, err := b.Read(request[:]); err != nil {
				return
			}
			if _, err := b.Write(make([]byte, mux.MaxDatagram)); err != nil {
				return
			}
			_, _ = b.Write(request[:])
		}()
		return tsReplyConn{a, netaddr.UDP(dst)}, nil
	})
	in, keys := tsIntent(t, "on", false)
	h := tsStart(t, ctx, in)
	d := tsDialer(t, ctx, in, keys[0], false)
	p, err := d.(ports.ClientPacketDialer).ListenPacket(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = p.WriteTo([]byte{42}, netaddr.UDP(dst)); err != nil {
		t.Fatal(err)
	}
	var got [16]byte
	if n, from, err := p.ReadFrom(got[:]); err != nil || n != 1 || got[0] != 42 || netaddrEndpoint(from) != dst || calls.Load() != 1 {
		t.Fatal("oversized reply affected the following datagram", err)
	}
	if h.Stats().Download > 1 {
		t.Fatal("dropped reply counted as delivered")
	}
}
