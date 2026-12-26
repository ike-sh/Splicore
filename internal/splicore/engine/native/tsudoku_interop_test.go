package native

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/engine/netaddr"
	"github.com/ike-sh/Splicore/internal/splicore/engine/testfixture"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/underlay"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

// tsReady reports readiness without retaining the peer's log or disclosing its configuration.
type tsReady struct {
	ready chan struct{}
	once  sync.Once
}

func (w *tsReady) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte(" listening on ")) {
		w.once.Do(func() { close(w.ready) })
	}
	return len(b), nil
}
func tsReference(t *testing.T, exe string, cfg map[string]any) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	b, err := json.Marshal(cfg)
	if err != nil || os.WriteFile(path, b, 0600) != nil {
		t.Fatal("reference config")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	cmd := exec.CommandContext(ctx, exe, "-c", path)
	cmd.Dir = dir
	w := &tsReady{ready: make(chan struct{})}
	cmd.Stderr = w
	if e := cmd.Start(); e != nil {
		cancel()
		t.Fatal("reference start", e)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	select {
	case <-w.ready:
	case <-done:
		t.Fatal("reference exited before readiness")
	case <-time.After(10 * time.Second):
		t.Fatal("reference not ready")
	}
}
func TestTSudokuReferenceInterop(t *testing.T) {
	exe := os.Getenv("SPLICORE_TSUDOKU_REFERENCE")
	if exe == "" {
		t.Skip("NOT EXECUTED: pinned tsudoku v2.0.0 executable required")
	}
	if !filepath.IsAbs(exe) {
		t.Fatal("absolute reference path required")
	}
	for _, tc := range []struct {
		mode string
		web  bool
	}{{"off", false}, {"on", false}, {"force", false}, {"off", true}} {
		name := tc.mode
		if tc.web {
			name = "httpht"
		}
		for _, family := range []string{"ipv4", "ipv6"} {
			for _, client := range []bool{true, false} {
				side := "reference-server"
				if client {
					side = "reference-client"
				}
				t.Run(side+"/"+name+"/"+family, func(t *testing.T) {
					ctx := underlay.WithFactory(context.Background(), underlay.New())
					in, keys := tsIntent(t, tc.mode, tc.web)
					host, target := "127.0.0.1", "192.0.2.23"
					if family == "ipv6" {
						host, target = "::1", "2001:db8::23"
						for i := range in.Inbound.Listeners {
							in.Inbound.Listeners[i].Endpoint.Host = host
						}
					}
					tcp := netaddrEndpoint(vmessTCP(t, net.JoinHostPort(host, "0")).Addr())
					udp := shadowsocksUDPFixtureAt(t, host)
					ep := in.Inbound.Listeners[0].Endpoint
					addr := net.JoinHostPort(ep.Host, portString(ep.Port))
					sk := in.ServerCredentials[0].Payload.(access.PrivateKeyPayload).Material.Reveal()
					cfg := map[string]any{"udp": tc.mode, "httpht": map[string]any{"enable": tc.web}, "padding-rate": 0.05}
					if client {
						// Upstream always bypasses private and loopback targets, including in global mode.
						// Supply documentation addresses and map them to echo sockets only inside this runtime.
						routed := ports.WithTargetRouter(ctx, func(ctx context.Context, network, addr string, dial ports.TargetDialer) (net.Conn, error) {
							dst := map[string]access.Endpoint{"tcp": tcp, "udp": udp}[network]
							if dst.Port == 0 || addr != net.JoinHostPort(target, portString(dst.Port)) {
								return nil, net.ErrClosed
							}
							return dial.DialContext(ctx, network, net.JoinHostPort(dst.Host, portString(dst.Port)))
						})
						h := tsStart(t, routed, in)
						socks := testfixture.MieruIntent(t, "tcp").Inbound.Listeners[0].Endpoint
						pub, _ := session.PublicKey(sk)
						cfg["listen"] = net.JoinHostPort(socks.Host, portString(socks.Port))
						cfg["server"] = addr
						cfg["server-key"] = pub
						cfg["private-key"] = keys[1]
						cfg["mode"] = "global"
						cfg["low-entropy"] = true
						tsReference(t, exe, cfg)
						tcpDst := access.Endpoint{Host: target, Port: tcp.Port}
						udpDst := access.Endpoint{Host: target, Port: udp.Port}
						sharedExternalPayload(t, socks, tcpDst, udpDst)
						tsReferenceLiveChange(t, h, in, socks, tcpDst, udpDst)
						if h.BindingStats(in.Bindings[0].ID).Upload != 0 || h.BindingStats(in.Bindings[1].ID).Download == 0 || h.BindingStats(in.Bindings[1].ID).TCPSessions == 0 || h.BindingStats(in.Bindings[1].ID).UDPSessions == 0 {
							t.Fatal("incorrect authenticated user")
						}
					} else {
						cfg["listen"] = addr
						cfg["private-key"] = sk
						cfg["users"] = []map[string]string{{"key": in.Credentials[0].Payload.(access.PSKPayload).Key.Reveal()}}
						if tc.mode != "force" {
							cfg["fallback"] = "127.0.0.1:1"
						}
						tsReference(t, exe, cfg)
						d := tsDialer(t, ctx, in, keys[0], false)
						tsTransfer(t, d, tcp, udp)
					}
				})
			}
		}
	}
}

// The official client owns both sockets throughout the update. A successful
// fresh dial would not demonstrate continuity of an established stream.
func tsReferenceLiveChange(t *testing.T, h *tsHandle, in ports.RuntimeIntent, socks, tcp, udp access.Endpoint) {
	t.Helper()
	c, _ := vmessSOCKSOpen(t, socks, tcp, false)
	defer c.Close()
	control, bound := vmessSOCKSOpen(t, socks, udp, true)
	raw, err := net.Dial("udp", netaddr.UDP(bound).String())
	if err != nil {
		control.Close()
		t.Fatal(err)
	}
	p := testfixture.SOCKSPacket(raw, control)
	defer p.Close()
	p.SetDeadline(time.Now().Add(5 * time.Second))
	remaining := in
	remaining.Bindings = in.Bindings[1:]
	remaining.Credentials = in.Credentials[1:]
	for phase, next := range []*ports.RuntimeIntent{nil, &remaining, &in} {
		if next != nil {
			finish, err := h.PrepareBindings(t.Context(), *next)
			if err != nil {
				t.Fatal(err)
			}
			finish(true)
		}
		data := []byte{byte(phase), 7, 9}
		got := make([]byte, len(data))
		if _, err = c.Write(data); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(c, got); err != nil || !bytes.Equal(data, got) {
			t.Fatal("official TCP continuity", err)
		}
		clear(got)
		if _, err = p.WriteTo(data, netaddr.UDP(udp)); err != nil {
			t.Fatal(err)
		}
		if n, _, err := p.ReadFrom(got); err != nil || n != len(data) || !bytes.Equal(data, got) {
			t.Fatal("official UDP continuity", err)
		}
	}
}
