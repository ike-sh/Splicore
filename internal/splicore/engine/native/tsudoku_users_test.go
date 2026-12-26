package native

import (
	"bytes"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/secret"
	"github.com/ike-sh/Splicore/internal/splicore/engine/netaddr"
	"github.com/ike-sh/Splicore/internal/splicore/engine/testfixture"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/underlay"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

func TestTSudokuLiveUsers(t *testing.T) {
	for _, mode := range []string{"off", "on", "force", "httpht"} {
		t.Run(mode, func(t *testing.T) {
			ctx := underlay.WithFactory(t.Context(), underlay.New())
			web := mode == "httpht"
			if web {
				mode = "off"
			}
			in, keys := tsIntent(t, mode, web)
			first := in
			first.Bindings = first.Bindings[:1]
			first.Credentials = first.Credentials[:1]
			h := tsStart(t, ctx, first)
			tcp := netaddrEndpoint(testfixture.TCP(t).Addr())
			udp := trojanUDP(t)
			type pair struct {
				c net.Conn
				p net.PacketConn
			}
			open := func(key string) pair {
				t.Helper()
				d := tsDialer(t, ctx, in, key, false)
				c, err := d.DialContext(ctx, tcp)
				if err != nil {
					t.Fatal(err)
				}
				p, err := d.(ports.ClientPacketDialer).ListenPacket(ctx, udp)
				if err != nil {
					t.Fatal(err)
				}
				return pair{c, p}
			}
			roundTrip := func(s pair, msg string) {
				t.Helper()
				b := []byte(msg)
				got := make([]byte, len(b)+1)
				s.c.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := s.c.Write(b); err != nil {
					t.Fatal("existing TCP write", err)
				}
				if _, err := io.ReadFull(s.c, got[:len(b)]); err != nil || !bytes.Equal(b, got[:len(b)]) {
					t.Fatal("existing TCP reply", err)
				}
				clear(got)
				s.p.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := s.p.WriteTo(b, netaddr.UDP(udp)); err != nil {
					t.Fatal("existing UDP write", err)
				}
				if n, from, err := s.p.ReadFrom(got); err != nil || !bytes.Equal(b, got[:n]) || netaddrEndpoint(from) != udp {
					t.Fatal("existing UDP reply", err)
				}
			}
			closed := func(s pair) {
				t.Helper()
				var b [32]byte
				s.c.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, err := s.c.Read(b[:]); err == nil || os.IsTimeout(err) {
					t.Fatal("TCP session not revoked", err)
				}
				s.p.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, _, err := s.p.ReadFrom(b[:]); err == nil || os.IsTimeout(err) {
					t.Fatal("UDP association not revoked", err)
				}
			}
			update := func(next ports.RuntimeIntent, commit bool) {
				t.Helper()
				finish, err := h.PrepareBindings(ctx, next)
				if err != nil {
					t.Fatal(err)
				}
				finish(commit)
			}
			a := open(keys[0])
			roundTrip(a, "before enrollment")
			update(in, true)
			b := open(keys[1])
			roundTrip(b, "added")
			roundTrip(a, "after enrollment")
			update(first, false)
			roundTrip(b, "survived aborted removal")
			auth := h.snapshot()
			uid, _ := session.CredentialUID(in.Credentials[1].Payload.(access.PSKPayload).Key.Reveal())
			update(first, true)
			closed(b)
			roundTrip(a, "during disable")
			update(in, true)
			if h.acquire(uid, auth.byUID[uid]) {
				auth.byUID[uid].sessions.Done()
				t.Fatal("stale authorization accepted after re-enable")
			}
			b = open(keys[1])
			roundTrip(b, "enabled")
			fresh, _ := session.GenerateKey()
			cred, _ := session.Credential(fresh)
			rotated := in
			rotated.Credentials = slices.Clone(in.Credentials)
			rotated.Credentials[1].Payload = access.PSKPayload{Key: secret.New(cred)}
			update(rotated, true)
			closed(b)
			roundTrip(a, "after rotation")
			b = open(fresh)
			roundTrip(b, "replacement")
			update(first, true)
			closed(b)
			roundTrip(a, "after deletion")
			if stats := h.BindingStats(first.Bindings[0].ID); stats.TCPSessions != 1 || stats.UDPSessions != 1 || stats.Active != 2 {
				t.Fatal("unrelated sessions replaced", stats)
			}
		})
	}
}
