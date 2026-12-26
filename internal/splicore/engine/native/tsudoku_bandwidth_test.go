package native

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/engine/netaddr"
	"github.com/ike-sh/Splicore/internal/splicore/engine/testfixture"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	module "github.com/ike-sh/Splicore/internal/splicore/protocol/tsudoku"
	"github.com/ike-sh/Splicore/internal/splicore/underlay"
)

func TestTSudokuSharedBandwidth(t *testing.T) {
	for _, mode := range []string{"on", "httpht", "force"} {
		t.Run(mode, func(t *testing.T) {
			web := mode == "httpht"
			if web {
				mode = "off"
			}
			ctx := underlay.WithFactory(t.Context(), underlay.New())
			in, keys := tsIntent(t, mode, web)
			in.Inbound.Settings.Data, _ = json.Marshal(module.Settings{UDP: mode, HTTPHT: web, EnforceBandwidth: true})
			pid, _ := identity.NewID()
			in.Bindings[0].PolicyOverrideID = &pid
			if (TSudokuCompiler{}).Supports(in) == nil {
				t.Fatal("missing speed policy accepted")
			}
			in.Bandwidth = map[identity.ID]ports.Bandwidth{pid: {Upload: 8 * 8192, Download: 8 * 8192}}
			h := tsStart(t, ctx, in)
			tcp := netaddrEndpoint(testfixture.TCP(t).Addr())
			udp := trojanUDP(t)
			d := tsDialer(t, ctx, in, keys[0], false)
			c, err := d.DialContext(ctx, tcp)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			p, err := d.(ports.ClientPacketDialer).ListenPacket(ctx, udp)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			p.SetDeadline(time.Now().Add(5 * time.Second))
			// The first 2048 bytes exhaust each direction's burst. A separate
			// association on the same identity must wait for the shared budget.
			b := bytes.Repeat([]byte{37}, 2048)
			got := make([]byte, len(b))
			start := time.Now()
			if _, err = c.Write(b); err != nil {
				t.Fatal(err)
			}
			if _, err = io.ReadFull(c, got); err != nil || !bytes.Equal(b, got) {
				t.Fatal("limited stream", err)
			}
			clear(got)
			if _, err = p.WriteTo(b, netaddr.UDP(udp)); err != nil {
				t.Fatal(err)
			}
			if n, _, err := p.ReadFrom(got); err != nil || n != len(b) || !bytes.Equal(b, got) {
				t.Fatal("limited datagram", err)
			}
			if time.Since(start) < 225*time.Millisecond {
				t.Fatal("separate stream bypassed shared rate")
			}
			if _, limited := h.BindingBandwidth(in.Bindings[1].ID); limited {
				t.Fatal("sibling acquired a rate")
			}
			// A local reply may arrive before the server accounts its WriteTo.
			deadline := time.Now().Add(2 * time.Second)
			stats := h.BindingStats(in.Bindings[0].ID)
			for stats.Download < 4096 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
				stats = h.BindingStats(in.Bindings[0].ID)
			}
			if stats.Upload != 4096 || stats.Download != 4096 {
				t.Fatal("incorrect payload accounting", stats)
			}
		})
	}
}

func TestTSudokuBandwidthCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	limit := tsLimiter(1)
	if !limit.AllowN(time.Now(), limit.Burst()) {
		t.Fatal("missing burst")
	}
	done := make(chan error, 1)
	go func() { done <- tsWait(ctx, limit, 2048) }()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled reservation passed")
		}
	case <-time.After(time.Second):
		t.Fatal("throttle blocked cancellation")
	}
}
