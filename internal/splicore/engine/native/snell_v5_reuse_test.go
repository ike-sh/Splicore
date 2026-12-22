package native

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/engine/netaddr"
)

// Issue #25: the old fixture released an IPv4 flow's source port before the
// IPv6 round, while both rounds still used the same IPv4 proxy listener.
// Isolate the collision from TestSnellV5NativeAndOfficial, which must still
// deliver all 12 replies on independent endpoints.
func TestSnellV5SourceEndpointReuse(t *testing.T) {
	for _, official := range []bool{false, true} {
		t.Run(fmt.Sprintf("Official_%t", official), func(t *testing.T) {
			ctx, in, h := ownedSnell(t, 5)
			if official {
				if err := h.Close(ctx); err != nil {
					t.Fatal(err)
				}
				snellV5Reference(t, in.Inbound.Listeners[0].Endpoint)
			}
			d := snellV5Client(t, ctx, in, 5)
			v4, stopIPv4 := snellV5EchoObserved(t, "127.0.0.1", 0, nil)
			first, err := d.ListenPacket(ctx, v4)
			if err != nil {
				t.Fatal(err)
			}
			if err := snellV5Probe(first, snellV5Initial(), false); err != nil {
				t.Fatal("IPv4 association", err)
			}
			source := first.LocalAddr().(*net.UDPAddr)
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			peer := netaddr.UDP(d.endpoint).(*net.UDPAddr)
			rebound, err := net.DialUDP("udp4", source, peer)
			if err != nil {
				t.Fatal(err)
			}
			defer rebound.Close()
			if rebound.LocalAddr().String() != source.String() {
				t.Fatal("failed to reclaim the original UDP endpoint")
			}
			// A raw short header carries no target. Its successful echo proves
			// that the peer retained the old route after the client closed.
			old := &snellRawPacket{Conn: rebound, established: true, dst: v4}
			if err := snellV5Probe(old, bytes.Repeat([]byte{0x40}, 1200), false); err != nil {
				t.Fatal("retained IPv4 association", err)
			}
			stopIPv4()

			// Reproduce the observed flow-10 collision. Keep every other
			// socket open until the round ends so no other port can recur.
			const collision = 9
			var flows [snellV5ConcurrentFlows]net.PacketConn
			echo := snellV5EchoObservation{want: uint64(len(flows) - 1)}
			echo.concurrent.Store(true)
			v6, _ := snellV5EchoObserved(t, "::1", 0, &echo)
			for i := range flows {
				if i == collision {
					flows[i] = &snellRawPacket{Conn: rebound, key: d.key, dst: v6}
					continue
				}
				flows[i], err = d.ListenPacket(ctx, v6)
				if err != nil {
					t.Fatal(err)
				}
			}
			var wg sync.WaitGroup
			for i, c := range flows {
				wg.Go(func() {
					if err := snellV5Probe(c, snellV5FlowInitial(i), i == collision); err != nil {
						t.Errorf("IPv6 flow %d: %v", i+1, err)
					}
				})
			}
			wg.Wait()
		})
	}
}

func snellV5Probe(c net.PacketConn, want []byte, expectReadTimeout bool) error {
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return fmt.Errorf("deadline: %w", err)
	}
	if n, err := c.WriteTo(want, nil); err != nil || n != len(want) {
		return fmt.Errorf("write: %d bytes, %v", n, err)
	}
	buf := make([]byte, 1500)
	n, _, err := c.ReadFrom(buf)
	if expectReadTimeout {
		if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("reused endpoint: want read timeout, got %d bytes, %v", n, err)
		}
		return nil
	}
	if err != nil || !bytes.Equal(buf[:n], want) {
		return fmt.Errorf("unexpected reply: %d bytes, %v", n, err)
	}
	return nil
}
