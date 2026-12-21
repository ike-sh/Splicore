package native

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/streamtransport/hysteria/packet"
)

// Only sample this fixture's IPv4 loopback listener while it is still open.
// This is a socket-wide count, not an attribution to the failed flow.
func hysteria2ListenerDrops(port uint16) string {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		return "unknown"
	}
	f, err := os.Open("/proc/net/udp")
	if err != nil {
		return "unknown"
	}
	defer f.Close()
	return hysteria2SocketDrops(io.LimitReader(f, 1<<20), port)
}

func hysteria2SocketDrops(r io.Reader, port uint16) string {
	local := fmt.Sprintf("0100007F:%04X", port)
	reader := bufio.NewReader(r)
	for {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return "unknown"
		}
		fields := strings.Fields(string(line))
		if len(fields) == 13 && fields[1] == local && fields[2] == "00000000:0000" {
			if n, err := strconv.ParseUint(fields[12], 10, 32); err == nil {
				return strconv.FormatUint(n, 10)
			}
		}
	}
}

func TestHysteria2ListenerDropScope(t *testing.T) {
	const rows = "1: 0100007F:1234 00000000:0000 07 0:0 0:0 0 0 0 1 2 0 9\n" +
		"2: 0100007F:ABCD 00000000:0000 07 0:0 0:0 0 0 0 3 2 0 17\n"
	for _, tc := range []struct {
		input string
		want  string
	}{
		{rows, "17"},
		{strings.TrimSuffix(rows, "\n"), "unknown"},
		{strings.ReplaceAll(rows, "0100007F", "00000000"), "unknown"},
		{strings.ReplaceAll(rows, "00000000:0000", "0100007F:1234"), "unknown"},
		{strings.ReplaceAll(rows, "17", "invalid"), "unknown"},
	} {
		if got := hysteria2SocketDrops(strings.NewReader(tc.input), 0xabcd); got != tc.want {
			t.Fatalf("listener drops = %s, want %s", got, tc.want)
		}
	}
}

// Keep the reader off the socket for one short burst, as can happen when
// QUIC stream data and fragmented UDP replies arrive on the same connection.
// Both paths start with a small queue so the host default cannot mask a lost
// buffer request. Each datagram is sent exactly once.
func TestHysteria2ReceiveBurstBeforeReaderRuns(t *testing.T) {
	for _, side := range []string{"listener", "client"} {
		t.Run(side, func(t *testing.T) {
			socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			if err := socket.SetReadBuffer(8 << 10); err != nil {
				socket.Close()
				t.Fatal(err)
			}
			var p net.PacketConn = socket
			if side == "listener" {
				h := &hysteria2Handle{}
				p = h.admissionSocket(p)
				h.Activate()
			}
			p = packet.Own(p)
			defer p.Close()
			sender, err := net.DialUDP("udp4", nil, socket.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()
			if err := p.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var seen [32]bool
			for i := range seen {
				payload := bytes.Repeat([]byte{byte(i)}, 1200)
				if n, err := sender.Write(payload); err != nil || n != len(payload) {
					t.Fatalf("write %d: bytes=%d err=%v", i, n, err)
				}
			}
			buf := make([]byte, 1201)
			for i := range seen {
				n, _, err := p.ReadFrom(buf)
				if err != nil || n != 1200 {
					t.Fatalf("received %d/%d datagrams: bytes=%d err=%v", i, len(seen), n, err)
				}
				id := buf[0]
				if int(id) >= len(seen) || seen[id] || !bytes.Equal(buf[:n], bytes.Repeat([]byte{id}, n)) {
					t.Fatal("duplicate or corrupt datagram", id)
				}
				seen[id] = true
			}
		})
	}
}
