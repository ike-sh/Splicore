package nodeimport

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/exporter"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/snell"
)

func TestSnellPinnedBaseExport(t *testing.T) {
	if v, err := snell.ClientVersion(5); v != 5 || err != nil {
		t.Fatal("the native v5 mapping must not be changed for external clients")
	}
	for _, target := range []struct {
		format       ports.Format
		pin          string
		name, port   string
		contentShape string
	}{
		{ports.Mihomo, "1.19.34", "name", "port", "mihomo-node"},
		{ports.SingBox, "1.14.6", "tag", "server_port", "sing-box-outbound"},
	} {
		for _, version := range []int{4, 5, 6} {
			for _, host := range []string{"127.0.0.1", "::1"} {
				t.Run(fmt.Sprintf("%s/server%d/%s", target.format, version, host), func(t *testing.T) {
					profile := snellProfile(version, host)
					x := exporter.Snell{Target: target.format}
					raw, err := x.Export(context.Background(), profile, ports.ExportTarget{Format: target.format, ClientVersion: target.pin})
					if err != nil {
						t.Fatal(err)
					}
					var node map[string]any
					if err := json.Unmarshal(raw, &node); err != nil {
						t.Fatal(err)
					}
					want := version
					if want == 5 {
						want = 4 // Both pinned products offer only the v4 client subset of v5.
					}
					if node["server"] != host || node[target.name] != "splicore-"+string(profile.ID) || node[target.port] != float64(profile.Endpoint.Port) || node["type"] != "snell" || node["version"] != float64(want) || node["psk"] != profile.Credentials.(access.PSKPayload).Key.Reveal() {
						t.Fatal("export lost endpoint, client version, name or PSK")
					}
					if (target.format == ports.Mihomo && node["udp"] != true) || (target.format == ports.SingBox && node["network"] != nil) {
						t.Fatal("export lost base TCP/UDP support")
					}
					for _, field := range []string{"mode", "userkey", "users", "reuse"} {
						if want != 4 && node[field] != nil {
							t.Fatalf("v6 base unexpectedly exported %s", field)
						}
					}
					d, err := x.Describe(profile)
					if err != nil || d.ContentShape != target.contentShape || d.ServerVersion != version || d.ClientWireVersion != want || version == 5 && !strings.Contains(d.Compatibility, "QUIC Proxy Mode unavailable") {
						t.Fatal("export evidence does not describe the projected base profile", d, err)
					}
					if target.format == ports.Mihomo {
						raw = append(append([]byte(`{"proxies":[`), raw...), []byte(`]}`)...)
					}
					parsed, err := Parse(string(target.format), raw)
					if err != nil || len(parsed.Candidates) != 1 || len(parsed.Issues) != 0 || parsed.Candidates[0].Node.Protocol != snell.Key(want) {
						t.Fatal("lossless external re-import required", err, parsed.Issues)
					}
				})
			}
		}
	}
}

func TestSnellPinnedImportSelectorsAndUDP(t *testing.T) {
	for _, tc := range []struct {
		name, format, fields string
		version              int
		udp                  bool
	}{
		{"mihomo-v4-omitted-udp", "mihomo", `"version":4`, 4, false},
		{"mihomo-v5-label-with-udp", "mihomo", `"version":5,"udp":true`, 4, true},
		{"mihomo-v5-label-no-udp", "mihomo", `"version":5`, 4, false},
		{"mihomo-v6-omitted-udp", "mihomo", `"version":6`, 0, false},
		{"mihomo-v6-with-udp", "mihomo", `"version":6,"udp":true`, 6, true},
		{"sing-box-outbound-v5-invalid", "sing-box", `"version":5`, 0, false},
		{"sing-box-v4-tcp-only", "sing-box", `"version":4,"network":"tcp"`, 4, false},
		{"sing-box-v6-base", "sing-box", `"version":6`, 6, true},
		{"sing-box-v6-userkey", "sing-box", `"version":6,"userkey":"unrepresentable"`, 0, false},
		{"sing-box-v6-reuse", "sing-box", `"version":6,"reuse":true`, 0, false},
		{"sing-box-v6-other-mode", "sing-box", `"version":6,"mode":"unshaped"`, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := `{"proxies":[{"name":"synthetic","port":24001,`
			if tc.format == "sing-box" {
				prefix = `{"outbounds":[{"tag":"synthetic","server_port":24001,`
			}
			raw := []byte(prefix + `"type":"snell","server":"127.0.0.1","psk":"SyntheticFixture+/Key=2026",` + tc.fields + `}]}`)
			doc, err := Parse(tc.format, raw)
			if tc.version == 0 {
				if err == nil && (len(doc.Candidates) != 0 || len(doc.Issues) == 0) {
					t.Fatal("unrepresentable external configuration must be rejected")
				}
				return
			}
			if err != nil || len(doc.Candidates) != 1 || len(doc.Issues) != 0 {
				t.Fatal("representable node rejected", err, doc.Issues)
			}
			n := doc.Candidates[0].Node
			o, err := snell.DecodeClient(n.Options.Data)
			if err != nil || n.Protocol != snell.Key(tc.version) || o.Version != tc.version || (o.UDP == nil || *o.UDP) != tc.udp {
				t.Fatal("protocol version or UDP policy changed by external import", err)
			}
		})
	}
}
