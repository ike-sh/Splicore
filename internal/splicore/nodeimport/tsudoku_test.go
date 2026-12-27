package nodeimport_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/nodeimport"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/tsudoku"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

// Exercise the real v2.0.0 exporter. The getting-started client includes a
// local listen address. install.sh's link_of omits server for HTTPHT links.
func TestTSudokuReferenceLinks(t *testing.T) {
	exe := os.Getenv("SPLICORE_TSUDOKU_REFERENCE")
	if exe == "" {
		t.Skip("NOT EXECUTED: pinned tsudoku v2.0.0 executable required")
	}
	if !filepath.IsAbs(exe) {
		t.Fatal("absolute reference path required")
	}
	_, pub := session.GenerateKey()
	key, _ := session.GenerateKey()
	for _, tc := range []struct {
		name, server, listen, web, udp string
		want                           access.Endpoint
	}{
		{"guide", "203.0.113.7:443", "127.0.0.1:1080", "", "on", access.Endpoint{Host: "203.0.113.7", Port: 443}},
		{"installer", "", "", "https://cdn.example.org/prefix", "on", access.Endpoint{Host: "cdn.example.org", Port: 443}},
		{"http", "", ":1080", "http://edge.example.org/m", "off", access.Endpoint{Host: "edge.example.org", Port: 80}},
		{"h3-ipv6", "", "[::1]:1080", "https://[2001:db8::42]:8443/p", "force", access.Endpoint{Host: "2001:db8::42", Port: 8443}},
		{"dial-override", "192.0.2.8:10443", "", "https://cdn.example.org:8443/p", "force", access.Endpoint{Host: "192.0.2.8", Port: 10443}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := map[string]any{"server-key": pub, "private-key": key, "udp": tc.udp}
			if tc.listen != "" {
				cfg["listen"] = tc.listen
			}
			if tc.server != "" {
				cfg["server"] = tc.server
			}
			if tc.web != "" {
				cfg["httpht"] = map[string]any{"enable": true, "host": tc.web}
			}
			raw, err := json.Marshal(cfg)
			dir := t.TempDir()
			if err != nil || os.WriteFile(filepath.Join(dir, "client.json"), raw, 0600) != nil {
				t.Fatal("reference configuration")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "link", "-c", "client.json")
			cmd.Dir = dir
			out, err := cmd.Output()
			if err != nil || !bytes.HasPrefix(out, []byte("sudoku://")) {
				t.Fatal("reference link export")
			}
			// Neither argv nor test output should contain the generated link.
			link := string(bytes.TrimSpace(out)) + "#device"
			for _, raw := range []string{link, "t" + link} {
				result, err := nodeimport.Parse("uri", []byte(raw))
				if err != nil || len(result.Candidates) != 1 || len(result.Issues) != 0 {
					t.Fatal("reference link rejected", result.Issues)
				}
				c := result.Candidates[0]
				notice := ""
				if tc.listen != "" {
					notice = "client_listen_ignored"
				}
				if c.Notice != notice {
					t.Fatal("incorrect local listener notice")
				}
				opts, err := tsudoku.DecodeClientOptions(c.Node.Options.Data)
				if err != nil || c.Node.Protocol != tsudoku.Key() || c.Node.Name != "device" || c.Node.Endpoint != tc.want ||
					c.Credential.Kind != access.PrivateKey || c.Credential.Value != key || opts.ServerKey != pub ||
					opts.UDP != tc.udp || opts.HTTPHT != tc.web || opts.Conns != 2 || c.Node.Transport.Kind != opts.Carrier() {
					t.Fatal("changed identity, endpoint or carrier")
				}
			}
		})
	}
}
