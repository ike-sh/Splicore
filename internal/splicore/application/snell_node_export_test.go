package application_test

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/ike-sh/Splicore/internal/splicore/application"
	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/client"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/snell"
	"github.com/ike-sh/Splicore/internal/splicore/registry"
)

func TestSnellManagedTCPOnlyNodeExport(t *testing.T) {
	s, store := setupProtocols(t, filepath.Join(t.TempDir(), "state", "state.db"), nil, registry.NativeCore)
	defer stop(t, s, store)
	enableClient(t, s)
	const synthetic = "SyntheticFixture+/Key=2026"
	created := clientApply(t, s, application.ClientMutation{Resource: "node", Action: "create", Node: &client.RemoteNode{
		Name: "snell-tcp-only", Protocol: snell.Key(4),
		Endpoint:  access.Endpoint{Host: "::1", Port: 24443},
		Transport: client.Transport{Kind: "tcp"}, Security: client.Security{Kind: "none"},
		Options: client.Options{Schema: 1, Data: json.RawMessage(`{"version":4,"udp":false}`)},
	}, Credential: &application.CredentialInput{Kind: access.PSK, Value: synthetic}})
	for _, tc := range []struct {
		format, pin, list, field string
		value                    any
	}{
		{"mihomo", snell.MihomoReferenceVersion, "proxies", "udp", false},
		{"sing-box", snell.SingBoxReferenceVersion, "outbounds", "network", "tcp"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			req := application.NodeExportRequest{IDs: []identity.ID{created.ID}, Format: tc.format, ClientVersion: tc.pin}
			if _, err := s.ExportNodes(t.Context(), req); err == nil {
				t.Fatal("node export without explicit reveal")
			}
			req.RevealSecrets = true
			out, err := s.ExportNodes(t.Context(), req)
			if err != nil || !out.ContainsSecrets || len(out.Details) != 1 || out.Details[0].Description.ClientWireVersion != 4 {
				t.Fatal("Snell node export failed", err)
			}
			var data map[string][]map[string]any
			if json.Unmarshal([]byte(out.Content), &data) != nil || len(data[tc.list]) != 1 {
				t.Fatal("expected one projected node")
			}
			node := data[tc.list][0]
			if node[tc.field] != tc.value || node["server"] != "::1" || node["psk"] != synthetic {
				t.Fatal("export lost the endpoint, TCP-only policy or PSK")
			}
		})
	}
}
