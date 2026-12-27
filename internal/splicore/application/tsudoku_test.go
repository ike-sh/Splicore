//go:build with_quic && with_utls

package application_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ike-sh/Splicore/internal/splicore/application"
	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/engine/native"

	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/registry"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

func TestTSudokuManagedRecovery(t *testing.T) {
	testTSudokuManagedRecovery(t, false)
}

func TestTSudokuHTTPHTLinkRecovery(t *testing.T) {
	testTSudokuManagedRecovery(t, true)
}

func testTSudokuManagedRecovery(t *testing.T, web bool) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state", "state.db")
	s, store := setupProtocols(t, path, nil, registry.NativeCore)
	defer func() {
		if s != nil {
			stop(t, s, store)
		}
	}()
	r, e := registry.NewOutbounds(native.TSudokuOutboundFactory{})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.EnableClientRuntime(ctx, r); e != nil {
		t.Fatal(e)
	}
	sk, pub := session.GenerateKey()
	k, _ := session.GenerateKey()
	key, _ := session.Credential(k)
	ep := access.Endpoint{Host: "127.0.0.1", Port: freePort(t)}
	settings := map[string]any{}
	if web {
		settings["httpht"] = true
	}
	doc, _ := json.Marshal(map[string]any{"schema": 1, "name": "tsudoku-native", "listener": ep, "display_endpoint": ep, "private_key": sk, "settings": settings, "users": []any{map[string]any{"account_name": "independent", "key": key}}})
	plan, e := s.PlanCreation(ctx, "tsudoku", doc)
	if e != nil {
		t.Fatal("plan", e)
	}
	result, e := s.ApplyCreation(ctx, "tsudoku", application.ApplyRequest{Document: doc, Digest: plan.Digest, Revision: plan.Revision})
	if e != nil {
		t.Fatal("apply", e)
	}
	if _, e = s.ExportClient(ctx, result.InboundID, application.ExportRequest{Format: ports.URI, BindingID: result.Bindings[0].BindingID}); e == nil {
		t.Fatal("server exported client private key")
	}
	base := "sudoku://" + pub + ":" + k + "@"
	addr := "127.0.0.1:" + fmt.Sprint(ep.Port)
	link := base + addr + "?mode=global&udp=on#managed"
	input, notice := link, ""
	if web {
		ht := url.QueryEscape(`{"enable":true,"host":"http://` + addr + `/prefix"}`)
		input = base + "?httpht=" + ht + "&listen=127.0.0.1:1080#managed"
		link = base + addr + "?httpht=" + ht + "&mode=global&udp=on#managed"
		notice = "client_listen_ignored"
	}
	preview := managementApply(t, s, application.ManagementRequest{Operation: "import", InputFormat: "uri", Content: input, GenerateOutbounds: true})
	if len(preview.Entries) != 1 || preview.Entries[0].Notice != notice {
		t.Fatal("unexpected import preview")
	}
	node := preview.Entries[0].ID
	status, e := s.ClientStatus(ctx)
	var selected identity.ID
	for _, out := range status.State.Outbounds {
		if out.NodeID != nil && *out.NodeID == node {
			selected = out.ID
		}
	}
	if e != nil || selected == "" || len(status.State.LocalInbounds) != 0 {
		t.Fatal("missing outbound or unexpected listener", e)
	}
	sanitized, _ := json.Marshal([]any{preview, status})
	if bytes.Contains(sanitized, []byte(k)) || bytes.Contains(sanitized, []byte("127.0.0.1:1080")) {
		t.Fatal("preview or status leaked private key or local listener")
	}
	local := freePort(t)
	addLocal(t, s, local, selected)
	echo := echoTarget(t, "127.0.0.1")
	udp := expansionUDP(t, "127.0.0.1")
	check := func() {
		t.Helper()
		if e := transfer(local, echo, []byte("tsudoku managed tcp")); e != nil {
			t.Fatal("TCP", e)
		}
		if e := expansionUDPTraffic(local, udp, []byte("tsudoku managed udp")); e != nil {
			t.Fatal("UDP", e)
		}
		req := application.NodeExportRequest{IDs: []identity.ID{node}, Format: "uri"}
		if _, e = s.ExportNodes(ctx, req); e == nil {
			t.Fatal("implicit key disclosure")
		}
		req.RevealSecrets = true
		out, e := s.ExportNodes(ctx, req)
		if e != nil || !out.ContainsSecrets || strings.TrimSpace(out.Content) != link {
			t.Fatal("explicit client export", e)
		}
		view, e := s.Inbound(ctx, result.InboundID)
		if e != nil {
			t.Fatal(e)
		}
		b, _ := json.Marshal([]any{plan, result, view})
		for _, v := range []string{sk, k, key} {
			if bytes.Contains(b, []byte(v)) {
				t.Fatal("credential in ordinary metadata")
			}
		}
	}
	check()
	stop(t, s, store)
	s = nil
	b, e := os.ReadFile(path)
	if e != nil || bytes.Contains(b, []byte(sk)) || bytes.Contains(b, []byte(k)) || bytes.Contains(b, []byte(key)) {
		t.Fatal("key material in database or unreadable database")
	}
	s, store = setupProtocols(t, path, nil, registry.NativeCore)
	if e = s.EnableClientRuntime(ctx, r); e != nil {
		t.Fatal(e)
	}
	check()
	mutate := func(enabled bool) {
		t.Helper()
		v, e := s.Inbound(ctx, result.InboundID)
		if e != nil {
			t.Fatal(e)
		}
		state, e := store.State(ctx)
		if e != nil {
			t.Fatal(e)
		}
		b := v.Bindings[0]
		_, e = s.SetBinding(ctx, result.InboundID, application.BindingRequest{BindingID: b.BindingID, Enabled: enabled, ResourceRevision: b.Revision, Revision: state.Revision})
		if e != nil {
			t.Fatal(e)
		}
	}
	mutate(false)
	var timeout net.Error
	if err := transfer(local, echo, []byte("revoked")); err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("disabled user was not promptly rejected", err)
	}
	mutate(true)
	check()
}
