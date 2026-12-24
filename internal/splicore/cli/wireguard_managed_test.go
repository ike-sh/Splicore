//go:build with_gvisor

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/ike-sh/Splicore/internal/splicore/api"
	"github.com/ike-sh/Splicore/internal/splicore/application"
	"github.com/ike-sh/Splicore/internal/splicore/cli"
	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/registry/testfixture"
	"github.com/ike-sh/Splicore/internal/splicore/secretvault"
	"github.com/ike-sh/Splicore/internal/splicore/storage/sqlite"
	"github.com/ike-sh/Splicore/internal/splicore/transport"
	"github.com/ike-sh/Splicore/internal/splicore/version"
	"github.com/ike-sh/Splicore/internal/splicore/wireguardendpoint"
)

func TestManagedWireGuardControlAndRecovery(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	db := filepath.Join(root, "instance", "state.db")
	cipher, err := secretvault.New("test-vault", bytes.Repeat([]byte{13}, 32))
	if err != nil {
		t.Fatal(err)
	}
	private, _, err := application.GenerateWireGuardKeys()
	if err != nil {
		t.Fatal(err)
	}
	psk, pub, err := application.GenerateWireGuardKeys()
	if err != nil {
		t.Fatal(err)
	}
	newPSK, nextPub, err := application.GenerateWireGuardKeys()
	if err != nil {
		t.Fatal(err)
	}
	newServer, _, err := application.GenerateWireGuardKeys()
	if err != nil {
		t.Fatal(err)
	}
	var store *sqlite.Store
	var service *application.Service
	var server *httptest.Server
	var control *transport.Client
	start := func(path string) {
		t.Helper()
		store, err = sqlite.Open(ctx, path, sqlite.Options{Cipher: cipher})
		if err != nil {
			t.Fatal(err)
		}
		protocols, engines, exporters, _ := testfixture.Foundation()
		service, err = application.New(store, protocols, engines, exporters, version.Current())
		if err != nil {
			t.Fatal(err)
		}
		restore, err := service.RestoreManagedWireGuard(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = service.StartRestoredWireGuard(ctx, restore); err != nil {
			t.Fatal(err)
		}
		server = httptest.NewServer(api.Handler(service))
		control = transport.TestClient(server.Client(), server.URL)
	}
	stop := func() {
		if store == nil {
			return
		}
		control.Close()
		server.Close()
		if err := service.CloseWireGuardEndpoints(context.Background()); err != nil {
			t.Error(err)
		}
		if err := store.Close(); err != nil {
			t.Error(err)
		}
		store = nil
	}
	t.Cleanup(stop)
	noSecrets := func(data []byte) {
		t.Helper()
		for _, secret := range []string{private, psk, newPSK, newServer} {
			raw, _ := E.DecodeKey(secret)
			if bytes.Contains(data, []byte(secret)) || bytes.Contains(data, raw[:]) {
				t.Fatal("secret disclosed")
			}
		}
	}
	run := func(wantSuccess bool, body string, args ...string) []byte {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if body != "" {
			name := filepath.Join(root, "input.json")
			if err := os.WriteFile(name, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--file", name)
		}
		code := cli.Run(ctx, append([]string{"wireguard"}, args...), &stdout, &stderr, cli.Dependencies{Queries: control})
		noSecrets(stdout.Bytes())
		noSecrets(stderr.Bytes())
		if (code == 0) != wantSuccess {
			t.Fatal(args, code, stderr.String())
		}
		return stdout.Bytes()
	}
	peer := func(action, body, id string) []byte {
		t.Helper()
		args := []string{"peer", action, "--tag", "wg"}
		if id != "" {
			args = append(args, "--id", id)
		}
		return run(true, body, args...)
	}
	start(db)
	run(true, fmt.Sprintf(`{"managed":true,"tag":"wg","addresses":["10.66.0.1/32"],"private_key":%q,"peers":[]}`, private), "create")
	run(true, "", "start", "--tag", "wg")
	peer("add", fmt.Sprintf(`{"id":"phone","name":"iPhone","public_key":%q,"pre_shared_key":%q,"allowed_ips":["10.66.0.2/32"]}`, pub, psk), "")
	var initial wireguardendpoint.PeerStatus
	if err := json.Unmarshal(peer("get", "", "phone"), &initial); err != nil || initial.ID != "phone" || !initial.Enabled || initial.CreatedAt.IsZero() || !initial.HasPSK {
		t.Fatal("peer identity unavailable", err)
	}
	run(false, "", "peer", "remove", "--tag", "wg", "--id", "phone", "--revision", "1")
	run(false, `{"private_key":"do-not-echo"}`, "peer", "update", "--tag", "wg", "--id", "phone")
	peer("update", `{"allowed_ips":["10.66.0.3/32","fd66::3/128"],"policy":{"deny":["192.168.0.0/16"]}}`, "phone")
	peer("rotate", fmt.Sprintf(`{"public_key":%q,"pre_shared_key":%q}`, nextPub, newPSK), "phone")
	peer("disable", "", "phone")
	if got := string(peer("list", "", "")); !strings.Contains(got, "phone") {
		t.Fatal("peer was deleted")
	}
	for _, suffix := range []string{"/peers", "/peers/phone", "/peers/phone/status"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/v1/wireguard/endpoints/wg"+suffix, nil)
		res, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_, err = buf.ReadFrom(res.Body)
		_ = res.Body.Close()
		noSecrets(buf.Bytes())
		if err != nil || res.StatusCode != http.StatusOK || !strings.Contains(buf.String(), "phone") {
			t.Fatal("peer read", suffix, err, res.StatusCode)
		}
	}
	stop()
	for _, suffix := range []string{"", ".witness", "-wal"} {
		data, err := os.ReadFile(db + suffix)
		if suffix == "-wal" && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		noSecrets(data)
	}
	start(db)
	var disabled wireguardendpoint.PeerStatus
	if err := json.Unmarshal(peer("status", "", "phone"), &disabled); err != nil || disabled.Enabled || disabled.PublicKey != nextPub || disabled.ID != "phone" || disabled.Name != "iPhone" || !initial.CreatedAt.Equal(disabled.CreatedAt) || disabled.Policy == nil {
		t.Fatal("disabled peer did not survive restart", err)
	}
	peer("enable", "", "phone")
	stop()
	backup := filepath.Join(root, "recovered", "state.db")
	if err := os.Mkdir(filepath.Dir(backup), 0700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" {
		if _, err := sqlite.MaintenanceBackup(ctx, db, backup); err != nil {
			t.Fatal(err)
		}
	} else {
		// On development hosts, cover recovery of a stopped database and its
		// witness. The production snapshot command is Linux-only.
		for _, suffix := range []string{"", ".witness"} {
			data, err := os.ReadFile(db + suffix)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(backup+suffix, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	start(backup)
	restored, err := control.WireGuardEndpointStatus(ctx, "wg")
	if err != nil || restored.State != wireguardendpoint.Active || len(restored.Peers) != 1 || restored.Peers[0].ID != "phone" || !restored.Peers[0].Enabled || restored.Peers[0].AllowedIPs[0] != "10.66.0.3/32" {
		t.Fatal("backup restore failed", err)
	}
	records, err := store.ManagedWireGuardEndpoints(ctx)
	if err != nil || len(records) != 1 || E.EncodeKey(records[0].Config.PrivateKey.Reveal()) != private || E.EncodeKey(records[0].Config.Peers[0].PreSharedKey.Reveal()) != newPSK {
		t.Fatal("restored vault material mismatch")
	}
	rotation := fmt.Sprintf(`{"private_key":%q,"expected_revision":"%d"}`, newServer, restored.Revision)
	run(false, rotation, "rotate-server", "--tag", "wg")
	run(false, rotation, "rotate-server", "--tag", "wg", "--confirm-all-peers", "different")
	run(true, rotation, "rotate-server", "--tag", "wg", "--confirm-all-peers", "wg")
	run(false, rotation, "rotate-server", "--tag", "wg", "--confirm-all-peers", "wg")
	stop()
	start(backup)
	records, err = store.ManagedWireGuardEndpoints(ctx)
	if err != nil || len(records) != 1 || E.EncodeKey(records[0].Config.PrivateKey.Reveal()) != newServer || records[0].Config.Peers[0].PublicKey != nextPub {
		t.Fatal("server rotation lost state")
	}
	peer("remove", "", "phone")
	stop()
	start(backup)
	final, err := control.WireGuardEndpointStatus(ctx, "wg")
	if err != nil || final.State != wireguardendpoint.Created || final.UDPResources != 0 || len(final.Peers) != 0 {
		t.Fatal("removed peer resurrected")
	}

	// An empty node keeps its intent but binds only when a peer is enabled.
	rev := func() string {
		t.Helper()
		status, err := control.WireGuardEndpointStatus(ctx, "wg")
		if err != nil {
			t.Fatal(err)
		}
		return strconv.FormatInt(int64(status.Revision), 10)
	}
	old := rev()
	run(false, "", "delete", "--tag", "wg")
	run(false, "", "update", "--tag", "wg", "--mtu", "1390")
	run(false, "", "update", "--tag", "wg", "--revision", old)
	run(false, "", "delete", "--tag", "wg", "--revision", "0")
	run(false, "", "delete", "--tag", "wg", "--revision", old, "--revision", old)
	run(false, `{"mtu":1390}`, "update", "--tag", "wg", "--revision", old, "--mtu", "1390")
	run(false, `{"expected_revision":"1","mtu":1390}`, "update", "--tag", "wg", "--revision", old)
	for _, body := range []string{`{"addresses":[]}`, `{"mtu":1279}`, `{"listen_port":65536}`, `{"mtu":1400,"mtu":1420}`, `{"mtu":1380,"peers":[]}`, `{"mtu":1400,"private_key":"not-for-update"}`} {
		run(false, body, "update", "--tag", "wg", "--revision", old)
	}
	run(true, "", "update", "--tag", "wg", "--revision", old, "--mtu", "1390", "--listen-port", "0", "--address", "10.67.0.1/32", "--address", "fd67::1/128")
	run(false, "", "delete", "--tag", "wg", "--revision", old)
	run(false, `{"mtu":1380}`, "update", "--tag", "wg", "--revision", old)
	idle, err := control.WireGuardEndpointStatus(ctx, "wg")
	if err != nil || !idle.StartRequested || idle.Revision != final.Revision+1 || idle.UDPResources != 0 || idle.MTU != 1390 || len(idle.Addresses) != 2 {
		t.Fatal("empty endpoint update lost state", err)
	}
	peer("add", fmt.Sprintf(`{"id":"tablet","name":"Tablet","public_key":%q,"pre_shared_key":%q,"allowed_ips":["10.67.0.2/32"],"policy":{"deny_local":true}}`, pub, psk), "")
	active, err := control.WireGuardEndpointStatus(ctx, "wg")
	if err != nil || active.State != wireguardendpoint.Active || active.ListenPort == 0 {
		t.Fatal("empty endpoint did not resume", err)
	}
	run(true, fmt.Sprintf(`{"expected_revision":%q,"listen_port":%d,"mtu":1380}`, rev(), active.ListenPort), "update", "--tag", "wg")
	stop()
	start(backup)
	resumed, err := control.WireGuardEndpointStatus(ctx, "wg")
	if err != nil || resumed.State != wireguardendpoint.Active || !resumed.StartRequested || resumed.ListenPort != active.ListenPort || resumed.MTU != 1380 || resumed.UDPResources != 1 {
		t.Fatal("active endpoint failed to restore its updated settings", err)
	}
	run(true, "", "close", "--tag", "wg")
	run(true, `{"addresses":["10.67.0.3/32","fd67::3/128"]}`, "update", "--tag", "wg", "--revision", rev())
	stop()
	start(backup)
	stopped, err := control.WireGuardEndpointStatus(ctx, "wg")
	if err != nil || stopped.State != wireguardendpoint.Created || stopped.StartRequested || stopped.UDPResources != 0 || stopped.ListenPort != active.ListenPort || stopped.MTU != 1380 || len(stopped.Addresses) != 2 || stopped.Addresses[1] != "fd67::3/128" {
		t.Fatal("stopped node did not retain settings", err)
	}
	records, err = store.ManagedWireGuardEndpoints(ctx)
	if err != nil || len(records) != 1 || len(records[0].Config.Peers) != 1 || E.EncodeKey(records[0].Config.PrivateKey.Reveal()) != newServer {
		t.Fatal("endpoint update lost private key or peers")
	}
	tablet := records[0].Config.Peers[0]
	if tablet.ID != "tablet" || tablet.Name != "Tablet" || !tablet.CreatedAt.Equal(active.Peers[0].CreatedAt) || !tablet.IsEnabled() || tablet.PublicKey != pub || E.EncodeKey(tablet.PreSharedKey.Reveal()) != psk || tablet.Policy == nil || !tablet.Policy.DenyLocal {
		t.Fatal("endpoint update changed peer identity, policy or credentials")
	}
	run(true, "", "start", "--tag", "wg")
	last := rev()
	if got := run(true, "", "delete", "--tag", "wg", "--revision", last); !bytes.Contains(got, []byte(`"deleted":true`)) {
		t.Fatalf("missing deletion confirmation %s", got)
	}
	run(false, "", "status", "--tag", "wg")
	released, err := net.ListenPacket("udp", net.JoinHostPort("::", strconv.Itoa(active.ListenPort)))
	if err != nil {
		t.Fatal("deleted endpoint retained listener", err)
	}
	_ = released.Close()
	stop()
	start(backup)
	if rows, err := store.ManagedWireGuardEndpoints(ctx); err != nil || len(rows) != 0 {
		t.Fatal("deleted endpoint survived restart", err)
	}
	if list, err := control.WireGuardEndpoints(ctx); err != nil || len(list) != 0 {
		t.Fatal("deleted endpoint survived in registry", err)
	}
	run(true, fmt.Sprintf(`{"managed":true,"tag":"wg","addresses":["10.67.0.1/32"],"private_key":%q,"peers":[]}`, private), "create")
	run(false, "", "delete", "--tag", "wg", "--revision", "1")
	run(false, "", "delete", "--tag", "wg", "--revision", last)
	run(true, "", "delete", "--tag", "wg", "--revision", rev())
}
