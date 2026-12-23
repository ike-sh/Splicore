//go:build with_gvisor

package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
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
}
