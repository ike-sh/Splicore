//go:build with_quic && with_utls

package application_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/api"
	"github.com/ike-sh/Splicore/internal/splicore/application"
	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/address"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/tsudoku"
	"github.com/ike-sh/Splicore/internal/splicore/registry"
	"github.com/ike-sh/Splicore/internal/splicore/transport"
	"github.com/ike-sh/Splicore/protocol/tsudoku/mux"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

type tsBindingRepo struct {
	ports.MultiBindingRepository
	ports.ServerSecretRepository
	ports.BandwidthRepository
	abort, uncertain, staged atomic.Bool
}

func (r *tsBindingRepo) CommitOperation(ctx context.Context, op identity.Transaction, write func(ports.Writer) error) error {
	err := r.MultiBindingRepository.CommitOperation(ctx, op, func(w ports.Writer) error {
		if err := write(w); err != nil {
			return err
		}
		if r.abort.Swap(false) {
			r.staged.Store(true)
			return errors.New("synthetic user write failure")
		}
		return nil
	})
	if err == nil && r.uncertain.Swap(false) {
		return identity.Err(identity.StorageIntegrityUnverified, "synthetic uncertain acknowledgement")
	}
	return err
}

func TestTSudokuBindingTransactions(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "state", "state.db")
	var repo *tsBindingRepo
	wrap := func(r ports.MultiBindingRepository) ports.Repository {
		repo = &tsBindingRepo{MultiBindingRepository: r, ServerSecretRepository: r.(ports.ServerSecretRepository), BandwidthRepository: r.(ports.BandwidthRepository)}
		return repo
	}
	s, store := setupProtocols(t, path, wrap, registry.NativeCore)
	defer func() {
		if s != nil {
			stop(t, s, store)
		}
	}()
	reload := func() { stop(t, s, store); s = nil; s, store = setupProtocols(t, path, wrap, registry.NativeCore) }
	sk, pub := session.GenerateKey()
	key := func() (string, string) { k, _ := session.GenerateKey(); c, _ := session.Credential(k); return k, c }
	a, ca := key()
	b, cb := key()
	replacement, cr := key()
	ep := access.Endpoint{Host: "127.0.0.1", Port: freePort(t)}
	doc, _ := json.Marshal(map[string]any{"schema": 1, "name": "live", "listener": ep, "display_endpoint": ep, "private_key": sk, "settings": map[string]any{"udp": "off"}, "users": []any{map[string]any{"account_name": "a", "key": ca, "bandwidth": []float64{5, 1.5}}}})
	plan, err := s.PlanCreation(ctx, "tsudoku", doc)
	if err != nil {
		t.Fatal(err)
	}
	created, err := s.ApplyCreation(ctx, "tsudoku", application.ApplyRequest{Document: doc, Digest: plan.Digest, Revision: plan.Revision})
	if err != nil {
		t.Fatal(err)
	}
	if !plan.PolicyEnforced || !created.Bindings[0].PolicyEnforced {
		t.Fatal("configured policy reported as metadata")
	}
	id := created.InboundID
	addr := net.JoinHostPort(ep.Host, fmt.Sprint(ep.Port))
	target, _ := address.MarshalSOCKS(echoTarget(t, "127.0.0.1"))
	dial := func(k string) net.Conn {
		t.Helper()
		raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		cli, err := session.NewClient(pub, k, 0)
		if err != nil {
			t.Fatal(err)
		}
		c, err := cli.Handshake(raw)
		if err != nil {
			t.Fatal(err)
		}
		m := mux.Client(c)
		t.Cleanup(func() { m.Close() })
		stream, err := m.Open(mux.KindStream, target)
		if err != nil {
			t.Fatal(err)
		}
		return stream
	}
	check := func(c net.Conn, allow bool) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		_, err := c.Write([]byte("x"))
		var buf [1]byte
		if err == nil {
			_, err = io.ReadFull(c, buf[:])
		}
		var timeout net.Error
		if (err == nil) != allow || allow && buf[0] != 'x' || errors.As(err, &timeout) && timeout.Timeout() {
			t.Fatalf("expected allowed=%t, got %v", allow, err)
		}
	}
	view := func() application.InboundView {
		t.Helper()
		v, err := s.Inbound(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	revision := func() identity.Revision {
		t.Helper()
		v, err := store.State(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v.Revision
	}
	request := func(name, cred string) application.BindingRequest {
		return application.BindingRequest{Action: "add", AccountName: name, Credential: &application.CredentialInput{Kind: access.PSK, Value: cred}, Enabled: true, Revision: revision(), ResourceRevision: view().Inbound.Revision}
	}
	change := func(bid identity.ID, action string, enabled bool, credential string) error {
		t.Helper()
		req := application.BindingRequest{BindingID: bid, Action: action, Enabled: enabled, Revision: revision()}
		for _, v := range view().Bindings {
			if v.BindingID == bid {
				req.ResourceRevision = v.Revision
			}
		}
		if credential != "" {
			req.Credential = &application.CredentialInput{Kind: access.PSK, Value: credential}
		}
		_, err := s.SetBinding(ctx, id, req)
		return err
	}
	first := dial(a)
	check(first, true)
	add := request("b", cb)
	add.Bandwidth = json.RawMessage("[0,0.5]")
	repo.abort.Store(true)
	if _, err = s.SetBinding(ctx, id, add); err == nil || !repo.staged.Load() || len(view().Bindings) != 1 {
		t.Fatal("staged enrollment survived rollback")
	}
	check(first, true)
	check(dial(b), false)
	func() {
		srv := httptest.NewServer(api.Handler(s))
		defer srv.Close()
		control := transport.TestClient(srv.Client(), srv.URL)
		defer control.Close()
		done := make(chan error, 2)
		for range 2 {
			go func() { _, e := control.SetBinding(ctx, id, add); done <- e }()
		}
		e1, e2 := <-done, <-done
		if (e1 == nil) == (e2 == nil) || len(view().Bindings) != 2 {
			t.Fatal("concurrent enrollment", e1, e2)
		}
	}()
	var bid identity.ID
	aid := created.Bindings[0].BindingID
	for _, binding := range view().Bindings {
		if binding.BindingID != aid {
			bid = binding.BindingID
		}
	}
	checkLimits := func() {
		t.Helper()
		for _, binding := range view().Bindings {
			expected := [2]float64{5, 1.5}
			if binding.BindingID == bid {
				expected = [2]float64{0, 0.5}
			}
			if !binding.PolicyEnforced || binding.Bandwidth == nil || *binding.Bandwidth != expected {
				t.Fatal("missing or altered per-user bandwidth", binding.BindingID)
			}
		}
	}
	checkLimits()
	updateLimit := func(raw string) error {
		t.Helper()
		for _, v := range view().Bindings {
			if v.BindingID == bid {
				_, e := s.SetBinding(ctx, id, application.BindingRequest{Action: "bandwidth", BindingID: bid, ResourceRevision: v.Revision, Revision: revision(), Bandwidth: json.RawMessage(raw)})
				return e
			}
		}
		return errors.New("missing user")
	}
	second := dial(b)
	check(second, true)
	repo.abort.Store(true)
	if updateLimit("[1,2]") == nil {
		t.Fatal("aborted limit committed")
	}
	checkLimits()
	check(second, true)
	if err = updateLimit("[0,0]"); err != nil {
		t.Fatal(err)
	}
	check(second, false)
	check(first, true)
	for _, binding := range view().Bindings {
		if binding.BindingID == bid && (binding.PolicyEnforced || binding.Bandwidth != nil || binding.PolicyID != nil) {
			t.Fatal("unlimited policy retained")
		}
	}
	if err = updateLimit("[0,0.5]"); err != nil {
		t.Fatal(err)
	}
	checkLimits()
	second = dial(b)
	check(second, true)
	repo.abort.Store(true)
	if err = change(bid, "rotate", false, cr); err == nil {
		t.Fatal("failed rotation published")
	}
	check(second, true)
	check(dial(replacement), false)
	if err = change(bid, "", false, ""); err != nil {
		t.Fatal(err)
	}
	check(second, false)
	check(first, true)
	for _, bad := range []application.BindingRequest{request("other", cb), request("b", cr), request("wrong", b)} {
		if _, err = s.SetBinding(ctx, id, bad); err == nil {
			t.Fatal("duplicate or private credential accepted")
		}
	}
	if change(aid, "rotate", false, cb) == nil || change(bid, "rotate", false, ca) == nil || change(bid, "rotate", false, cb) == nil {
		t.Fatal("credential conflict or unchanged rotation accepted")
	}
	if err = change(bid, "rotate", false, cr); err != nil {
		t.Fatal(err)
	}
	check(dial(replacement), false)
	if err = change(bid, "", true, ""); err != nil {
		t.Fatal(err)
	}
	check(dial(b), false)
	check(dial(replacement), true)
	check(first, true)
	reload()
	checkLimits()
	check(dial(replacement), true)
	if err = change(aid, "delete", false, ""); err != nil {
		t.Fatal(err)
	}
	if err = change(bid, "delete", false, ""); err != nil {
		t.Fatal(err)
	}
	reload()
	if v := view(); len(v.Bindings) != 0 || v.Health != "healthy" {
		t.Fatal("empty inbound recovery")
	}
	check(dial(a), false)
	if _, err = s.SetBinding(ctx, id, request("readded", ca)); err != nil {
		t.Fatal(err)
	}
	active := dial(a)
	check(active, true)
	repo.uncertain.Store(true)
	err = change(view().Bindings[0].BindingID, "", false, "")
	var de *identity.Error
	if !errors.As(err, &de) || de.Code != identity.StorageIntegrityUnverified || view().Health != "stopped" {
		t.Fatal("uncertain commit did not stop admission", err)
	}
	check(active, false)
	reload()
	check(dial(a), false)
}

func TestTSudokuUserCapacity(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "state", "state.db")
	s, store := setupProtocols(t, path, nil, registry.NativeCore)
	defer func() {
		if s != nil {
			stop(t, s, store)
		}
	}()
	sk, _ := session.GenerateKey()
	ep := access.Endpoint{Host: "127.0.0.1", Port: freePort(t)}
	var users []map[string]string
	for i := range tsudoku.MaxUsers + 1 {
		k, _ := session.GenerateKey()
		cred, _ := session.Credential(k)
		users = append(users, map[string]string{"account_name": fmt.Sprintf("client-%d", i), "key": cred})
	}
	document := func(n int) []byte {
		b, _ := json.Marshal(map[string]any{"schema": 1, "name": "capacity", "listener": ep, "display_endpoint": ep, "private_key": sk, "settings": map[string]any{"udp": "off"}, "users": users[:n]})
		return b
	}
	if s.ValidateCreation(ctx, "tsudoku", document(tsudoku.MaxUsers+1)) == nil {
		t.Fatal("unbounded user creation")
	}
	data := document(tsudoku.MaxUsers)
	p, err := s.PlanCreation(ctx, "tsudoku", data)
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.ApplyCreation(ctx, "tsudoku", application.ApplyRequest{Document: data, Digest: p.Digest, Revision: p.Revision})
	if err != nil {
		t.Fatal(err)
	}
	stop(t, s, store)
	s = nil
	s, store = setupProtocols(t, path, nil, registry.NativeCore)
	v, err := s.Inbound(ctx, result.InboundID)
	if err != nil || len(v.Bindings) != tsudoku.MaxUsers || v.Health != "healthy" {
		t.Fatal("capacity recovery", err)
	}
	state, err := store.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	extra := users[tsudoku.MaxUsers]
	if _, err = s.SetBinding(ctx, result.InboundID, application.BindingRequest{Action: "add", AccountName: extra["account_name"], Credential: &application.CredentialInput{Kind: access.PSK, Value: extra["key"]}, Enabled: true, Revision: state.Revision, ResourceRevision: v.Inbound.Revision}); err == nil {
		t.Fatal("enrollment exceeded user bound")
	}
}
