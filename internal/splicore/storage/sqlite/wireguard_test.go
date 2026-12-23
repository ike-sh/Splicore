package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/secretvault"
)

func TestManagedWireGuardVaultAndWitness(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "private", "state.db")
	open := func(c ports.Cipher) *Store {
		t.Helper()
		s, err := Open(ctx, path, Options{Cipher: c})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	private, err := E.ParseSecret(E.EncodeKey([32]byte{1, 3, 7}))
	if err != nil {
		t.Fatal(err)
	}
	state := E.ManagedState{Config: E.WireGuard{Tag: "wg", Managed: true, PrivateKey: private, Addresses: []string{"10.3.1.4/32"}, Peers: []E.WireGuardPeer{}}, Revision: 1}
	old := open(nil)
	if rows, err := old.ManagedWireGuardEndpoints(ctx); err != nil || len(rows) != 0 {
		t.Fatal("legacy empty configuration", err)
	}
	save := func(s *Store, inject error) error {
		t.Helper()
		_, err := s.Transact(ctx, 0, actor(t), func(w ports.Writer) error {
			if err := w.(ports.WireGuardWriter).SaveManagedWireGuard(state); err != nil {
				return err
			}
			return inject
		})
		return err
	}
	if save(old, nil) == nil {
		t.Fatal("accepted missing vault")
	}
	if err = old.Close(); err != nil {
		t.Fatal(err)
	}
	vault, err := secretvault.New("active", bytes.Repeat([]byte{17}, 32))
	if err != nil {
		t.Fatal(err)
	}
	store := open(vault)
	if save(store, errors.New("abort")) == nil {
		t.Fatal("failed transaction committed")
	}
	if rows, err := store.ManagedWireGuardEndpoints(ctx); err != nil || len(rows) != 0 {
		t.Fatal("aborted record persisted", err)
	}
	if err = save(store, nil); err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	wrong, err := secretvault.New("active", bytes.Repeat([]byte{18}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []ports.Cipher{nil, wrong} {
		s := open(c)
		if rows, err := s.ManagedWireGuardEndpoints(ctx); err == nil || len(rows) != 0 {
			t.Fatal("missing or wrong vault opened record")
		}
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	s := open(vault)
	if rows, err := s.ManagedWireGuardEndpoints(ctx); err != nil || len(rows) != 1 || rows[0].Config.PrivateKey != private {
		t.Fatal("record did not survive reopen", err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "DELETE FROM metadata WHERE key=?", wgPrefix+"wg"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(context.Background(), path, Options{Cipher: vault})
	if err == nil {
		_ = s.Close()
		t.Fatal("commit witness missed deleted peer configuration")
	}
	var typed *identity.Error
	if !errors.As(err, &typed) || typed.Code != identity.StorageIntegrityUnverified {
		t.Fatal("expected integrity rejection", err)
	}
}
