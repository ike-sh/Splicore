package sqlite

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/jsonstrict"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
)

// Versioned, vault-encrypted records live in the existing witnessed metadata
// table. No schema rewrite or independent sidecar is needed on upgrade.
const wgPrefix = "wireguard.v1/"
const wgLimit = 4 << 20

type storedWireGuard struct {
	Config         json.RawMessage   `json:"config"`
	Revision       identity.Revision `json:"revision"`
	StartRequested bool              `json:"start_requested"`
}

func wgAAD(c ports.Cipher, node identity.ID, key string) []byte {
	return []byte("Splicore\x00" + string(node) + "\x00" + key + "\x00" + c.KeyID())
}
func validWireGuard(s E.ManagedState) bool {
	if !s.Config.Managed || s.Config.Validate() != nil || s.Revision < 1 {
		return false
	}
	for _, p := range s.Config.Peers {
		if p.ID == "" || p.CreatedAt.IsZero() || p.Enabled == nil {
			return false
		}
	}
	return true
}

// A new incarnation starts at its installation commit revision. Reusing a
// tag after deletion must never make an old endpoint revision valid again.
func (w *writer) CreateManagedWireGuard(s E.ManagedState) error {
	var base identity.Revision
	if err := w.tx.QueryRowContext(w.ctx, "SELECT committed_revision FROM settings WHERE singleton=1").Scan(&base); err != nil {
		return storageError(err)
	}
	if next, err := base.Next(); err != nil || next != s.Revision {
		return identity.Err(identity.Conflict, "invalid initial WireGuard revision")
	}
	return w.writeManagedWireGuard(s, true)
}

func (w *writer) SaveManagedWireGuard(s E.ManagedState) error {
	return w.writeManagedWireGuard(s, false)
}

// Authenticate the current record in the very transaction that will update
// or remove it. A recent global revision does not imply a recent peer view.
func (w *writer) checkWireGuardRevision(key string, expected identity.Revision) (identity.ID, error) {
	if w.options.Cipher == nil {
		return "", identity.Err(identity.Unavailable, "managed WireGuard requires a vault")
	}
	var node identity.ID
	if err := w.tx.QueryRowContext(w.ctx, "SELECT id FROM nodes").Scan(&node); err != nil {
		return "", storageError(err)
	}
	var value string
	err := w.tx.QueryRowContext(w.ctx, "SELECT value FROM metadata WHERE key=?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", identity.Err(identity.Conflict, "WireGuard endpoint missing")
	}
	if err != nil {
		return "", storageError(err)
	}
	current, err := openManagedWireGuard(w.options.Cipher, node, key, value)
	if err != nil {
		return "", err
	}
	if current.Revision != expected {
		return "", identity.RevisionConflict(current.Revision)
	}
	return node, nil
}

func (w *writer) DeleteManagedWireGuard(tag string, expected identity.Revision) error {
	key := wgPrefix + tag
	if _, err := w.checkWireGuardRevision(key, expected); err != nil {
		return err
	}
	return wireGuardWriteResult(w.tx.ExecContext(w.ctx, "DELETE FROM metadata WHERE key=?", key))
}

func (w *writer) writeManagedWireGuard(s E.ManagedState, create bool) error {
	c := w.options.Cipher
	if c == nil {
		return identity.Err(identity.Unavailable, "managed WireGuard requires a vault")
	}
	if !validWireGuard(s) {
		return identity.Err(identity.Invalid, "invalid managed WireGuard endpoint")
	}
	key := wgPrefix + s.Config.Tag
	var node identity.ID
	if create {
		if err := w.tx.QueryRowContext(w.ctx, "SELECT id FROM nodes").Scan(&node); err != nil {
			return storageError(err)
		}
	} else {
		var err error
		if node, err = w.checkWireGuardRevision(key, s.Revision-1); err != nil {
			return err
		}
	}
	raw, err := E.EncodeWireGuardInput(s.Config)
	if err != nil {
		return identity.Err(identity.Invalid, "invalid WireGuard configuration")
	}
	defer clear(raw)
	plain, err := json.Marshal(storedWireGuard{Config: raw, Revision: s.Revision, StartRequested: s.StartRequested})
	if err != nil || len(plain) > wgLimit {
		return identity.Err(identity.Invalid, "managed WireGuard document exceeds limit")
	}
	defer clear(plain)
	sealed, err := c.Seal(plain, wgAAD(c, node, key))
	if err != nil {
		return identity.Err(identity.Unavailable, "WireGuard vault write failed")
	}
	value := base64.StdEncoding.EncodeToString(sealed)
	if create {
		return wireGuardWriteResult(w.tx.ExecContext(w.ctx, "INSERT INTO metadata(key,value) VALUES(?,?)", key, value))
	}
	return wireGuardWriteResult(w.tx.ExecContext(w.ctx, "UPDATE metadata SET value=? WHERE key=?", value, key))
}

func wireGuardWriteResult(result sql.Result, err error) error {
	if err != nil {
		return storageError(err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return identity.Err(identity.Conflict, "WireGuard endpoint missing")
	}
	return nil
}

func (s *Store) ManagedWireGuardEndpoints(ctx context.Context) ([]E.ManagedState, error) {
	if err := s.integrityFailure(); err != nil {
		return nil, err
	}
	var node identity.ID
	if err := s.db.QueryRowContext(ctx, "SELECT id FROM nodes").Scan(&node); err != nil {
		return nil, storageError(err)
	}
	rows, err := s.db.QueryContext(ctx, "SELECT key,value FROM metadata WHERE key GLOB ? ORDER BY key LIMIT 65", wgPrefix+"*")
	if err != nil {
		return nil, storageError(err)
	}
	defer rows.Close()
	var result []E.ManagedState
	c := s.options.Cipher
	for rows.Next() {
		if c == nil {
			return nil, identity.Err(identity.Unavailable, "managed WireGuard requires the installation vault")
		}
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, storageError(err)
		}
		if len(result) >= 64 {
			return nil, identity.Err(identity.Corrupt, "too many managed WireGuard endpoints")
		}
		state, err := openManagedWireGuard(c, node, key, value)
		if err != nil {
			return nil, err
		}
		result = append(result, state)
	}
	return result, storageError(rows.Err())
}

func openManagedWireGuard(c ports.Cipher, node identity.ID, key, value string) (E.ManagedState, error) {
	bad := identity.Err(identity.Corrupt, "invalid encrypted WireGuard state")
	if len(value) > base64.StdEncoding.EncodedLen(wgLimit+128) {
		return E.ManagedState{}, bad
	}
	sealed, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		return E.ManagedState{}, bad
	}
	raw, err := c.Open(sealed, wgAAD(c, node, key))
	if err != nil {
		return E.ManagedState{}, bad
	}
	var envelope storedWireGuard
	err = jsonstrict.DecodeLimit(raw, &envelope, wgLimit)
	clear(raw)
	if err != nil {
		return E.ManagedState{}, bad
	}
	state := E.ManagedState{Revision: envelope.Revision, StartRequested: envelope.StartRequested}
	err = jsonstrict.DecodeLimit(envelope.Config, &state.Config, wgLimit)
	clear(envelope.Config)
	if err != nil || !validWireGuard(state) || state.Config.Tag != strings.TrimPrefix(key, wgPrefix) {
		return E.ManagedState{}, bad
	}
	return state, nil
}
