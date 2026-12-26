package sqlite

import (
	"context"
	"database/sql"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
)

func (s *Store) BindingAllowed(ctx context.Context, binding access.Binding) bool {
	if s.integrityFailure() != nil {
		return false
	}
	var expires sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT a.expires_at FROM bindings b
		JOIN accounts a ON a.id=b.account_id
		JOIN inbounds i ON i.id=b.inbound_id
		JOIN credentials c ON c.id=b.credential_id AND c.account_id=b.account_id
		WHERE b.id=? AND b.inbound_id=? AND b.account_id=? AND b.credential_id=?
		AND b.enabled=1 AND i.enabled=1 AND a.enabled=1 AND a.status=? AND c.state='active' AND c.kind=?`,
		binding.ID, binding.InboundID, binding.AccountID, binding.CredentialID, access.Active, access.UsernamePassword).Scan(&expires)
	if err != nil {
		return false
	}
	if !expires.Valid {
		return true
	}
	deadline, err := time.Parse(time.RFC3339Nano, expires.String)
	return err == nil && time.Now().Before(deadline)
}

func (s *Store) Bindings(ctx context.Context, id identity.ID) ([]access.Binding, error) {
	if id.Validate() != nil {
		return nil, identity.Err(identity.Invalid, "invalid inbound ID")
	}
	rows, err := s.db.QueryContext(ctx, "SELECT id,account_id,inbound_id,credential_id,enabled,policy_override_id,revision,created_at,updated_at FROM bindings WHERE inbound_id=? ORDER BY id", id)
	if err != nil {
		return nil, storageError(err)
	}
	defer rows.Close()
	out := []access.Binding{}
	for rows.Next() {
		var b access.Binding
		var policy sql.NullString
		var created, updated string
		if err = rows.Scan(&b.ID, &b.AccountID, &b.InboundID, &b.CredentialID, &b.Enabled, &policy, &b.Revision, &created, &updated); err != nil {
			return nil, storageError(err)
		}
		if policy.Valid {
			v := identity.ID(policy.String)
			b.PolicyOverrideID = &v
		}
		b.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return nil, identity.Err(identity.Corrupt, "invalid binding timestamp")
		}
		b.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated)
		if err != nil || b.Validate() != nil {
			return nil, identity.Err(identity.Corrupt, "invalid binding")
		}
		out = append(out, b)
	}
	return out, storageError(rows.Err())
}
func (w *writer) SetBindingEnabled(id identity.ID, enabled bool, expected identity.Revision) error {
	stamp, err := w.bindingUpdateStamp(id, expected)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	return w.setBindingEnabled(id, enabled, stamp, updateTime(now, stamp))
}

func (w *writer) bindingUpdateStamp(id identity.ID, expected identity.Revision) (identity.Stamp, error) {
	if id.Validate() != nil {
		return identity.Stamp{}, identity.Err(identity.Invalid, "invalid binding ID")
	}
	var current identity.Revision
	var created, updated string
	if err := w.tx.QueryRowContext(w.ctx, "SELECT revision,created_at,updated_at FROM bindings WHERE id=?", id).Scan(&current, &created, &updated); err != nil {
		return identity.Stamp{}, storageError(err)
	}
	if current != expected {
		return identity.Stamp{}, identity.RevisionConflict(current)
	}
	return storedStamp(current, created, updated, "binding")
}

func (w *writer) setBindingEnabled(id identity.ID, enabled bool, stamp identity.Stamp, updated time.Time) error {
	next, err := stamp.Revision.Next()
	if err != nil {
		return err
	}
	return w.exec("UPDATE bindings SET enabled=?,revision=?,updated_at=? WHERE id=?", enabled, next, utc(updated), id)
}

// Bandwidth reads only standalone speed policies. Missing, mixed or zero-denial
// policies must never silently turn into unrestricted access.
func (s *Store) Bandwidth(ctx context.Context, id identity.ID) (ports.Bandwidth, error) {
	var up, down sql.NullInt64
	err := s.db.QueryRowContext(ctx, "SELECT upload_bps,download_bps FROM traffic_policies WHERE id=? AND quota_bytes IS NULL AND reset_policy IS NULL AND max_sessions IS NULL", id).Scan(&up, &down)
	if err != nil {
		return ports.Bandwidth{}, storageError(err)
	}
	if !up.Valid && !down.Valid || up.Valid && up.Int64 <= 0 || down.Valid && down.Int64 <= 0 {
		return ports.Bandwidth{}, identity.Err(identity.Corrupt, "invalid bandwidth policy")
	}
	return ports.Bandwidth{Upload: up.Int64, Download: down.Int64}, nil
}

func (w *writer) SetBindingPolicy(b access.Binding, policy *identity.ID, expected identity.Revision) error {
	if err := w.bindingUser(b, expected); err != nil {
		return err
	}
	stamp, err := w.bindingUpdateStamp(b.ID, expected)
	if err != nil {
		return err
	}
	next, err := expected.Next()
	if err != nil {
		return err
	}
	if err = w.exec("UPDATE bindings SET policy_override_id=?, revision=?, updated_at=? WHERE id=?", policy, next, utc(updateTime(time.Now(), stamp)), b.ID); err != nil {
		return err
	}
	return w.retireBindingPolicy(b)
}

func (w *writer) retireBindingPolicy(b access.Binding) error {
	id := b.PolicyOverrideID
	if id == nil {
		return nil
	}
	// Only tsudoku owns disposable binding-local speed policies. Preserve
	// other protocols' metadata policies and any shared references.
	return w.exec("DELETE FROM traffic_policies WHERE id=? AND EXISTS (SELECT 1 FROM inbounds WHERE id=? AND protocol='tsudoku') AND NOT EXISTS (SELECT 1 FROM bindings WHERE policy_override_id=?)", *id, b.InboundID, *id)
}
