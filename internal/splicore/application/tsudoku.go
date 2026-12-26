package application

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/domain/policy"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/tsudoku"
)

func (s *Service) addTSudokuBinding(ctx context.Context, repo ports.MultiBindingRepository, in access.Inbound, bs []access.Binding, req BindingRequest) (identity.Transaction, error) {
	var op identity.Transaction
	if req.User != nil || req.BindingID != "" || !identity.Label(req.AccountName, 128) || req.Credential == nil || req.Credential.Kind != access.PSK || len(bs) >= tsudoku.MaxUsers {
		return op, identity.Err(identity.Invalid, "invalid tsudoku user enrollment")
	}
	if req.ResourceRevision != in.Revision {
		return op, identity.RevisionConflict(in.Revision)
	}
	payload, err := access.DecodeRemotePayload(req.Credential.Kind, req.Credential.Value)
	if err != nil {
		return op, err
	}
	if err = validateTSudokuEnrollment(ctx, repo, in, bs, "", req.AccountName, payload); err != nil {
		return op, err
	}
	if len(req.Bandwidth) != 0 && !tsudoku.EnforcesBandwidth(in.Protocol, in.Settings.Data) {
		return op, identity.Err(identity.Invalid, "inbound does not enforce bandwidth")
	}
	limits, err := tsudoku.Bandwidth(req.Bandwidth)
	if err != nil {
		return op, err
	}
	user := ports.CreationUser{Policy: limits, Name: req.AccountName, Enabled: req.Enabled, AccountEnabled: true, Payload: payload}
	return s.enrollBinding(ctx, repo, in, tsudoku.Module{}, user, payload, req.Revision)
}

// Disabled bindings still own their UID. Validate the entire persisted set,
// not just the active projection, before adding or rotating a credential.
func validateTSudokuEnrollment(ctx context.Context, repo ports.MultiBindingRepository, in access.Inbound, bs []access.Binding, replace identity.ID, name string, payload access.Payload) error {
	secrets, ok := repo.(ports.ServerSecretRepository)
	if !ok {
		return identity.Err(identity.Unavailable, "server identity unavailable")
	}
	server, err := secrets.RevealInboundCredentials(ctx, in.ID)
	if err != nil {
		return err
	}
	if len(server) != 1 {
		return identity.Err(identity.Corrupt, "invalid tsudoku server identity")
	}
	all := []access.Payload{payload}
	for _, b := range bs {
		if name != "" {
			account, err := repo.Account(ctx, b.AccountID)
			if err != nil {
				return err
			}
			if account.Name == name {
				return identity.Err(identity.Invalid, "duplicate tsudoku account name")
			}
		}
		c, err := repo.RevealCredential(ctx, b.CredentialID)
		if err != nil {
			return err
		}
		if b.ID == replace {
			prior, ok := c.Payload.(access.PSKPayload)
			next, valid := payload.(access.PSKPayload)
			if !ok || !valid || prior.Key.Reveal() == next.Key.Reveal() {
				return identity.Err(identity.Invalid, "expected a new tsudoku credential")
			}
			continue
		}
		all = append(all, c.Payload)
	}
	return tsudoku.ValidateUsers(server[0].Payload, all)
}

// The caller holds the runtime lock from revision check through publication.
// Staging may fail. Publishing a verified snapshot needs no additional I/O.
func (s *Service) commitLiveBindings(ctx context.Context, repo ports.MultiBindingRepository, candidate ports.RuntimeIntent, write func(ports.Writer) error) (identity.Transaction, error) {
	id := candidate.Inbound.ID
	handle := s.runtime.handles[id]
	live, ok := handle.(ports.LiveBindings)
	if !ok {
		return identity.Transaction{}, identity.Err(identity.Unavailable, "live binding runtime unavailable")
	}
	finish, err := live.PrepareBindings(ctx, candidate)
	if err != nil {
		return identity.Transaction{}, err
	}
	op, err := commitRuntimeWrite(ctx, repo, candidate.Revision, write)
	finish(err == nil)
	var storageErr *identity.Error
	if errors.As(err, &storageErr) && storageErr.Code == identity.StorageIntegrityUnverified {
		// SQLite may already contain a revocation. Do not continue authorizing
		// the old identity when the acknowledgement witness is uncertain.
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = handle.Close(cleanup)
		delete(s.runtime.handles, id)
	}
	return op, err
}

// Policy changes use fresh policy identities. They cannot overwrite limits
// attached to another binding, even if a database contains shared policies.
func (s *Service) updateTSudokuBandwidth(ctx context.Context, repo ports.MultiBindingRepository, in access.Inbound, b access.Binding, req BindingRequest) (identity.Transaction, error) {
	var op identity.Transaction
	if len(req.Bandwidth) == 0 || req.Credential != nil || !tsudoku.EnforcesBandwidth(in.Protocol, in.Settings.Data) {
		return op, identity.Err(identity.Invalid, "invalid tsudoku bandwidth change")
	}
	limits, err := tsudoku.Bandwidth(req.Bandwidth)
	if err != nil {
		return op, err
	}
	candidate, err := s.projection(ctx, in, req.Revision)
	if err != nil {
		return op, err
	}
	var next *identity.ID
	var saved policy.TrafficPolicy
	if limits != nil {
		pid, err := identity.NewID()
		if err != nil {
			return op, err
		}
		next = &pid
		saved = policy.TrafficPolicy{ID: pid, UploadBps: limits.UploadBps, DownloadBps: limits.DownloadBps, Stamp: identity.NewStamp(time.Now())}
		setBandwidth(&candidate, saved)
	}
	if i := slices.IndexFunc(candidate.Bindings, func(entry access.Binding) bool { return entry.ID == b.ID }); i >= 0 {
		candidate.Bindings[i].PolicyOverrideID = next
	}
	return s.commitLiveBindings(ctx, repo, candidate, func(w ports.Writer) error {
		bw, ok := w.(ports.BindingPolicyWriter)
		if !ok {
			return identity.Err(identity.Unavailable, "binding policy writer unavailable")
		}
		if next != nil {
			if err := w.CreatePolicy(saved); err != nil {
				return err
			}
		}
		return bw.SetBindingPolicy(b, next, req.ResourceRevision)
	})
}
