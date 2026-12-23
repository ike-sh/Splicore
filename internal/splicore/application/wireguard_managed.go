package application

import (
	"context"
	"errors"

	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/wireguardendpoint"
)

type WireGuardPeerCommands interface {
	ChangeWireGuardPeer(context.Context, string, string, string, E.PeerChange) (wireguardendpoint.Status, error)
}

func (s *Service) persistWireGuard(ctx context.Context) wireguardendpoint.CommitPeer {
	return func(state E.ManagedState) error {
		current, err := s.repo.State(ctx)
		if err != nil {
			return err
		}
		requestID, err := identity.NewID()
		if err != nil {
			return err
		}
		_, err = s.repo.Transact(ctx, current.Revision, identity.Actor{Principal: "wireguard", RequestID: requestID}, func(base ports.Writer) error {
			writer, ok := base.(ports.WireGuardWriter)
			if !ok {
				return identity.Err(identity.NotImplemented, "managed WireGuard persistence unavailable")
			}
			return writer.SaveManagedWireGuard(state)
		})
		return err
	}
}

func (s *Service) ChangeWireGuardPeer(ctx context.Context, tag, action, id string, change E.PeerChange) (wireguardendpoint.Status, error) {
	s.endpointOperation.Lock()
	defer s.endpointOperation.Unlock()
	endpoint, err := s.wireGuardEndpoint(tag)
	if err != nil {
		return wireguardendpoint.Status{}, err
	}
	if _, err = endpoint.ChangePeer(ctx, action, id, change, s.persistWireGuard(ctx)); err != nil {
		var typed *identity.Error
		if errors.As(err, &typed) {
			return wireguardendpoint.Status{}, typed
		}
		return wireguardendpoint.Status{}, identity.Err(identity.Unavailable, "WireGuard peer change failed")
	}
	return endpoint.Status(), nil
}

// Register before client runtime preparation so borrowed outbound references
// resolve. Start only after Core DNS and client policy are available.
func (s *Service) RestoreManagedWireGuard(ctx context.Context) ([]string, error) {
	repo, ok := s.repo.(ports.WireGuardRepository)
	if !ok {
		return nil, identity.Err(identity.NotImplemented, "managed WireGuard persistence unavailable")
	}
	states, err := repo.ManagedWireGuardEndpoints(ctx)
	if err != nil {
		return nil, err
	}
	s.endpointOperation.Lock()
	defer s.endpointOperation.Unlock()
	var start []string
	staged := make(map[string]*wireguardendpoint.Endpoint)
	defer func() {
		for _, e := range staged {
			_ = e.Close()
		}
	}()
	for _, state := range states {
		tag := state.Config.Tag
		e, err := s.newWireGuardEndpoint(state.Config)
		if err != nil {
			return nil, err
		}
		if staged[tag] != nil || e.RestoreRevision(state.Revision) != nil {
			_ = e.Close()
			return nil, identity.Err(identity.Corrupt, "invalid managed WireGuard identity")
		}
		staged[tag] = e
		if state.StartRequested {
			start = append(start, tag)
		}
	}
	s.endpointMu.Lock()
	defer s.endpointMu.Unlock()
	if s.endpointsClosed || len(s.endpoints)+len(staged) > 64 {
		return nil, identity.Err(identity.Conflict, "WireGuard registry unavailable")
	}
	for tag := range staged {
		if s.endpoints[tag] != nil {
			return nil, identity.Err(identity.Conflict, "duplicate managed and bootstrap WireGuard endpoint")
		}
	}
	if s.endpoints == nil {
		s.endpoints = make(map[string]*wireguardendpoint.Endpoint)
	}
	for tag, e := range staged {
		s.endpoints[tag] = e
	}
	staged = nil
	return start, nil
}

func (s *Service) StartRestoredWireGuard(ctx context.Context, tags []string) error {
	s.endpointOperation.Lock()
	defer s.endpointOperation.Unlock()
	for _, tag := range tags {
		e, err := s.wireGuardEndpoint(tag)
		if err != nil {
			return err
		}
		if err = e.Start(ctx); err != nil {
			return wireGuardStartError(err, "managed WireGuard restore failed")
		}
	}
	return nil
}

type WireGuardServerRotation interface {
	RotateWireGuardServerKey(context.Context, string, E.ServerRotation) (wireguardendpoint.Status, error)
}

func (s *Service) RotateWireGuardServerKey(ctx context.Context, tag string, req E.ServerRotation) (wireguardendpoint.Status, error) {
	s.endpointOperation.Lock()
	defer s.endpointOperation.Unlock()
	e, err := s.wireGuardEndpoint(tag)
	if err != nil {
		return wireguardendpoint.Status{}, err
	}
	if err = e.RotateServerKey(ctx, req, s.persistWireGuard(ctx)); err != nil {
		return wireguardendpoint.Status{}, err
	}
	return e.Status(), nil
}
