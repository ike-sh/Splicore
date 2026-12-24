package application

import (
	"context"
	"errors"
	"slices"

	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/wireguardendpoint"
)

type WireGuardPeerCommands interface {
	ChangeWireGuardPeer(context.Context, string, string, string, E.PeerChange) (wireguardendpoint.Status, error)
}

type WireGuardLifecycleCommands interface {
	UpdateWireGuardEndpoint(context.Context, string, E.EndpointUpdate) (wireguardendpoint.Status, error)
	DeleteWireGuardEndpoint(context.Context, string, E.EndpointDelete) error
}

func (s *Service) writeWireGuard(ctx context.Context, revision identity.Revision, write func(ports.WireGuardWriter) error) error {
	requestID, err := identity.NewID()
	if err != nil {
		return err
	}
	_, err = s.repo.Transact(ctx, revision, identity.Actor{Principal: "wireguard", RequestID: requestID}, func(base ports.Writer) error {
		writer, ok := base.(ports.WireGuardWriter)
		if !ok {
			return identity.Err(identity.NotImplemented, "managed WireGuard persistence unavailable")
		}
		return write(writer)
	})
	return err
}

func (s *Service) createManagedWireGuard(ctx context.Context, e *wireguardendpoint.Endpoint) error {
	current, err := s.repo.State(ctx)
	if err != nil {
		return err
	}
	first, err := current.Revision.Next()
	if err != nil {
		return err
	}
	if err = e.RestoreRevision(first); err != nil {
		return err
	}
	state := e.ManagedState()
	return s.writeWireGuard(ctx, current.Revision, func(w ports.WireGuardWriter) error {
		return w.CreateManagedWireGuard(state)
	})
}

func (s *Service) persistWireGuard(ctx context.Context) wireguardendpoint.CommitPeer {
	return func(state E.ManagedState) error {
		current, err := s.repo.State(ctx)
		if err != nil {
			return err
		}
		return s.writeWireGuard(ctx, current.Revision, func(w ports.WireGuardWriter) error {
			return w.SaveManagedWireGuard(state)
		})
	}
}

func (s *Service) UpdateWireGuardEndpoint(ctx context.Context, tag string, change E.EndpointUpdate) (wireguardendpoint.Status, error) {
	s.endpointOperation.Lock()
	defer s.endpointOperation.Unlock()
	e, err := s.wireGuardEndpoint(tag)
	if err != nil {
		return wireguardendpoint.Status{}, err
	}
	if err = e.UpdateManaged(ctx, change, s.persistWireGuard(ctx)); err != nil {
		return wireguardendpoint.Status{}, err
	}
	return e.Status(), nil
}

func (s *Service) DeleteWireGuardEndpoint(ctx context.Context, tag string, req E.EndpointDelete) error {
	s.endpointOperation.Lock()
	defer s.endpointOperation.Unlock()
	e, err := s.wireGuardEndpoint(tag)
	if err != nil {
		return err
	}
	// Serialize client preparation through unregistration. A borrowed outbound
	// must not be published between the reference check and removal.
	if s.client != nil {
		s.client.mu.Lock()
		defer s.client.mu.Unlock()
	}
	err = e.DeleteManaged(ctx, req, func() error {
		repo, ok := s.repo.(ports.ClientRepository)
		if !ok {
			return identity.Err(identity.NotImplemented, "client reference lookup unavailable")
		}
		state, err := repo.ClientState(ctx)
		if err != nil {
			return err
		}
		for _, o := range state.Outbounds {
			if o.EndpointTag == tag {
				return identity.Err(identity.EndpointInUse, "WireGuard endpoint referenced by an outbound")
			}
		}
		for _, in := range state.LocalInbounds {
			if in.EndpointTag == tag {
				return identity.Err(identity.EndpointInUse, "WireGuard endpoint referenced by a local inbound")
			}
		}
		for _, rule := range state.Network.Route.Rules {
			if slices.Contains(rule.Match.EndpointTags, tag) {
				return identity.Err(identity.EndpointInUse, "WireGuard endpoint referenced by a route rule")
			}
		}
		return s.writeWireGuard(ctx, state.Revision, func(w ports.WireGuardWriter) error {
			return w.DeleteManagedWireGuard(tag, req.ExpectedRevision)
		})
	})
	if err != nil {
		return err
	}
	s.endpointMu.Lock()
	delete(s.endpoints, tag)
	s.endpointMu.Unlock()
	return e.Close()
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
	// A stale restore snapshot must never re-register a deleted tag.
	s.endpointOperation.Lock()
	defer s.endpointOperation.Unlock()
	states, err := repo.ManagedWireGuardEndpoints(ctx)
	if err != nil {
		return nil, err
	}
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
