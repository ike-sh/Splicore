package wireguardendpoint

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"

	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
)

func (e *Endpoint) checkManagedRevision(ctx context.Context, expected identity.Revision) error {
	if e.managed == nil || expected < 1 {
		return identity.Err(identity.Invalid, "managed WireGuard endpoint and revision required")
	}
	if e.ctx.Err() != nil || e.state != Active && e.state != Created {
		return identity.Err(identity.Unavailable, "WireGuard endpoint unavailable")
	}
	if expected != e.revision {
		return identity.RevisionConflict(e.revision)
	}
	return ctx.Err()
}

// DeleteManaged withdraws admission only after the witnessed delete. The
// registry owner then drops the tag and joins Close outside the operation lock.
func (e *Endpoint) DeleteManaged(ctx context.Context, req E.EndpointDelete, remove func() error) error {
	e.operation.Lock()
	defer e.operation.Unlock()
	if err := e.checkManagedRevision(ctx, req.ExpectedRevision); err != nil {
		return err
	}
	if remove == nil {
		return identity.Err(identity.Unavailable, "WireGuard persistence unavailable")
	}
	if err := e.checkCommit(remove()); err != nil {
		return err
	}
	e.managed.admitted.Store(false)
	e.wantActive = false
	e.cancel()
	return nil
}

func closeLinks(links map[string]*peerLink) {
	for _, l := range links {
		_ = l.close()
	}
}

func (e *Endpoint) prepareLinks(addresses []netip.Addr, mtu int) (map[string]*peerLink, error) {
	staged := make(map[string]*peerLink, len(e.resolved))
	for id, peer := range e.resolved {
		l, err := e.prepareLinkFor(peer, addresses, mtu)
		if err != nil {
			closeLinks(staged)
			return nil, err
		}
		staged[id] = l
	}
	return staged, nil
}

// UpdateManaged retains the device, keys and peer identities. Stage all
// fallible resources before persistence. Port-only edits keep the IP stacks.
func (e *Endpoint) UpdateManaged(ctx context.Context, change E.EndpointUpdate, commit CommitPeer) error {
	e.operation.Lock()
	defer e.operation.Unlock()
	if err := e.checkManagedRevision(ctx, change.ExpectedRevision); err != nil {
		return err
	}
	next, err := e.config.ApplyUpdate(change)
	if err != nil {
		return err
	}
	if next.MTU == e.config.MTU && next.ListenPort == e.config.ListenPort && slices.Equal(next.Addresses, e.config.Addresses) {
		return nil
	}
	revision, err := e.revision.Next()
	if err != nil {
		return err
	}
	addresses := tunnelAddresses(next)
	var port uint16
	var staged map[string]*peerLink
	if e.state == Active {
		if next.ListenPort != e.config.ListenPort {
			port, err = e.bind.reserve(uint16(next.ListenPort))
			if errors.Is(err, syscall.EADDRINUSE) {
				return identity.Err(identity.PortConflict, "WireGuard listen port in use")
			}
			if err != nil {
				return identity.Err(identity.Unavailable, "WireGuard bind unavailable")
			}
			defer e.bind.releaseReservation()
		}
		if next.InnerMTU() != e.config.InnerMTU() || !slices.Equal(addresses, e.addresses) {
			staged, err = e.prepareLinks(addresses, next.InnerMTU())
			if err != nil {
				return identity.Err(identity.Unavailable, "WireGuard IP stack unavailable")
			}
			defer func() { closeLinks(staged) }()
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if e.ctx.Err() != nil || commit == nil {
		return identity.Err(identity.Unavailable, "WireGuard endpoint unavailable")
	}
	if err = e.checkCommit(commit(ManagedState{Config: next.Clone(), Revision: revision, StartRequested: e.wantActive})); err != nil {
		return err
	}
	e.revision = revision
	e.config.ListenPort, e.config.MTU, e.config.Addresses = next.ListenPort, next.MTU, next.Addresses
	e.addresses = addresses
	if staged != nil {
		e.managed.admitted.Store(false)
	}
	if port != 0 {
		// Open consumes the exact reservation. If the device itself fails
		// after commit, never continue forwarding with the old settings.
		if e.device.IpcSet(fmt.Sprintf("listen_port=%d\n", port)) != nil {
			e.managed.admitted.Store(false)
			e.cancel()
			return identity.Err(identity.Unavailable, "WireGuard settings committed but activation failed")
		}
	}
	if staged != nil {
		closeLinks(e.managed.table.Load().links)
		e.tun.updateMTU(next.InnerMTU())
		e.managed.publish(staged, next.Peers)
		staged = nil
		e.managed.admitted.Store(true)
	}
	return nil
}
