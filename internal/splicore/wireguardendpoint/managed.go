package wireguardendpoint

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"time"

	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
)

func writePeer(b *strings.Builder, p E.WireGuardPeer) {
	key, _ := E.DecodeKey(p.PublicKey)
	fmt.Fprintf(b, "public_key=%s\nreplace_allowed_ips=true\n", hex.EncodeToString(key[:]))
	if p.PreSharedKey.Present() {
		psk := p.PreSharedKey.Reveal()
		fmt.Fprintf(b, "preshared_key=%s\n", hex.EncodeToString(psk[:]))
	}
	if p.Endpoint != "" {
		fmt.Fprintf(b, "endpoint=%s\n", p.Endpoint)
	}
	fmt.Fprintf(b, "persistent_keepalive_interval=%d\n", p.PersistentKeepaliveInterval)
	for _, ip := range p.AllowedIPs {
		fmt.Fprintf(b, "allowed_ip=%s\n", netip.MustParsePrefix(ip).Masked())
	}
}

// Replacing just the affected key also retires its negotiated keypairs. A PSK
// update alone would leave an old transport session usable until rekey.
func (e *Endpoint) swapDevicePeer(old, next *E.WireGuardPeer) error {
	var b strings.Builder
	if old != nil {
		key, _ := E.DecodeKey(old.PublicKey)
		fmt.Fprintf(&b, "public_key=%s\nremove=true\n", hex.EncodeToString(key[:]))
	}
	if next != nil {
		writePeer(&b, *next)
	}
	if b.Len() != 0 && e.device.IpcSet(b.String()) != nil {
		return identity.Err(identity.Unavailable, "WireGuard peer configuration rejected")
	}
	return nil
}

func (e *Endpoint) resolvePeer(ctx context.Context, peer E.WireGuardPeer) (E.WireGuardPeer, error) {
	if peer.Endpoint == "" {
		return peer, nil
	}
	host, port, err := E.SplitEndpoint(peer.Endpoint)
	if err != nil {
		return peer, err
	}
	ips, err := e.resolveWith(ctx, host, e.options.LookupEndpoint)
	if err != nil {
		return peer, err
	}
	peer.Endpoint = netip.AddrPortFrom(ips[0], port).String()
	return peer, nil
}

type ManagedState = E.ManagedState
type CommitPeer func(ManagedState) error

func (e *Endpoint) ManagedState() ManagedState {
	e.operation.Lock()
	defer e.operation.Unlock()
	return ManagedState{Config: e.config.Clone(), Revision: e.revision, StartRequested: e.wantActive}
}

func (e *Endpoint) RestoreRevision(revision identity.Revision) error {
	e.operation.Lock()
	defer e.operation.Unlock()
	if e.managed == nil || e.state != Created || e.wantActive || revision < 1 || e.revision != 1 {
		return E.ErrInvalid
	}
	e.revision = revision
	return nil
}

// A failed witness publication may follow a successful SQLite commit.
// There is no safe generation to resume until the installation is reconciled.
func (e *Endpoint) checkCommit(err error) error {
	var typed *identity.Error
	if errors.As(err, &typed) && typed.Code == identity.StorageIntegrityUnverified {
		e.managed.admitted.Store(false)
		e.cancel()
	}
	return err
}

func (e *Endpoint) resetManaged() error {
	var err error
	if e.backend != nil {
		err = e.backend.Close()
	}
	e.backend = nil
	e.backendStatus = BackendStatus{Requested: e.config.RequestedBackend()}
	e.state = Created
	return err
}

// ChangePeer serializes runtime publication and persistence. Readers see either
// the old or the committed table. The affected address is quarantined while
// the device is changing and no new generation is admitted before commit.
func (e *Endpoint) ChangePeer(ctx context.Context, action, id string, change E.PeerChange, commit CommitPeer) (string, error) {
	e.operation.Lock()
	defer e.operation.Unlock()
	if e.managed == nil {
		return "", identity.Err(identity.Invalid, "managed WireGuard endpoint required")
	}
	if e.ctx.Err() != nil || e.state != Active && e.state != Created {
		return "", net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if change.ExpectedRevision != 0 && change.ExpectedRevision != e.revision {
		return "", identity.RevisionConflict(e.revision)
	}
	next, id, err := e.config.ChangePeer(action, id, change, time.Now())
	if err != nil {
		return "", err
	}
	revision, err := e.revision.Next()
	if err != nil {
		return "", err
	}
	save := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.ctx.Err() != nil {
			return net.ErrClosed
		}
		if commit != nil {
			return e.checkCommit(commit(ManagedState{Config: next.Clone(), Revision: revision, StartRequested: e.wantActive}))
		}
		return nil
	}
	if e.state == Created {
		previous := e.config.Peers
		e.config.Peers = next.Peers
		if e.wantActive && len(next.ActivePeers()) > 0 {
			err = e.startLocked(ctx)
		}
		if err == nil {
			err = save()
		}
		if err != nil {
			e.config.Peers = previous
			if e.state != Created {
				err = errors.Join(err, e.resetManaged())
			}
			return "", err
		}
	} else {
		if err = e.changeActive(ctx, next, id, save); err != nil {
			return "", err
		}
		e.config.Peers = next.Peers
	}
	e.managed.admitted.Store(e.state == Active)
	e.revision = revision
	e.backendStatus.PeerCount = len(next.ActivePeers())
	return id, nil
}

func (e *Endpoint) changeActive(ctx context.Context, next E.WireGuard, id string, save func() error) error {
	current := e.managed.table.Load()
	previous := current.links[id]
	// Metadata-only writes and repeated enable/disable commands do not retire
	// transport keys or disturb an already established session.
	if oldIndex, nextIndex := e.config.PeerIndex(id), next.PeerIndex(id); oldIndex >= 0 && nextIndex >= 0 {
		old, updated := e.config.Peers[oldIndex], next.Peers[nextIndex]
		old.Name = updated.Name
		if reflect.DeepEqual(old, updated) {
			return save()
		}
	}
	var before, after *E.WireGuardPeer
	if previous != nil {
		p := e.resolved[id]
		before = &p
	}
	var staged *peerLink
	if i := next.PeerIndex(id); i >= 0 && next.Peers[i].IsEnabled() {
		p, err := e.resolvePeer(ctx, next.Peers[i])
		if err != nil {
			return err
		}
		after = &p
		staged, err = e.prepareLink(p)
		if err != nil {
			return err
		}
	}
	working := maps.Clone(current.links)
	delete(working, id)
	e.managed.publish(working, e.config.Peers, next.Peers)
	err := e.swapDevicePeer(before, after)
	if err == nil {
		err = save()
	}
	if err != nil {
		restore := e.swapDevicePeer(after, before)
		if staged != nil {
			_ = staged.close()
		}
		if restore != nil {
			// An indeterminate device must not keep forwarding under an old map.
			e.cancel()
			if previous != nil {
				_ = previous.close()
			}
			return errors.Join(err, restore)
		}
		e.managed.table.Store(current)
		return err
	}
	if previous != nil {
		_ = previous.close()
	}
	delete(e.resolved, id)
	if staged != nil {
		working = maps.Clone(working)
		working[id] = staged
		e.resolved[id] = *after
	}
	if len(working) == 0 {
		if err := e.resetManaged(); err != nil {
			e.cancel()
			return err
		}
	} else {
		e.managed.publish(working, next.Peers)
	}
	return nil
}

// SetManagedRunning changes the desired lifecycle without destroying the
// control object. Process shutdown uses Close and never clears durable intent.
func (e *Endpoint) SetManagedRunning(ctx context.Context, running bool, commit CommitPeer) error {
	e.operation.Lock()
	defer e.operation.Unlock()
	if e.managed == nil || e.ctx.Err() != nil || e.state != Created && e.state != Active {
		return net.ErrClosed
	}
	if running == e.wantActive {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	revision, err := e.revision.Next()
	if err != nil {
		return err
	}
	if running {
		err = e.startLocked(ctx)
	}
	if err == nil && commit != nil {
		err = e.checkCommit(commit(ManagedState{Config: e.config.Clone(), Revision: revision, StartRequested: running}))
	}
	if err != nil {
		if running {
			err = errors.Join(err, e.resetManaged())
		}
		return err
	}
	e.revision = revision
	e.wantActive = running
	e.managed.admitted.Store(running && e.state == Active)
	if !running {
		return e.resetManaged()
	}
	return nil
}

func (s Status) PeerView(id string) (any, error) {
	if !s.Managed {
		return nil, identity.Err(identity.Invalid, "managed WireGuard endpoint required")
	}
	if id == "" {
		return struct {
			Revision identity.Revision `json:"revision"`
			Peers    []PeerStatus      `json:"peers"`
		}{s.Revision, s.Peers}, nil
	}
	for _, peer := range s.Peers {
		if peer.ID == id {
			return struct {
				Revision identity.Revision `json:"revision"`
				PeerStatus
			}{s.Revision, peer}, nil
		}
	}
	return nil, identity.Err(identity.NotFound, "WireGuard peer not found")
}

func (e *Endpoint) Managed() bool { return e.managed != nil }

// RotateServerKey is the only managed operation that invalidates every peer.
// Keep the listener, but discard all negotiated sessions and stack generations.
func (e *Endpoint) RotateServerKey(ctx context.Context, req E.ServerRotation, commit CommitPeer) error {
	e.operation.Lock()
	defer e.operation.Unlock()
	if e.managed == nil || req.ConfirmAllPeers != e.config.Tag || req.ExpectedRevision < 1 || !req.PrivateKey.Present() || req.PrivateKey == e.config.PrivateKey {
		return identity.Err(identity.Invalid, "server rotation requires a new private key and confirmation of all peers")
	}
	if req.ExpectedRevision != e.revision {
		return identity.RevisionConflict(e.revision)
	}
	if e.ctx.Err() != nil || e.state != Active && e.state != Created {
		return net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	next := e.config.Clone()
	next.PrivateKey = req.PrivateKey
	if next.Validate() != nil {
		return identity.Err(identity.Invalid, "invalid WireGuard server key")
	}
	revision, err := e.revision.Next()
	if err != nil {
		return err
	}
	save := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.ctx.Err() != nil {
			return net.ErrClosed
		}
		if commit == nil {
			return nil
		}
		return e.checkCommit(commit(ManagedState{Config: next, Revision: revision, StartRequested: e.wantActive}))
	}
	if e.state == Active {
		staged := make(map[string]*peerLink)
		defer func() {
			for _, link := range staged {
				_ = link.close()
			}
		}()
		for id, peer := range e.resolved {
			link, err := e.prepareLink(peer)
			if err != nil {
				return err
			}
			staged[id] = link
		}
		replace := func(key E.Secret) error {
			var b strings.Builder
			material := key.Reveal()
			fmt.Fprintf(&b, "private_key=%s\nreplace_peers=true\n", hex.EncodeToString(material[:]))
			for _, peer := range e.resolved {
				writePeer(&b, peer)
			}
			if e.device.IpcSet(b.String()) != nil {
				return identity.Err(identity.Unavailable, "WireGuard server rotation failed")
			}
			return nil
		}
		e.managed.admitted.Store(false)
		if err = replace(req.PrivateKey); err == nil {
			err = save()
		}
		if err != nil {
			if restore := replace(e.config.PrivateKey); restore != nil {
				e.cancel()
				return errors.Join(err, restore)
			}
			e.managed.admitted.Store(e.ctx.Err() == nil)
			return err
		}
		for _, old := range e.managed.table.Load().links {
			_ = old.close()
		}
		e.managed.publish(staged, e.config.Peers)
		staged = nil
		e.managed.admitted.Store(true)
	} else if err = save(); err != nil {
		return err
	}
	e.config.PrivateKey = req.PrivateKey
	e.revision = revision
	return nil
}
