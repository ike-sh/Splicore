package endpoint

import (
	"net/netip"
	"regexp"
	"slices"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
)

// Managed endpoints own durable peer identities independently of key material.
var peerID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

type PeerPolicy struct {
	PublicOnly bool     `json:"public_only,omitempty" yaml:"public_only,omitempty"`
	DenyLocal  bool     `json:"deny_local,omitempty" yaml:"deny_local,omitempty"`
	Allow      []string `json:"allow,omitempty" yaml:"allow,omitempty"`
	Deny       []string `json:"deny,omitempty" yaml:"deny,omitempty"`
}

func (p *PeerPolicy) clone() *PeerPolicy {
	if p == nil {
		return nil
	}
	q := *p
	q.Allow = slices.Clone(p.Allow)
	q.Deny = slices.Clone(p.Deny)
	return &q
}

func (p WireGuardPeer) clone() WireGuardPeer {
	p.AllowedIPs = slices.Clone(p.AllowedIPs)
	if p.Enabled != nil {
		b := *p.Enabled
		p.Enabled = &b
	}
	p.Policy = p.Policy.clone()
	return p
}

func (p WireGuardPeer) IsEnabled() bool { return p.Enabled == nil || *p.Enabled }

func (c WireGuard) ActivePeers() []WireGuardPeer {
	var active []WireGuardPeer
	for _, p := range c.Peers {
		if p.IsEnabled() {
			active = append(active, p)
		}
	}
	return active
}

func (c WireGuard) validateManagement() error {
	if c.Managed && c.RequestedBackend() != Userspace {
		return ErrInvalid
	}
	seen := make(map[string]bool)
	for _, p := range c.Peers {
		if c.Managed && p.PreSharedKey.Present() && p.PreSharedKey.Reveal() == ([32]byte{}) {
			return ErrInvalid
		}
		if !c.Managed && (p.ID != "" || p.Name != "" || p.Enabled != nil || !p.CreatedAt.IsZero() || p.Policy != nil) {
			return ErrInvalid
		}
		if p.ID != "" {
			if !peerID.MatchString(p.ID) || seen[p.ID] {
				return ErrInvalid
			}
			seen[p.ID] = true
		}
		if p.Name != "" && !identity.Label(p.Name, 128) {
			return ErrInvalid
		}
		if p.Policy != nil {
			if len(p.Policy.Allow)+len(p.Policy.Deny) > 256 {
				return ErrInvalid
			}
			for _, list := range [][]string{p.Policy.Allow, p.Policy.Deny} {
				for _, s := range list {
					if prefix, err := netip.ParsePrefix(s); err != nil || prefix.Addr().Is4In6() || prefix.Masked() != prefix {
						return ErrInvalid
					}
				}
			}
		}
	}
	return nil
}

// PrepareManaged assigns missing IDs only on admission. The committed copy,
// including IDs and timestamps, is used for all later operations and restarts.
func (c WireGuard) PrepareManaged(now time.Time) (WireGuard, error) {
	if err := c.Validate(); err != nil {
		return WireGuard{}, err
	}
	c = c.Clone()
	if !c.Managed {
		return c, nil
	}
	for i := range c.Peers {
		p := &c.Peers[i]
		if p.ID == "" {
			id, err := identity.NewID()
			if err != nil {
				return WireGuard{}, err
			}
			p.ID = string(id)
		}
		if p.CreatedAt.IsZero() {
			p.CreatedAt = now.UTC()
		}
		enabled := p.IsEnabled()
		p.Enabled = &enabled
	}
	return c, c.validateManagement()
}

type PeerChange struct {
	ID                          string            `json:"id,omitempty"`
	Name                        *string           `json:"name,omitempty"`
	Enabled                     *bool             `json:"enabled,omitempty"`
	PublicKey                   string            `json:"public_key,omitempty"`
	PreSharedKey                *Secret           `json:"pre_shared_key,omitempty"`
	ClearPSK                    bool              `json:"clear_psk,omitempty"`
	Endpoint                    *string           `json:"endpoint,omitempty"`
	AllowedIPs                  []string          `json:"allowed_ips,omitzero"`
	PersistentKeepaliveInterval *int              `json:"persistent_keepalive_interval,omitempty"`
	Policy                      *PeerPolicy       `json:"policy,omitempty"`
	ExpectedRevision            identity.Revision `json:"expected_revision,omitempty"`
}

func (c WireGuard) PeerIndex(id string) int {
	return slices.IndexFunc(c.Peers, func(p WireGuardPeer) bool { return p.ID == id })
}

// ChangePeer never mutates a running configuration or a caller-owned slice.
func (c WireGuard) ChangePeer(action, id string, change PeerChange, now time.Time) (WireGuard, string, error) {
	invalid := func() (WireGuard, string, error) {
		return WireGuard{}, "", identity.Err(identity.Invalid, "invalid WireGuard peer change")
	}
	if !c.Managed || (change.PreSharedKey != nil && (!change.PreSharedKey.Present() || change.ClearPSK)) {
		return invalid()
	}
	next := c.Clone()
	i := next.PeerIndex(id)
	settings := change.Name != nil || change.Endpoint != nil || change.AllowedIPs != nil || change.PersistentKeepaliveInterval != nil || change.Policy != nil
	keys := change.PublicKey != "" || change.PreSharedKey != nil || change.ClearPSK
	if action == "add" {
		if id != "" || change.ClearPSK || change.PublicKey == "" {
			return invalid()
		}
		if change.ID != "" && next.PeerIndex(change.ID) >= 0 {
			return WireGuard{}, "", identity.Err(identity.Conflict, "WireGuard peer ID already exists")
		}
		i = len(next.Peers)
		next.Peers = append(next.Peers, WireGuardPeer{ID: change.ID, Enabled: change.Enabled})
	} else {
		if !peerID.MatchString(id) || change.ID != "" || change.Enabled != nil {
			return invalid()
		}
		if i < 0 {
			return WireGuard{}, "", identity.Err(identity.NotFound, "WireGuard peer not found")
		}
	}
	p := &next.Peers[i]
	switch action {
	case "add", "update", "rotate":
		if action == "update" && (keys || !settings) || action == "rotate" && (!keys || settings) {
			return invalid()
		}
		if change.Name != nil {
			p.Name = *change.Name
		}
		if change.Endpoint != nil {
			p.Endpoint = *change.Endpoint
		}
		if change.AllowedIPs != nil {
			p.AllowedIPs = slices.Clone(change.AllowedIPs)
		}
		if change.PersistentKeepaliveInterval != nil {
			p.PersistentKeepaliveInterval = *change.PersistentKeepaliveInterval
		}
		if change.PublicKey != "" {
			p.PublicKey = change.PublicKey
		}
		if change.PreSharedKey != nil {
			p.PreSharedKey = *change.PreSharedKey
		}
		if change.ClearPSK {
			p.PreSharedKey = Secret{}
		}
		if change.Policy != nil {
			p.Policy = change.Policy.clone()
		}
	case "enable", "disable", "remove":
		if settings || keys {
			return invalid()
		}
		if action == "remove" {
			next.Peers = slices.Delete(next.Peers, i, i+1)
		} else {
			enabled := action == "enable"
			p.Enabled = &enabled
		}
	default:
		return invalid()
	}
	next, err := next.PrepareManaged(now)
	if err != nil {
		return invalid()
	}
	if action == "add" {
		id = next.Peers[i].ID
	}
	return next, id, nil
}

func ValidPeerID(id string) bool { return peerID.MatchString(id) }

// ServerRotation is deliberately separate from PeerChange. Caller confirmation
// binds the endpoint tag and the revision covering the affected peer set.
type ServerRotation struct {
	PrivateKey       Secret            `json:"private_key"`
	ConfirmAllPeers  string            `json:"confirm_all_peers"`
	ExpectedRevision identity.Revision `json:"expected_revision"`
}

// EndpointUpdate is a patch. Zero explicitly selects an ephemeral port or
// the default MTU. An empty address list must not be treated as an omission.
type EndpointUpdate struct {
	ExpectedRevision identity.Revision `json:"expected_revision"`
	ListenPort       *int              `json:"listen_port,omitempty"`
	MTU              *int              `json:"mtu,omitempty"`
	Addresses        []string          `json:"addresses,omitzero"`
}

type EndpointDelete struct {
	ExpectedRevision identity.Revision `json:"expected_revision"`
}

func (c WireGuard) ApplyUpdate(change EndpointUpdate) (WireGuard, error) {
	if !c.Managed || change.ExpectedRevision < 1 || (change.ListenPort == nil && change.MTU == nil && change.Addresses == nil) {
		return WireGuard{}, identity.Err(identity.Invalid, "managed WireGuard settings and revision required")
	}
	next := c.Clone()
	if change.ListenPort != nil {
		next.ListenPort = *change.ListenPort
	}
	if change.MTU != nil {
		next.MTU = *change.MTU
	}
	if change.Addresses != nil {
		next.Addresses = slices.Clone(change.Addresses)
	}
	if next.Validate() != nil {
		return WireGuard{}, identity.Err(identity.Invalid, "invalid WireGuard endpoint settings")
	}
	return next, nil
}
