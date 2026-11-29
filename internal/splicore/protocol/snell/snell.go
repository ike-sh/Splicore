// Package snell validates the managed Snell profile; it contains no wire protocol.
package snell

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strconv"

	"github.com/ike-sh/Splicore/internal/splicore/clientprofile"
	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/domain/secret"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
)

type (
	Module   struct{ Version int }
	Settings struct {
		Version  int    `json:"version"`
		ObfsMode string `json:"obfs_mode,omitempty"`
	}
)

// Reference versions are pinned independent processes used for base-profile
// interoperability tests, not Splicore runtime dependencies.
const (
	MihomoReferenceVersion  = "1.19.34"
	SingBoxReferenceVersion = "1.14.6"
)

func Key(v int) access.ProtocolKey {
	return access.ProtocolKey{Protocol: "snell", WireVersion: strconv.Itoa(v), FeatureProfile: "base"}
}

// Decode rejects unknown fields, duplicate keys, trailing input and non-integer versions.
func Decode(b []byte) (Settings, error) {
	var s Settings
	if strictOptions(b, &s) != nil || (s.Version != 4 && s.Version != 5 && s.Version != 6) || ValidateObfs(s.ObfsMode, "", "") != nil {
		return Settings{}, invalid()
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(b, &fields)
	if s.Version != 4 && len(fields) != 1 {
		return Settings{}, invalid()
	}
	return s, nil
}

func invalid() error {
	return identity.Err(identity.Invalid, "unsupported Snell settings or credential")
}

func (m Module) Metadata() ports.ProtocolMetadata {
	return ports.ProtocolMetadata{Roles: ports.Roles{Inbound: true, Outbound: true}, Key: Key(m.Version), ABI: 1, CredentialKinds: []access.CredentialKind{access.PSK}, Availability: ports.Compiled, Qualification: "experimental", Provenance: "Splicore-owned Snell wire and lifecycle; single binding; v5.0.1 DRS and authenticated QUIC proxy"}
}

// ClientVersion is the canonical, explicit server-to-client compatibility mapping.
func ClientVersion(server int) (int, error) {
	switch server {
	case 4:
		return 4, nil
	case 5:
		return 5, nil
	case 6:
		return 6, nil
	default:
		return 0, invalid()
	}
}

func (m Module) Capabilities(ports.CapabilityContext) ports.Capabilities {
	var clients []ports.ClientCompatibility
	if m.Version >= 4 && m.Version <= 6 {
		evidence := "client to Splicore; base TCP and UDP over TCP; snell-interop process matrix"
		switch m.Version {
		case 5:
			evidence = "v4 client to v5 Splicore; base TCP and UDP over TCP only; no QUIC Proxy Mode; snell-interop process matrix"
		case 6:
			evidence = "client to Splicore; v6 default with one PSK; TCP and UDP over TCP; snell-interop process matrix"
		}
		clients = []ports.ClientCompatibility{
			{Format: ports.Mihomo, Client: "mihomo", Version: MihomoReferenceVersion, Evidence: evidence},
			{Format: ports.SingBox, Client: "sing-box", Version: SingBoxReferenceVersion, Evidence: evidence},
		}
	}
	return ports.Capabilities{Transport: ports.TransportCapabilities{TCP: true, UDPPayload: true, IPv4: true, IPv6: true, DomainEndpoint: true}, Identity: ports.IdentityCapabilities{MultiUserNative: false, PerUserStats: true, AttributedPayload: ports.Native, NativeStats: ports.Native, StatsUnits: "single-binding authenticated payload bytes and routed session counts per runtime generation"}, Policy: ports.PolicyCapabilities{Quota: ports.Unsupported, SpeedLimit: ports.Unsupported, MaxSessions: ports.Unsupported}, Mutation: ports.MutationCapabilities{Users: ports.MutationUnavailable, Listener: ports.MutationUnavailable}, Clients: clients}
}

func (m Module) ValidateInbound(i access.Inbound) error {
	if e := i.Validate(); e != nil {
		return e
	}
	s, e := Decode(i.Settings.Data)
	if e != nil || i.Protocol != Key(m.Version) || s.Version != m.Version || i.Engine != "native" || !i.Enabled || len(i.Listeners) != 1 || i.Listeners[0].Transport != "tcp" || len(i.DisplayEndpoints) != 1 {
		return invalid()
	}
	return nil
}

// Portable managed PSKs use 12..255 ASCII bytes without client delimiters.
// This is a deliberately narrower profile than the v5 native nonempty-key contract.
func ValidatePSK(v secret.Value) error {
	s := v.Reveal()
	if len(s) < 12 || len(s) > 255 {
		return invalid()
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '+' || c == '/' || c == '=') {
			return invalid()
		}
	}
	return nil
}

func GeneratePSK() (secret.Value, error) {
	var b [32]byte
	if _, e := rand.Read(b[:]); e != nil {
		return secret.Value{}, identity.Err(identity.Unavailable, "credential entropy unavailable")
	}
	return secret.New(base64.RawURLEncoding.EncodeToString(b[:])), nil
}

func (m Module) ValidateCredential(c access.Credential) error {
	if e := c.Validate(); e != nil {
		return e
	}
	p, ok := c.Payload.(access.PSKPayload)
	if !ok || c.Kind != access.PSK || c.State != "active" {
		return invalid()
	}
	return ValidatePSK(p.Key)
}

func (m Module) BuildRuntime(_ context.Context, in ports.RuntimeIntent) (ports.RuntimeIntent, error) {
	if e := m.ValidateInbound(in.Inbound); e != nil {
		return ports.RuntimeIntent{}, e
	}
	if len(in.Bindings) != 1 || len(in.Credentials) != 1 {
		return ports.RuntimeIntent{}, invalid()
	}
	b, c := in.Bindings[0], in.Credentials[0]
	if e := b.Validate(); e != nil {
		return ports.RuntimeIntent{}, e
	}
	if !b.Enabled || b.PolicyOverrideID != nil || b.InboundID != in.Inbound.ID || b.CredentialID != c.ID || c.OwnerAccountID == nil || *c.OwnerAccountID != b.AccountID {
		return ports.RuntimeIntent{}, invalid()
	}
	if e := m.ValidateCredential(c); e != nil {
		return ports.RuntimeIntent{}, e
	}
	return in, nil
}

func (m Module) BuildClientProfile(ctx context.Context, b ports.AuthorizedBinding) (clientprofile.Profile, error) {
	if _, e := m.BuildRuntime(ctx, ports.RuntimeIntent{Inbound: b.Inbound, Bindings: []access.Binding{b.Binding}, Credentials: []access.Credential{b.Credential}}); e != nil {
		return clientprofile.Profile{}, e
	}
	p := clientprofile.Profile{ID: b.Binding.ID, Schema: 1, Protocol: Key(m.Version), Endpoint: b.Inbound.DisplayEndpoints[0].Endpoint, Credentials: b.Credential.Payload, Transport: clientprofile.Transport{Kind: "tcp"}, UDPPayload: true, Options: b.Inbound.Settings, Metadata: identity.Metadata{}}
	return p, p.Validate()
}
