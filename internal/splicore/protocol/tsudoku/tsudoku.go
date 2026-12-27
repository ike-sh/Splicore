// Package tsudoku owns Splicore's tsudoku/1 protocol and credential boundaries.
package tsudoku

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/ike-sh/Splicore/internal/splicore/clientprofile"
	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/client"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/jsonstrict"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

type Module struct{}

func Key() access.ProtocolKey {
	return access.ProtocolKey{Protocol: "tsudoku", WireVersion: "1", FeatureProfile: "base"}
}
func invalid() error { return identity.Err(identity.Invalid, "invalid tsudoku settings or credential") }
func (Module) Metadata() ports.ProtocolMetadata {
	return ports.ProtocolMetadata{Roles: ports.Roles{Inbound: true, Outbound: true}, Key: Key(), ABI: 1, CredentialKinds: []access.CredentialKind{access.PSK, access.PrivateKey}, Availability: ports.Compiled, Qualification: "experimental", Provenance: "tsudoku v2.0.0 (853aaf6ea9e3), wire tsudoku/1, native Splicore adapter"}
}
func (Module) Capabilities(ports.CapabilityContext) ports.Capabilities {
	return ports.Capabilities{Transport: ports.TransportCapabilities{TCP: true, UDPTransport: true, UDPPayload: true, IPv4: true, IPv6: true, DomainEndpoint: true}, Identity: ports.IdentityCapabilities{MultiUserNative: true, PerUserStats: true, AttributedPayload: ports.Native, NativeStats: ports.Native, StatsUnits: "authenticated payload bytes and logical streams per generation"}, Policy: ports.PolicyCapabilities{Quota: ports.Unsupported, SpeedLimit: ports.Native, MaxSessions: ports.Unsupported}, Mutation: ports.MutationCapabilities{Users: ports.Hot, Listener: ports.MutationUnavailable}}
}

type Settings struct {
	EnforceBandwidth bool    `json:"enforce_bandwidth,omitempty"`
	UDP              string  `json:"udp"`
	HTTPHT           bool    `json:"httpht,omitempty"`
	Fallback         string  `json:"fallback,omitempty"`
	PaddingRate      float64 `json:"padding_rate,omitempty"`
	MaxSessions      int     `json:"max_sessions,omitempty"`
	MaxStreams       int     `json:"max_streams,omitempty"`
}
type ClientOptions struct {
	ServerKey   string  `json:"server_key"`
	UDP         string  `json:"udp_mode"`
	HTTPHT      string  `json:"httpht,omitempty"`
	Conns       int     `json:"conns,omitempty"`
	PaddingRate float64 `json:"padding_rate,omitempty"`
	LowEntropy  bool    `json:"low_entropy,omitempty"`
}

func (Settings) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("TSudokuSettings{[REDACTED]}")) }
func (ClientOptions) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("TSudokuOptions{[REDACTED]}"))
}

func decode(b []byte, v any) error {
	var fields map[string]json.RawMessage
	if len(b) > 16384 || jsonstrict.Decode(b, v) != nil || json.Unmarshal(b, &fields) != nil || fields == nil {
		return invalid()
	}
	for _, value := range fields {
		if string(value) == "null" {
			return invalid()
		}
	}
	return nil
}
func mode(x string) bool { return x == "off" || x == "on" || x == "force" }
func webURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || len(s) > 2048 || u.User != nil || u.Opaque != "" || u.Host == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(s, "#\r\n\x00") || u.Scheme != "http" && u.Scheme != "https" {
		return nil, invalid()
	}
	if _, err = access.ParseHost(u.Hostname()); err != nil {
		return nil, invalid()
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, invalid()
	}
	if u.Port() != "" {
		if n, e := strconv.ParseUint(u.Port(), 10, 16); e != nil || n == 0 {
			return nil, invalid()
		}
	}
	return u, nil
}

// ParseServer validates a remote or fallback host and nonzero port.
func ParseServer(raw string) (access.Endpoint, error) {
	h, p, err := net.SplitHostPort(raw)
	n, e := strconv.ParseUint(p, 10, 16)
	a := access.Endpoint{Host: h, Port: uint16(n)}
	if err != nil || e != nil || net.JoinHostPort(h, p) != raw || a.Validate() != nil {
		return access.Endpoint{}, invalid()
	}
	return a, nil
}
func Decode(b []byte) (Settings, error) {
	return decodeSettings(b, false)
}
func decodeSettings(b []byte, enforce bool) (Settings, error) {
	s := Settings{EnforceBandwidth: enforce, UDP: "on", MaxSessions: 128, MaxStreams: 128}
	if decode(b, &s) != nil || !mode(s.UDP) || s.PaddingRate < 0 || s.PaddingRate > 1 || s.MaxSessions < 1 || s.MaxSessions > 512 || s.MaxStreams < 1 || s.MaxStreams > 1024 || s.UDP == "force" && (s.HTTPHT || s.Fallback != "") {
		return Settings{}, invalid()
	}
	if s.Fallback != "" {
		if strings.Contains(s.Fallback, "://") {
			if _, err := webURL(s.Fallback); err != nil {
				return Settings{}, invalid()
			}
		} else if _, err := ParseServer(s.Fallback); err != nil {
			return Settings{}, invalid()
		}
	}
	return s, nil
}
func (s Settings) Transports() []string {
	switch s.UDP {
	case "off":
		return []string{"tcp"}
	case "force":
		return []string{"udp"}
	default:
		return []string{"tcp", "udp"}
	}
}
func (o ClientOptions) Carrier() string {
	if o.UDP == "force" {
		return "udp"
	}
	return "tcp"
}
func canonical(s string, n int) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	defer clear(b)
	return err == nil && len(b) == n && base64.RawURLEncoding.EncodeToString(b) == s
}
func DecodeClientOptions(b []byte) (ClientOptions, error) {
	o := ClientOptions{UDP: "on", Conns: 2}
	if decode(b, &o) != nil || !canonical(o.ServerKey, 32) || !mode(o.UDP) || o.PaddingRate < 0 || o.PaddingRate > 1 || o.Conns < 1 || o.Conns > 16 {
		return ClientOptions{}, invalid()
	}
	if o.HTTPHT != "" {
		u, err := webURL(o.HTTPHT)
		if err != nil || o.UDP == "force" && u.Scheme != "https" {
			return ClientOptions{}, invalid()
		}
	}
	return o, nil
}
func (Module) ValidateInbound(in access.Inbound) error {
	if in.Validate() != nil || in.Protocol != Key() || !in.Enabled || in.Engine != "native" || len(in.DisplayEndpoints) != 1 {
		return invalid()
	}
	s, e := Decode(in.Settings.Data)
	if e != nil || len(in.Listeners) != len(s.Transports()) {
		return invalid()
	}
	ip, err := netip.ParseAddr(in.Listeners[0].Endpoint.Host)
	if err != nil || ip.Zone() != "" {
		return invalid()
	}
	for _, kind := range s.Transports() {
		found := false
		for _, l := range in.Listeners {
			if l.Transport == kind && l.Endpoint == in.Listeners[0].Endpoint {
				found = true
			}
		}
		if !found {
			return invalid()
		}
	}
	return nil
}
func (Module) ValidateCredential(c access.Credential) error {
	if c.Validate() != nil || c.State != "active" {
		return invalid()
	}
	switch p := c.Payload.(type) {
	case access.PSKPayload:
		if c.OwnerAccountID == nil || !canonical(p.Key.Reveal(), 40) {
			return invalid()
		}
	case access.PrivateKeyPayload:
		if c.OwnerAccountID != nil || p.Algorithm != "x25519" || !canonical(p.Material.Reveal(), 32) {
			return invalid()
		}
	default:
		return invalid()
	}
	return nil
}
func (m Module) BuildRuntime(_ context.Context, in ports.RuntimeIntent) (ports.RuntimeIntent, error) {
	if m.ValidateInbound(in.Inbound) != nil || len(in.Credentials) != len(in.Bindings) || len(in.Bindings) > MaxUsers || len(in.ServerCredentials) != 1 {
		return in, invalid()
	}
	sc := in.ServerCredentials[0]
	if m.ValidateCredential(sc) != nil || sc.OwnerInboundID == nil || *sc.OwnerInboundID != in.Inbound.ID {
		return in, invalid()
	}
	settings, _ := Decode(in.Inbound.Settings.Data)
	ids := map[identity.ID]bool{}
	seen := map[session.UID]bool{}
	var creds []string
	for i, b := range in.Bindings {
		if settings.EnforceBandwidth && b.PolicyOverrideID != nil {
			rate, ok := in.Bandwidth[*b.PolicyOverrideID]
			if !ok || rate.Download < 0 || rate.Upload < 0 || rate == (ports.Bandwidth{}) || rate.Download > 1e12 || rate.Upload > 1e12 {
				return in, invalid()
			}
		}
		c := in.Credentials[i]
		if b.Validate() != nil || !b.Enabled || ids[b.ID] || b.InboundID != in.Inbound.ID || b.CredentialID != c.ID || c.OwnerAccountID == nil || *c.OwnerAccountID != b.AccountID || m.ValidateCredential(c) != nil {
			return in, invalid()
		}
		key := c.Payload.(access.PSKPayload).Key.Reveal()
		uid, err := session.CredentialUID(key)
		if err != nil || seen[uid] {
			return in, invalid()
		}
		seen[uid] = true
		ids[b.ID] = true
		creds = append(creds, key)
	}
	if _, e := session.NewServer(sc.Payload.(access.PrivateKeyPayload).Material.Reveal(), creds, 0); e != nil {
		return in, invalid()
	}
	return in, nil
}

// A server-side credential is UID || public key. It can never be exported as a user's private key.
func (Module) BuildClientProfile(context.Context, ports.AuthorizedBinding) (clientprofile.Profile, error) {
	return clientprofile.Profile{}, identity.Err(identity.UnsupportedExport, "tsudoku client private keys are held by clients")
}
func ValidateClientNode(n client.RemoteNode, c access.Credential) error {
	o, e := DecodeClientOptions(n.Options.Data)
	if e != nil || n.Validate() != nil || n.Protocol != Key() || n.Security.Kind != "none" || n.Transport.Type() != o.Carrier() || n.Transport.FinalMask != nil || c.OwnerNodeID == nil || *c.OwnerNodeID != n.ID || c.ID != n.CredentialID || (Module{}).ValidateCredential(c) != nil {
		return invalid()
	}
	if _, e = session.NewClient(o.ServerKey, c.Payload.(access.PrivateKeyPayload).Material.Reveal(), o.PaddingRate); e != nil {
		return invalid()
	}
	return nil
}
