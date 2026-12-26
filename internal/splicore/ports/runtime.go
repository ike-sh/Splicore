package ports

import (
	"context"
	"encoding/json"
	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"strconv"
	"time"
)

// RuntimeHandle is prepared without network I/O, started with admission closed,
// and activated only after the domain commit succeeds.
type RuntimeHandle interface {
	PreparedRuntime
	Start(context.Context) error
	Health(context.Context) error
	Activate()
	Stats() Stats
}

// LiveBindings prepares a user-only change without affecting admission.
// The runtime owner serializes changes with shutdown and calls finish exactly
// once, with true only after a verified durable commit.
type LiveBindings interface {
	PrepareBindings(context.Context, RuntimeIntent) (finish func(committed bool), err error)
}

type Stats struct {
	Upload      int64 `json:"upload_bytes"`
	Download    int64 `json:"download_bytes"`
	Sessions    int64 `json:"sessions_total"`
	Active      int64 `json:"sessions_active"`
	TCPSessions int64 `json:"tcp_sessions_total,omitempty"`
	TCPActive   int64 `json:"tcp_sessions_active,omitempty"`
	UDPSessions int64 `json:"udp_sessions_total,omitempty"`
	UDPActive   int64 `json:"udp_sessions_active,omitempty"`
}

func (s Stats) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Upload      string `json:"upload_bytes"`
		Download    string `json:"download_bytes"`
		Sessions    string `json:"sessions_total"`
		Active      string `json:"sessions_active"`
		TCPSessions string `json:"tcp_sessions_total,omitempty"`
		TCPActive   string `json:"tcp_sessions_active,omitempty"`
		UDPSessions string `json:"udp_sessions_total,omitempty"`
		UDPActive   string `json:"udp_sessions_active,omitempty"`
	}{strconv.FormatInt(s.Upload, 10), strconv.FormatInt(s.Download, 10), strconv.FormatInt(s.Sessions, 10), strconv.FormatInt(s.Active, 10), optionalCounter(s.TCPSessions), optionalCounter(s.TCPActive), optionalCounter(s.UDPSessions), optionalCounter(s.UDPActive)})
}
func optionalCounter(n int64) string {
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}
func (s *Stats) UnmarshalJSON(b []byte) error {
	var v struct {
		Upload      string `json:"upload_bytes"`
		Download    string `json:"download_bytes"`
		Sessions    string `json:"sessions_total"`
		Active      string `json:"sessions_active"`
		TCPSessions string `json:"tcp_sessions_total"`
		TCPActive   string `json:"tcp_sessions_active"`
		UDPSessions string `json:"udp_sessions_total"`
		UDPActive   string `json:"udp_sessions_active"`
	}
	if json.Unmarshal(b, &v) != nil {
		return identity.Err(identity.Invalid, "invalid stats response")
	}
	values := []string{v.Upload, v.Download, v.Sessions, v.Active, v.TCPSessions, v.TCPActive, v.UDPSessions, v.UDPActive}
	out := []*int64{&s.Upload, &s.Download, &s.Sessions, &s.Active, &s.TCPSessions, &s.TCPActive, &s.UDPSessions, &s.UDPActive}
	for n, value := range values {
		if n >= 4 && value == "" {
			*out[n] = 0
			continue
		}
		v, e := strconv.ParseInt(value, 10, 64)
		if e != nil || v < 0 {
			return identity.Err(identity.Invalid, "invalid stats counter")
		}
		*out[n] = v
	}
	return nil
}

// RuntimeRepository separates durable intent from short SQL commit callbacks.
type RuntimeRepository interface {
	Repository
	Inbounds(context.Context) ([]access.Inbound, error)
	Binding(context.Context, identity.ID) (access.Binding, error)
	RevealCredential(context.Context, identity.ID) (access.Credential, error)
	BeginOperation(context.Context, identity.Revision, identity.Actor) (identity.Transaction, error)
	CommitOperation(context.Context, identity.Transaction, func(Writer) error) error
	FailOperation(context.Context, identity.Transaction) error
	RecoverPending(context.Context) error
	UpdateDisplay(context.Context, identity.ID, access.Endpoint, identity.Revision, identity.Revision, identity.Actor) (identity.Transaction, error)
}

// MultiBindingRepository is the bounded runtime extension, separate from ordinary reads.
type MultiBindingRepository interface {
	RuntimeRepository
	Bindings(context.Context, identity.ID) ([]access.Binding, error)
	BeginRuntimeOperation(context.Context, identity.Revision, identity.Actor, string) (identity.Transaction, error)
}

type BindingPolicyWriter interface {
	SetBindingPolicy(access.Binding, *identity.ID, identity.Revision) error
}

type BindingWriter interface {
	SetBindingEnabled(identity.ID, bool, identity.Revision) error
}

// BindingAdmission checks committed identity metadata without revealing secrets.
type BindingAdmission interface {
	BindingAllowed(context.Context, access.Binding) bool
}

type ManagedProxyLifecycleWriter interface {
	SetManagedProxyInboundEnabled(access.Inbound, bool) error
	DeleteManagedProxyInbound(access.Inbound, []access.Binding) error
}

type ManagedProxyCredentialWriter interface {
	RevokeManagedProxyCredential(access.Binding, identity.Revision) error
}

// UserWriter extends the same generation transaction to managed user secrets.
// Deletion requires exclusive binding/credential/account references.
type UserWriter interface {
	RotateBindingCredential(access.Binding, access.Credential, identity.Revision) error
	DeleteBindingUser(access.Binding, identity.Revision) error
}
type BindingBandwidth interface {
	BindingBandwidth(identity.ID) (Bandwidth, bool)
}

type AttributedStats interface{ BindingStats(identity.ID) Stats }

type InboundSession struct {
	ID        identity.ID `json:"id"`
	BindingID identity.ID `json:"binding_id"`
	Mode      string      `json:"mode"`
	StartedAt time.Time   `json:"started_at"`
}

type InboundSessions interface{ ActiveSessions() []InboundSession }

// ServerSecretRepository reveals only inbound-owned encrypted server credentials.
// Client export deliberately does not use this port.
type ServerSecretRepository interface {
	RevealInboundCredentials(context.Context, identity.ID) ([]access.Credential, error)
}
