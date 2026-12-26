// Package creation validates the shared multi-user creation envelope.
package creation

import (
	"encoding/json"
	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/jsonstrict"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"net/netip"
)

// Flag preserves omission and rejects explicit null or non-boolean values.
type Flag struct{ Present, Value bool }

func (f *Flag) UnmarshalJSON(b []byte) error {
	if string(b) == "null" || json.Unmarshal(b, &f.Value) != nil {
		return Invalid()
	}
	f.Present = true
	return nil
}

func ValidateEnvelope(schema int, name string, listener, display access.Endpoint, mode string, count int) error {
	return ValidateEnvelopeLimit(schema, name, listener, display, mode, count, 16)
}

func ValidateEnvelopeLimit(schema int, name string, listener, display access.Endpoint, mode string, count, limit int) error {
	ip, err := netip.ParseAddr(listener.Host)
	if schema != 1 || !identity.Label(name, 128) || listener.Validate() != nil || display.Validate() != nil || err != nil || ip.Zone() != "" || count < 1 || count > limit || (mode != "" && mode != "metadata_only") {
		return Invalid()
	}
	return nil
}
func Invalid() error { return identity.Err(identity.Invalid, "invalid creation document") }

// UnsupportedStrictPolicy preserves domain rejection while allowing the engine
// selector to report an unsupported enforcement contract for an external engine.
type UnsupportedStrictPolicy struct{}

func (*UnsupportedStrictPolicy) Error() string { return "invalid: strict traffic policy unsupported" }
func (*UnsupportedStrictPolicy) Unwrap() error { return Invalid() }
func Decode(b []byte, v any) error {
	if len(b) > 65536 {
		return Invalid()
	}
	return jsonstrict.Decode(b, v)
}
func ValidateUser(name string, policy *ports.PolicyDraft, mode string, names map[string]bool) error {
	if !identity.Label(name, 128) || names[name] {
		return Invalid()
	}
	names[name] = true
	if policy != nil {
		for _, n := range []*int64{policy.QuotaBytes, policy.UploadBps, policy.DownloadBps} {
			if n != nil && *n < 0 {
				return Invalid()
			}
		}
		if mode != "metadata_only" {
			return &UnsupportedStrictPolicy{}
		}
	}
	return nil
}
func Enabled(p Flag) bool { return !p.Present || p.Value }

// RawField refuses null/number/object secrets while allowing omitted generation.
func RawField(b json.RawMessage) (string, error) {
	if len(b) == 0 {
		return "", nil
	}
	var s string
	if string(b) == "null" || json.Unmarshal(b, &s) != nil || s == "" {
		return "", Invalid()
	}
	return s, nil
}
