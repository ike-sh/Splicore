package tsudoku

import (
	"encoding/json"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/secret"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/creation"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

const MaxUsers = 128

func (Module) DecodeCreation(b json.RawMessage) (ports.CreationDraft, error) {
	var doc struct {
		Schema     int             `json:"schema"`
		Name       string          `json:"name"`
		Listener   access.Endpoint `json:"listener"`
		Display    access.Endpoint `json:"display_endpoint"`
		Settings   json.RawMessage `json:"settings"`
		PrivateKey string          `json:"private_key"`
		PolicyMode string          `json:"policy_mode,omitempty"`
		Users      []struct {
			Bandwidth      json.RawMessage    `json:"bandwidth,omitempty"`
			Name           string             `json:"account_name"`
			Key            string             `json:"key"`
			Enabled        creation.Flag      `json:"enabled,omitempty"`
			AccountEnabled creation.Flag      `json:"account_enabled,omitempty"`
			Policy         *ports.PolicyDraft `json:"traffic_policy,omitempty"`
		} `json:"users"`
	}
	var d ports.CreationDraft
	if creation.Decode(b, &doc) != nil || creation.ValidateEnvelopeLimit(doc.Schema, doc.Name, doc.Listener, doc.Display, doc.PolicyMode, len(doc.Users), MaxUsers) != nil || !canonical(doc.PrivateKey, 32) {
		return d, invalid()
	}
	s, e := decodeSettings(doc.Settings, doc.PolicyMode != "metadata_only")
	if e != nil {
		return d, e
	}
	// Only new profiles opt into enforcement. A legacy metadata-only
	// traffic_policy must never acquire enforcement during an upgrade.
	if doc.PolicyMode == "metadata_only" && s.EnforceBandwidth {
		return d, invalid()
	}
	data, _ := json.Marshal(s)
	kinds := s.Transports()
	d = ports.CreationDraft{Name: doc.Name, Protocol: Key(), Transport: kinds[0], AdditionalTransports: kinds[1:], Listener: doc.Listener, Display: doc.Display, Settings: data, ServerPayloads: []access.Payload{access.PrivateKeyPayload{Algorithm: "x25519", Material: secret.New(doc.PrivateKey)}}}
	names := map[string]bool{}
	seen := map[session.UID]bool{}
	var creds []string
	for _, u := range doc.Users {
		if e := creation.ValidateUser(u.Name, u.Policy, doc.PolicyMode, names); e != nil {
			return ports.CreationDraft{}, e
		}
		if len(u.Bandwidth) > 0 {
			if !s.EnforceBandwidth || u.Policy != nil {
				return ports.CreationDraft{}, invalid()
			}
			u.Policy, e = Bandwidth(u.Bandwidth)
			if e != nil {
				return ports.CreationDraft{}, e
			}
		}
		id, e := session.CredentialUID(u.Key)
		if e != nil || seen[id] || !canonical(u.Key, 40) {
			return ports.CreationDraft{}, invalid()
		}
		seen[id] = true
		creds = append(creds, u.Key)
		d.Users = append(d.Users, ports.CreationUser{Name: u.Name, Enabled: creation.Enabled(u.Enabled), AccountEnabled: creation.Enabled(u.AccountEnabled), Payload: access.PSKPayload{Key: secret.New(u.Key)}, Policy: u.Policy})
	}
	if _, err := session.NewServer(doc.PrivateKey, creds, s.PaddingRate); err != nil {
		return ports.CreationDraft{}, invalid()
	}
	return d, nil
}
func (Module) GenerateCreationCredential(p access.Payload) (access.Payload, error) {
	k, ok := p.(access.PSKPayload)
	if !ok || !canonical(k.Key.Reveal(), 40) {
		return nil, invalid()
	}
	return k, nil
}

// ValidateUsers also checks inactive credentials, which BuildRuntime never sees.
func ValidateUsers(server access.Payload, users []access.Payload) error {
	priv, ok := server.(access.PrivateKeyPayload)
	if !ok || priv.Algorithm != "x25519" || len(users) > MaxUsers {
		return invalid()
	}
	keys := make([]string, len(users))
	for i, user := range users {
		p, ok := user.(access.PSKPayload)
		if !ok || !canonical(p.Key.Reveal(), 40) {
			return invalid()
		}
		keys[i] = p.Key.Reveal()
	}
	if _, err := session.NewServer(priv.Material.Reveal(), keys, 0); err != nil {
		return invalid()
	}
	return nil
}
