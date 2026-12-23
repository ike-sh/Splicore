package endpoint

import (
	"encoding/json"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
)

// ManagedState is an internal snapshot. Secret values retain their redacted
// serialization. Only the vault writer and local request encoder reveal them.
type ManagedState struct {
	Config         WireGuard
	Revision       identity.Revision
	StartRequested bool
}

// EncodeWireGuardInput is an explicit sensitive request boundary, not a status or
// diagnostic serialization. Ordinary typed configuration remains redacted.
func EncodeWireGuardInput(c WireGuard) (json.RawMessage, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(b, &fields); err != nil {
		return nil, err
	}
	fields["private_key"], err = json.Marshal(EncodeKey(c.PrivateKey.Reveal()))
	if err != nil {
		return nil, err
	}
	var peers []map[string]json.RawMessage
	if c.Peers != nil {
		peers = make([]map[string]json.RawMessage, len(c.Peers))
	}
	for i, p := range c.Peers {
		raw, _ := json.Marshal(p)
		_ = json.Unmarshal(raw, &peers[i])
		delete(peers[i], "pre_shared_key")
		if p.PreSharedKey.Present() {
			peers[i]["pre_shared_key"], _ = json.Marshal(EncodeKey(p.PreSharedKey.Reveal()))
		}
	}
	fields["peers"], err = json.Marshal(peers)
	if err != nil {
		return nil, err
	}
	return json.Marshal(fields)
}
