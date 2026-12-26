package access

import (
	"encoding/base64"
	"strings"

	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/domain/secret"
)

// PrivateKeyPayload holds private key material owned by a server or an outbound node.
// The algorithm is bounded; protocol adapters own derivation and usage.
type PrivateKeyPayload struct {
	Algorithm string
	Material  secret.Value
}

func (PrivateKeyPayload) Kind() CredentialKind { return PrivateKey }
func (PrivateKeyPayload) credentialPayload()   {}
func (p PrivateKeyPayload) Validate() error {
	if p.Algorithm == "vless-encryption" {
		// Protocol adapters validate the grammar and derive the public projection.
		// Reuse the encrypted server credential container, never public settings.
		if !strings.HasPrefix(p.Material.Reveal(), "mlkem768x25519plus.") || len(p.Material.Reveal()) > 16384 {
			return identity.Err(identity.Invalid, "invalid server key material")
		}
		return nil
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(p.Material.Reveal())
	defer clear(b)
	if p.Algorithm != "x25519" || err != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != p.Material.Reveal() {
		return identity.Err(identity.Invalid, "invalid server key material")
	}
	return nil
}
