package exporter

import (
	"context"

	"github.com/ike-sh/Splicore/internal/splicore/clientprofile"
	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	module "github.com/ike-sh/Splicore/internal/splicore/protocol/tsudoku"
)

type TSudoku struct{}

func (TSudoku) Format() ports.Format { return ports.URI }
func (TSudoku) Export(_ context.Context, p clientprofile.Profile, t ports.ExportTarget) ([]byte, error) {
	k, ok := p.Credentials.(access.PrivateKeyPayload)
	o, e := module.DecodeClientOptions(p.Options.Data)
	if e != nil || p.Validate() != nil || p.Protocol != module.Key() || !ok || k.Algorithm != "x25519" || !p.UDPPayload || p.Transport.Type() != o.Carrier() || p.Transport.FinalMask != nil || p.TLS.Validate("none") != nil || t.Format != ports.URI {
		return nil, unsupported()
	}
	v, e := module.EncodeURI(module.URI{Name: p.Metadata["display_name"], Endpoint: p.Endpoint, Options: o, PrivateKey: k.Material})
	return []byte(v), e
}
func (TSudoku) Describe(clientprofile.Profile) (ports.ExportDescription, error) {
	return ports.ExportDescription{ContentShape: "sudoku-uri", Compatibility: "tsudoku v2.0.0 client link with explicit global mode"}, nil
}
