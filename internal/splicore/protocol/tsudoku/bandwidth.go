package tsudoku

import (
	"encoding/json"
	"math"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
)

// Bandwidth converts upstream [down, up] Mbit/s to policy bits per second.
// Upstream zero is unlimited; persist that as NULL, never a zero-denial value.
func Bandwidth(raw json.RawMessage) (*ports.PolicyDraft, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var pair []*float64
	if json.Unmarshal(raw, &pair) != nil || len(pair) != 2 {
		return nil, invalid()
	}
	p := &ports.PolicyDraft{}
	for i, dst := range []**int64{&p.DownloadBps, &p.UploadBps} {
		rate := pair[i]
		if rate == nil || *rate < 0 || *rate > 1e6 || *rate > 0 && *rate < 1e-6 {
			return nil, invalid()
		}
		if *rate != 0 {
			bits := int64(math.Round(*rate * 1e6))
			*dst = &bits
		}
	}
	if p.UploadBps == nil && p.DownloadBps == nil {
		return nil, nil
	}
	return p, nil
}

func EnforcesBandwidth(key access.ProtocolKey, settings json.RawMessage) bool {
	if key != Key() {
		return false
	}
	s, err := Decode(settings)
	return err == nil && s.EnforceBandwidth
}
