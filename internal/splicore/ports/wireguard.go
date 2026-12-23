package ports

import (
	"context"
	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
)

type WireGuardRepository interface {
	ManagedWireGuardEndpoints(context.Context) ([]E.ManagedState, error)
}
type WireGuardWriter interface {
	SaveManagedWireGuard(E.ManagedState) error
}
