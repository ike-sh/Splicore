package ports

import (
	"context"
	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
)

type WireGuardRepository interface {
	ManagedWireGuardEndpoints(context.Context) ([]E.ManagedState, error)
}
type WireGuardWriter interface {
	CreateManagedWireGuard(E.ManagedState) error
	SaveManagedWireGuard(E.ManagedState) error
	DeleteManagedWireGuard(string, identity.Revision) error
}
