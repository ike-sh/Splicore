package native

import (
	"context"
	"crypto/sha256"
	"net"
	"sync"

	"golang.org/x/time/rate"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/engine/traffic"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	module "github.com/ike-sh/Splicore/internal/splicore/protocol/tsudoku"
	"github.com/ike-sh/Splicore/protocol/tsudoku/datagram"
	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

// Each authentication takes one immutable snapshot. A continuing user keeps
// both its session lifetime and counters across unrelated binding changes.
type tsUsers struct {
	hs       *session.Server
	byUID    map[session.UID]*tsUser
	bindings map[identity.ID]*tsUser
}

type tsUser struct {
	binding    identity.ID
	rates      ports.Bandwidth
	up, down   *rate.Limiter
	credential [32]byte
	stats      *traffic.Counter
	ctx        context.Context
	cancel     context.CancelFunc
	sessions   sync.WaitGroup
}

func (h *tsHandle) snapshot() *tsUsers {
	h.usersMu.RLock()
	defer h.usersMu.RUnlock()
	return h.users
}

// Do not hold a lock across a handshake. Recheck the exact authorization
// before starting a worker, including after disable followed by re-enable.
func (h *tsHandle) acquire(uid session.UID, u *tsUser) bool {
	h.usersMu.RLock()
	defer h.usersMu.RUnlock()
	if u == nil || h.users.byUID[uid] != u || u.ctx.Err() != nil || !h.admitted.Load() {
		return false
	}
	u.sessions.Add(1)
	return true
}

func (h *tsHandle) authenticatePacket(hello []byte) ([]byte, *session.Packets, datagram.Identity, error) {
	users := h.snapshot()
	reply, packets, uid, err := users.hs.AcceptPacket(hello)
	if err != nil {
		return nil, nil, datagram.Identity{}, err
	}
	u := users.byUID[uid]
	if u == nil || u.ctx.Err() != nil {
		return nil, nil, datagram.Identity{}, net.ErrClosed
	}
	return reply, packets, datagram.Identity{UID: uid, Lifetime: u.ctx}, nil
}

func (h *tsHandle) nextUsers(in ports.RuntimeIntent, old *tsUsers) (*tsUsers, error) {
	keys := make([]string, len(in.Credentials))
	for i, c := range in.Credentials {
		keys[i] = c.Payload.(access.PSKPayload).Key.Reveal()
	}
	var hs *session.Server
	var err error
	if old == nil {
		hs, err = session.NewServer(in.ServerCredentials[0].Payload.(access.PrivateKeyPayload).Material.Reveal(), keys, h.s.PaddingRate)
	} else {
		hs, err = old.hs.WithCredentials(keys)
	}
	if err != nil {
		return nil, identity.Err(identity.Invalid, "invalid tsudoku identity")
	}
	next := &tsUsers{hs: hs, byUID: make(map[session.UID]*tsUser), bindings: make(map[identity.ID]*tsUser)}
	for i, b := range in.Bindings {
		uid, _ := session.CredentialUID(keys[i])
		fingerprint := sha256.Sum256([]byte(keys[i]))
		var rates ports.Bandwidth
		if h.s.EnforceBandwidth && b.PolicyOverrideID != nil {
			rates = in.Bandwidth[*b.PolicyOverrideID]
		}
		var u *tsUser
		var stats *traffic.Counter
		if old != nil {
			u = old.byUID[uid]
			if prior := old.bindings[b.ID]; prior != nil {
				stats = prior.stats
			}
		}
		if u == nil || u.binding != b.ID || u.credential != fingerprint || u.rates != rates {
			if stats == nil {
				stats = &traffic.Counter{}
			}
			ctx, cancel := context.WithCancel(h.ctx)
			u = &tsUser{rates: rates, up: tsLimiter(rates.Upload), down: tsLimiter(rates.Download), binding: b.ID, credential: fingerprint, stats: stats, ctx: ctx, cancel: cancel}
		}
		next.byUID[uid] = u
		next.bindings[b.ID] = u
	}
	return next, nil
}

func (h *tsHandle) PrepareBindings(ctx context.Context, in ports.RuntimeIntent) (func(bool), error) {
	if err := h.Health(ctx); err != nil {
		return nil, err
	}
	if _, err := (module.Module{}).BuildRuntime(ctx, in); err != nil {
		return nil, err
	}
	ep := in.Inbound.Listeners[0].Endpoint
	s, _ := module.Decode(in.Inbound.Settings.Data)
	pub, _ := session.PublicKey(in.ServerCredentials[0].Payload.(access.PrivateKeyPayload).Material.Reveal())
	if h.id != in.Inbound.ID || h.publicKey != pub || h.s != s || h.addr != net.JoinHostPort(ep.Host, portString(ep.Port)) {
		return nil, identity.Err(identity.Invalid, "tsudoku binding update changed server settings")
	}
	old := h.snapshot()
	next, err := h.nextUsers(in, old)
	if err != nil {
		return nil, err
	}
	return func(committed bool) {
		retired, retained := next, old
		if committed {
			h.usersMu.Lock()
			h.users = next
			h.usersMu.Unlock()
			retired, retained = old, next
		}
		// After publication no new worker can acquire a retired identity. Cancel
		// all carriers before joining them, including idle mux and QUIC sessions.
		for uid, u := range retired.byUID {
			if u != retained.byUID[uid] {
				u.cancel()
			}
		}
		for uid, u := range retired.byUID {
			if u != retained.byUID[uid] {
				u.sessions.Wait()
			}
		}
	}, nil
}
