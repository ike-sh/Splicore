package native

import (
	"context"
	"errors"
	"io"
	"net"

	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"golang.org/x/time/rate"
)

// Share one pair of payload budgets across all streams and transports for
// this authenticated user. Match upstream users/users.go's 50 ms burst.
func tsLimiter(bits int64) *rate.Limiter {
	if bits == 0 {
		return nil
	}
	bytes := float64(bits) / 8
	return rate.NewLimiter(rate.Limit(bytes), int(min(max(bytes/20, 2048), 65536)))
}

func tsWait(ctx context.Context, limit *rate.Limiter, n int) error {
	if limit == nil {
		return nil
	}
	for n > 0 {
		size := min(n, limit.Burst())
		if err := limit.WaitN(ctx, size); err != nil {
			return err
		}
		n -= size
	}
	return nil
}

func (h *tsHandle) BindingBandwidth(id identity.ID) (ports.Bandwidth, bool) {
	u := h.snapshot().bindings[id]
	if u == nil {
		return ports.Bandwidth{}, false
	}
	return u.rates, u.rates != (ports.Bandwidth{})
}

type tsLimitedConn struct {
	net.Conn
	ctx    context.Context
	cancel context.CancelFunc
	user   *tsUser
}

func (u *tsUser) stream(ctx context.Context, c net.Conn) net.Conn {
	if u.up == nil && u.down == nil {
		return c
	}
	lifetime, cancel := context.WithCancel(ctx)
	return &tsLimitedConn{Conn: c, ctx: lifetime, cancel: cancel, user: u}
}
func (c *tsLimitedConn) Read(b []byte) (int, error) {
	if c.user.up != nil {
		b = b[:min(len(b), c.user.up.Burst())]
	}
	n, err := c.Conn.Read(b)
	if e := tsWait(c.ctx, c.user.up, n); e != nil {
		return 0, e
	}
	return n, err
}
func (c *tsLimitedConn) Write(b []byte) (int, error) {
	if c.user.down == nil {
		return c.Conn.Write(b)
	}
	written := 0
	for len(b) > 0 {
		size := min(len(b), c.user.down.Burst())
		if err := tsWait(c.ctx, c.user.down, size); err != nil {
			return written, err
		}
		n, err := c.Conn.Write(b[:size])
		written += n
		if err != nil {
			return written, err
		}
		if n != size {
			return written, io.ErrShortWrite
		}
		b = b[size:]
	}
	return written, nil
}
func (c *tsLimitedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}
func (c *tsLimitedConn) Close() error { c.cancel(); return c.Conn.Close() }
