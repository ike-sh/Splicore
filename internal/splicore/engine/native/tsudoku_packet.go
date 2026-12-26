package native

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"sync"

	"github.com/ike-sh/Splicore/internal/splicore/engine/netaddr"
	"github.com/ike-sh/Splicore/internal/splicore/engine/relay"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/address"
	"github.com/ike-sh/Splicore/protocol/tsudoku/mux"
)

// tsPacket is one association. tsumux uses datagram frames, whereas QUIC uses
// length-prefixed messages on one bidirectional stream. Both carry a SOCKS address.
type tsPacket struct {
	net.Conn
	ctx                  context.Context
	cancel               context.CancelFunc
	user                 *tsUser
	read, write          sync.Mutex
	size                 [2]byte
	headerRead, bodyRead int
	body                 []byte
}

func (c *tsPacket) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	return c.Conn.Close()
}
func (c *tsPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	c.read.Lock()
	defer c.read.Unlock()
	var p []byte
	var err error
	if st, ok := c.Conn.(*mux.Stream); ok {
		p, err = st.ReadDatagram()
	} else {
		p, err = c.readMessage()
	}
	if err != nil {
		return 0, nil, err
	}
	r := bytes.NewReader(p)
	ep, err := address.ReadSOCKS(r)
	if err != nil || ep.Validate() != nil {
		return 0, nil, address.ErrAddress
	}
	if c.user != nil {
		if err := tsWait(c.ctx, c.user.up, r.Len()); err != nil {
			return 0, nil, err
		}
	}
	n := copy(b, p[len(p)-r.Len():])
	return n, netaddr.UDP(ep), nil
}

// A read deadline may interrupt either the length or the body of a QUIC
// message. Keep partial bytes under the read lock until the frame completes.
func (c *tsPacket) readMessage() ([]byte, error) {
	if c.headerRead < len(c.size) {
		n, err := io.ReadFull(c.Conn, c.size[c.headerRead:])
		c.headerRead += n
		if err != nil {
			return nil, err
		}
	}
	length := int(binary.BigEndian.Uint16(c.size[:]))
	if length > mux.MaxDatagram {
		_ = c.Close()
		return nil, relay.ErrPacketTooLarge
	}
	if c.bodyRead == 0 {
		c.body = slices.Grow(c.body[:0], length)[:length]
	}
	n, err := io.ReadFull(c.Conn, c.body[c.bodyRead:])
	c.bodyRead += n
	if err != nil {
		return nil, err
	}
	c.headerRead, c.bodyRead = 0, 0
	return c.body, nil
}

func (c *tsPacket) WriteTo(b []byte, a net.Addr) (int, error) {
	ep, err := netaddr.From(a)
	if err != nil || ep.Validate() != nil {
		return 0, address.ErrAddress
	}
	header, err := address.MarshalSOCKS(ep)
	if err != nil {
		return 0, err
	}
	if len(b) > mux.MaxDatagram-len(header) {
		return 0, relay.ErrPacketTooLarge
	}
	if c.user != nil {
		if err := tsWait(c.ctx, c.user.down, len(b)); err != nil {
			return 0, err
		}
	}
	c.write.Lock()
	defer c.write.Unlock()
	if st, ok := c.Conn.(*mux.Stream); ok {
		err = st.WriteDatagram(append(header, b...))
	} else {
		p := binary.BigEndian.AppendUint16(nil, uint16(len(header)+len(b)))
		p = append(append(p, header...), b...)
		var n int
		n, err = c.Conn.Write(p)
		if n != len(p) && err == nil {
			err = io.ErrShortWrite
		}
		if err != nil {
			_ = c.Close()
		} // a partial message cannot be resumed
	}
	if err != nil {
		return 0, err
	}
	return len(b), nil
}
