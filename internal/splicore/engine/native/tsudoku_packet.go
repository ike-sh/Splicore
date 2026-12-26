package native

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/ike-sh/Splicore/internal/splicore/engine/netaddr"
	"github.com/ike-sh/Splicore/internal/splicore/protocol/address"
	"github.com/ike-sh/Splicore/protocol/tsudoku/mux"
)

// tsPacket is one association. tsumux uses datagram frames, whereas QUIC uses
// length-prefixed messages on one bidirectional stream. Both carry a SOCKS address.
type tsPacket struct {
	net.Conn
	read, write sync.Mutex
}

func (c *tsPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	c.read.Lock()
	defer c.read.Unlock()
	var p []byte
	var err error
	if st, ok := c.Conn.(*mux.Stream); ok {
		p, err = st.ReadDatagram()
	} else {
		var size [2]byte
		if _, err = io.ReadFull(c.Conn, size[:]); err != nil {
			return 0, nil, err
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n > mux.MaxDatagram {
			return 0, nil, address.ErrAddress
		}
		p = make([]byte, n)
		_, err = io.ReadFull(c.Conn, p)
	}
	if err != nil {
		return 0, nil, err
	}
	r := bytes.NewReader(p)
	ep, err := address.ReadSOCKS(r)
	if err != nil || ep.Validate() != nil {
		return 0, nil, address.ErrAddress
	}
	n := copy(b, p[len(p)-r.Len():])
	return n, netaddr.UDP(ep), nil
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
		return 0, errors.New("tsudoku datagram too large")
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
