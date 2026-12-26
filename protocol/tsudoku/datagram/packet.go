// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 saba. Adapted for Splicore from tsudoku v2.0.0, see ../ORIGIN.md.

package datagram

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
)

// Native UDP carries QUIC (docs/protocol.md, "UDP"). Each client socket is
// one native UDP session: an ASCII hello, then datagram-codec datagrams,
// each carrying one QUIC packet. udpServer and udpLink present these
// sessions to quic-go as the net.PacketConn it runs on, so that nothing
// QUIC-shaped reaches the wire, and nothing reaches QUIC that did not come
// from an authenticated session.

// socket is what quic-go may use of a *net.UDPConn besides reads and
// writes. Given SyscallConn, quic-go would read and write the file
// descriptor itself, past ReadFrom and WriteTo; without it, it leaves the
// socket buffers alone, so sized sets them.
type socket interface {
	Close() error
	LocalAddr() net.Addr
	SetDeadline(time.Time) error
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// udpBuffer is the socket buffer size quic-go asks for.
const udpBuffer = 8 << 20

// sized raises the buffers of c towards udpBuffer, as far as the system
// allows.
func sized(c *net.UDPConn) *net.UDPConn {
	c.SetReadBuffer(udpBuffer)
	c.SetWriteBuffer(udpBuffer)
	return c
}

// udpServer is the server's sessions on one socket, one per client address.
// ReadFrom answers hellos and returns the QUIC packets of the sessions;
// WriteTo encodes a packet for the session of its address.
type udpServer struct {
	socket
	pc     *net.UDPConn
	auth   Authenticate
	active func() bool
	limit  int
	mu     sync.RWMutex
	peers  map[netip.AddrPort]*udpPeer
	swept  time.Time
}

type udpPeer struct {
	addr         *net.UDPAddr // as QUIC knows the peer
	p            *session.Packets
	identity     Identity
	claimed      atomic.Bool
	write        sync.Mutex
	hello, reply []byte
	send         func([]byte) error
	seen         time.Time // of the last packet; owned by ReadFrom
}

// Identity pins the authorization that accepted this hello. A UID may be
// reused after a rotation, so matching the UID alone at QUIC accept is unsafe.
type Identity struct {
	UID      session.UID
	Lifetime context.Context
}

type Authenticate func([]byte) ([]byte, *session.Packets, Identity, error)

func newUDPServer(pc *net.UDPConn, auth Authenticate, active func() bool, limit int) *udpServer {
	return &udpServer{socket: pc, pc: sized(pc), auth: auth, active: active, limit: limit + 16, peers: make(map[netip.AddrPort]*udpPeer), swept: time.Now()}
}

func (s *udpServer) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := s.pc.ReadFromUDPAddrPort(b)
		if err != nil {
			return 0, nil, err
		}
		if !s.active() {
			continue
		}
		pkt := b[:n]
		s.mu.RLock()
		u := s.peers[from]
		s.mu.RUnlock()
		switch {
		case u == nil || u.identity.Lifetime.Err() != nil && !u.claimed.Load():
			s.accept(pkt, from)

		case u.identity.Lifetime.Err() != nil:
			continue
		case bytes.Equal(pkt, u.hello): // the server hello was lost
			s.pc.WriteToUDPAddrPort(u.reply, from)
		default:
			if msg, ok := u.p.Decode(pkt); ok && len(msg) > 0 {
				u.seen = time.Now()
				return copy(b, msg), u.addr, nil
			}
		}
	}
}

// accept answers a datagram from an unknown address if it is a valid hello,
// and forgets the addresses that have been silent for long.
func (s *udpServer) accept(hello []byte, from netip.AddrPort) {
	reply, p, id, err := s.auth(hello)
	if err != nil {
		return
	}
	now := time.Now()
	u := &udpPeer{addr: net.UDPAddrFromAddrPort(from), p: p, identity: id, hello: bytes.Clone(hello), reply: reply, seen: now}
	u.send = func(b []byte) error {
		_, err := s.pc.WriteToUDPAddrPort(b, from)
		return err
	}
	s.mu.Lock()
	if now.Sub(s.swept) > quicIdle || len(s.peers) >= s.limit {
		for a, v := range s.peers {
			if !v.claimed.Load() && (v.identity.Lifetime.Err() != nil || now.Sub(v.seen) > quicConfig.HandshakeIdleTimeout*2) {
				delete(s.peers, a)
			}
		}
		s.swept = now
	}
	if len(s.peers) >= s.limit || id.Lifetime.Err() != nil {
		s.mu.Unlock()
		return
	}
	s.peers[from] = u
	s.mu.Unlock()
	s.pc.WriteToUDPAddrPort(reply, from)
}

func (s *udpServer) peer(a net.Addr) *udpPeer {
	ua, ok := a.(*net.UDPAddr)
	if !ok {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.peers[ua.AddrPort()]
}

// WriteTo never fails: a packet that cannot be sent is lost, as on UDP,
// and QUIC recovers.
func (s *udpServer) WriteTo(b []byte, to net.Addr) (int, error) {
	if u := s.peer(to); u != nil {
		u.write.Lock()
		defer u.write.Unlock()
		if err := u.p.Encode(b, u.send); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// udpLink is a client session on a socket of its own, connected to the
// server.
type udpLink struct {
	socket
	conn    net.Conn
	writeMu sync.Mutex
	server  net.Addr
	hello   []byte
	p       *session.Packets
	finish  func([]byte) error
	ready   atomic.Bool // the server hello arrived
}

func dialLink(hs *session.Client, conn net.Conn) (*udpLink, error) {
	if c, ok := conn.(*net.UDPConn); ok {
		sized(c)
	}
	hello, p, finish, err := hs.PacketHello()
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &udpLink{socket: conn, conn: conn, server: conn.RemoteAddr(), hello: hello, p: p, finish: finish}, nil
}

func (l *udpLink) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, err := l.conn.Read(b)
		if errors.Is(err, syscall.ECONNREFUSED) {
			continue // the server is not up (yet)
		}
		if err != nil {
			return 0, nil, err
		}
		pkt := b[:n]
		if !l.ready.Load() {
			l.ready.Store(l.finish(pkt) == nil)
			continue
		}
		if msg, ok := l.p.Decode(pkt); ok && len(msg) > 0 {
			return copy(b, msg), l.server, nil
		}
	}
}

func (l *udpLink) WriteTo(b []byte, _ net.Addr) (int, error) {
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	if !l.ready.Load() {
		if err := l.write(l.hello); err != nil {
			return 0, err
		}
	}
	if err := l.p.Encode(b, l.write); err != nil {
		return 0, err
	}
	return len(b), nil
}
func (l *udpLink) write(b []byte) error {
	_, err := l.conn.Write(b)
	return err
}
