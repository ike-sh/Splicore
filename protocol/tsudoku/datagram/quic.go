// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 saba. Adapted for Splicore from tsudoku v2.0.0, see ../ORIGIN.md.

package datagram

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ike-sh/Splicore/protocol/tsudoku/session"
	"github.com/quic-go/quic-go"
)

// Over native UDP, as in juicity, each UDP association, and each TCP
// connection of DialTCP, is a QUIC stream on the one QUIC connection of a
// client, so a lost datagram is resent within a round trip rather than when
// the application times out. A stream starts with its kind, as a mux open
// does: mux.KindStream and the target address, then the TCP bytes; or
// mux.KindDatagram, then messages uint16be(len) | message, each a proxy
// datagram.
const (
	quicIdle   = 30 * time.Second // silence that ends a QUIC connection
	quicPacket = 1452             // the most quic-go sends: two datagrams either way
	alpn       = "tsudoku"
)

var quicConfig = &quic.Config{
	HandshakeIdleTimeout:    8 * time.Second,
	MaxIdleTimeout:          quicIdle,
	InitialPacketSize:       quicPacket,
	DisablePathMTUDiscovery: true, // a larger packet only takes more datagrams
	MaxIncomingStreams:      1 << 10,
	MaxIncomingUniStreams:   -1,
	EnableDatagrams:         true,
}

var (
	errCert = errors.New("proxy: QUIC certificate does not match the session")
)

// The QUIC server of a session presents a self-signed certificate for the
// Ed25519 key seeded by the session secret, which the client checks. So
// TLS authenticates the same ends as the session, with no CA or names.
func certificate(secret []byte) (*tls.Certificate, error) {
	k := ed25519.NewKeyFromSeed(secret)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1)},
		&x509.Certificate{SerialNumber: big.NewInt(1)}, k.Public(), k)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, nil
}

// TLS uses X25519 alone, without the post-quantum share that would spread
// the client's first flight over two packets: the session's own handshake
// is classical anyway.
var curves = []tls.CurveID{tls.X25519}

func (s *udpServer) tlsConfig() *tls.Config {
	return &tls.Config{
		NextProtos:             []string{alpn},
		CurvePreferences:       curves,
		SessionTicketsDisabled: true,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			u, _ := h.Context().Value(peerKey{}).(*udpPeer)
			if u == nil || s.peer(h.Conn.RemoteAddr()) != u {
				return nil, errCert
			}
			return certificate(u.p.Secret())
		},
	}
}

func (l *udpLink) tlsConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, // verified against the session instead
		NextProtos:         []string{alpn},
		CurvePreferences:   curves,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) != 1 {
				return errCert
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil || !ed25519.NewKeyFromSeed(l.p.Secret()).Public().(ed25519.PublicKey).Equal(c.PublicKey) {
				return errCert
			}
			return nil
		},
	}
}

type peerKey struct{}
type Listener struct {
	tr *quic.Transport
	ln *quic.Listener
	pc *udpServer
}

func Listen(pc *net.UDPConn, auth Authenticate, active func() bool, limit int) (*Listener, error) {
	u := newUDPServer(pc, auth, active, limit)
	tr := &quic.Transport{Conn: u, ConnContext: func(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
		peer := u.peer(info.RemoteAddr)
		if peer == nil || !active() {
			return nil, errCert
		}
		return context.WithValue(ctx, peerKey{}, peer), nil
	}}
	ln, err := tr.Listen(u.tlsConfig(), quicConfig)
	if err != nil {
		tr.Close()
		pc.Close()
		return nil, err
	}
	return &Listener{tr: tr, ln: ln, pc: u}, nil
}
func (l *Listener) Close() error {
	l.ln.Close()
	l.pc.Close()
	return l.tr.Close()
}
func (l *Listener) Accept(ctx context.Context) (*quic.Conn, Identity, error) {
	for {
		qc, err := l.ln.Accept(ctx)
		if err != nil {
			return nil, Identity{}, err
		}
		p, _ := qc.Context().Value(peerKey{}).(*udpPeer)
		if p != nil && p == l.pc.peer(qc.RemoteAddr()) && l.pc.active() && p.identity.Lifetime.Err() == nil && p.claimed.CompareAndSwap(false, true) {
			return qc, p.identity, nil
		}
		qc.CloseWithError(0, "")
	}
}

// Release closes one authenticated connection before retiring its exact
// address mapping. A delayed cleanup must never remove a new peer at that address.
func (l *Listener) Release(qc *quic.Conn) {
	p, _ := qc.Context().Value(peerKey{}).(*udpPeer)
	_ = qc.CloseWithError(0, "")
	if p == nil {
		return
	}
	key := p.addr.AddrPort()
	l.pc.mu.Lock()
	if l.pc.peers[key] == p {
		delete(l.pc.peers, key)
	}
	l.pc.mu.Unlock()
}

// Dial owns the protected, connected UDP socket until QUIC terminates.
func Dial(ctx context.Context, raw net.Conn, hs *session.Client) (*quic.Conn, error) {
	link, err := dialLink(hs, raw)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: link}
	cfg := quicConfig.Clone()
	cfg.KeepAlivePeriod = 12 * time.Second
	qc, err := tr.Dial(ctx, link.server, link.tlsConfig(), cfg)
	if err != nil {
		link.Close()
		tr.Close()
		return nil, err
	}
	go func() { <-qc.Context().Done(); link.Close(); tr.Close() }()
	return qc, nil
}

// Stream adapts bidirectional QUIC streams to net.Conn with a graceful half-close.
type Stream struct {
	*quic.Stream
	Conn *quic.Conn
	fin  atomic.Bool
	once sync.Once
}

func (c *Stream) LocalAddr() net.Addr  { return c.Conn.LocalAddr() }
func (c *Stream) RemoteAddr() net.Addr { return c.Conn.RemoteAddr() }
func (c *Stream) CloseWrite() error    { c.fin.Store(true); return c.Stream.Close() }
func (c *Stream) Close() error {
	c.once.Do(func() {
		c.CancelRead(0)
		if !c.fin.Load() {
			c.CancelWrite(0)
		}
	})
	return nil
}
