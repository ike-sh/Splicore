// SPDX-License-Identifier: GPL-3.0-or-later
// Handshake probe adapted from SUDOKU-ASCII/tsudoku v2.0.0 proxy/fallback.go, Copyright (C) 2026 saba.
package native

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/engine/relay"
	"github.com/ike-sh/Splicore/internal/splicore/engine/traffic"
	"github.com/ike-sh/Splicore/internal/splicore/ports"
	"github.com/ike-sh/Splicore/protocol/tsudoku/httpht"
)

type tsWeb struct {
	addr      string
	dial      ports.TargetDialer
	tunnel    *httpht.Server
	listener  *tsHTTPListener
	server    *http.Server
	transport *http.Transport
}

func (h *tsHandle) setupWeb(pub string, d ports.TargetDialer) {
	w := &h.web
	w.dial = d
	var fb http.Handler
	quiet := log.New(io.Discard, "", 0)
	if raw := h.s.Fallback; raw != "" {
		if !strings.Contains(raw, "://") {
			if strings.HasSuffix(raw, ":443") {
				raw = "https://" + raw
			} else {
				raw = "http://" + raw
			}
		}
		u, _ := url.Parse(raw)
		port := u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
		}
		w.addr = net.JoinHostPort(u.Hostname(), port)
		if h.s.HTTPHT {
			w.transport = &http.Transport{DialContext: d.DialContext, MaxIdleConns: 16, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second}
			fb = &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(u) }, Transport: w.transport, ErrorLog: quiet}
		}
	}
	if h.s.HTTPHT {
		w.tunnel = httpht.NewServer(pub, fb)
		w.listener = &tsHTTPListener{ctx: h.ctx, in: make(chan net.Conn)}
		w.server = &http.Server{Handler: w.tunnel, BaseContext: func(net.Listener) context.Context { return h.ctx }, ErrorLog: quiet, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 45 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	}
}
func (w *tsWeb) close() {
	if w.tunnel != nil {
		w.tunnel.Close()
		w.server.Close()
	}
	if w.transport != nil {
		w.transport.CloseIdleConnections()
	}
}
func (w *tsWeb) failed(ctx context.Context, c net.Conn, sent []byte) {
	c.SetReadDeadline(time.Time{})
	if w.tunnel != nil && tsIsHTTP(sent) {
		r := &tsReplay{Conn: traffic.Prefix(c, sent), done: make(chan struct{})}
		select {
		case w.listener.in <- r:
		case <-ctx.Done():
			return
		}
		select {
		case <-r.done:
		case <-ctx.Done():
		}
		return
	}
	if w.addr == "" {
		return
	}
	timeout, cancel := context.WithTimeout(ctx, 10*time.Second)
	target, err := w.dial.DialContext(timeout, "tcp", w.addr)
	cancel()
	if err == nil {
		relay.Join(ctx, traffic.Prefix(c, sent), target)
	}
}

type tsReplay struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *tsReplay) Close() error { c.once.Do(func() { close(c.done) }); return c.Conn.Close() }

type tsHTTPListener struct {
	ctx context.Context
	in  chan net.Conn
}

func (l *tsHTTPListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.in:
		return c, nil
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}
func (l *tsHTTPListener) Close() error   { return nil }
func (l *tsHTTPListener) Addr() net.Addr { return &net.TCPAddr{} }

const (
	tsProbeFirst = time.Second
	tsProbeIdle  = 3 * time.Second
	tsProbeMax   = 30 * time.Second
	tsMaxProbe   = 16 << 10
)

var errTSProbe = errors.New("tsudoku handshake too long")

type tsProbe struct {
	net.Conn
	sent    []byte
	start   time.Time
	decided bool
}

func (p *tsProbe) Read(b []byte) (int, error) {
	if p.decided {
		return p.Conn.Read(b)
	}
	if len(p.sent) >= tsMaxProbe {
		return 0, errTSProbe
	}
	t := time.Now().Add(tsProbeIdle)
	if len(p.sent) == 0 {
		t = p.start.Add(tsProbeFirst)
	}
	if end := p.start.Add(tsProbeMax); end.Before(t) {
		t = end
	}
	p.SetReadDeadline(t)
	n, err := p.Conn.Read(b[:min(len(b), tsMaxProbe-len(p.sent))])
	p.sent = append(p.sent, b[:n]...)
	return n, err
}

// pass ends recording once the handshake has succeeded.
func (p *tsProbe) pass() {
	p.decided, p.sent = true, nil
	p.SetReadDeadline(time.Time{})
}

var tsMethods = [][]byte{[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "),
	[]byte("DELETE "), []byte("OPTIONS "), []byte("PATCH ")}

func tsIsHTTP(b []byte) bool {
	for _, m := range tsMethods {
		if bytes.HasPrefix(b, m) {
			return true
		}
	}
	return false
}
