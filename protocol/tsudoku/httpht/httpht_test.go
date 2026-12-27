// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 saba. Adapted for Splicore from tsudoku v2.0.0, see ../ORIGIN.md.

package httpht

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// TestPushOrder sends a conn's second push before anything else: it must
// still start the conn, and the bytes must come out in order.
func TestPushOrder(t *testing.T) {
	ht := NewServer("key", nil)
	srv := httptest.NewServer(ht)
	defer srv.Close()
	sid := [16]byte{1}
	post := func(kind byte, seq uint32, body string) int {
		tok := token{sid: sid, kind: kind, seq: seq}.encode(ht.key)
		resp, err := http.Post(srv.URL+"/p/"+tok, "", bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if post(kindPush, 1, "world") != 200 || post(kindPush, 0, "hello ") != 200 {
		t.Fatal("pushes refused")
	}
	c, _ := ht.Accept()
	got := make([]byte, 11)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello world" {
		t.Fatalf("%q, %v", got, err)
	}
	if post(kindPush, 1, "again") != 400 {
		t.Fatal("repeated push accepted")
	}
	c.Close()
	if post(kindPull, 1, "") != 404 { // a late pull must not revive the conn
		t.Fatal("pull after close")
	}
}

// slowFirst holds back the first push it carries.
type slowFirst struct {
	http.RoundTripper
	held atomic.Bool
}

func (s *slowFirst) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.ContentLength > 0 && !s.held.Swap(true) {
		time.Sleep(300 * time.Millisecond)
	}
	return s.RoundTripper.RoundTrip(r)
}

// TestSlowPush holds one push back while many small writes follow it: the
// pushes after it must wait, not overrun the server's window.
func TestSlowPush(t *testing.T) {
	ht := NewServer("key", nil)
	srv := httptest.NewServer(ht)
	defer srv.Close()
	d := newDialer(srv.URL+"/p", "key", &slowFirst{RoundTripper: http.DefaultTransport})
	c, _ := d.Dial()
	defer c.Close()
	want := bytes.Repeat([]byte("0123456789abcdef"), 4<<10)
	go func() {
		for b := want; len(b) > 0; b = b[1<<10:] {
			c.Write(b[:1<<10])
			time.Sleep(time.Millisecond)
		}
	}()
	s, err := ht.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	defer time.AfterFunc(5*time.Second, func() { s.Close() }).Stop() // a refused push stalls the conn
	got := make([]byte, len(want))
	if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("push: %v", err)
	}
}

// TestH3 carries a conn over HTTP/3, as to a CDN that speaks it.
func TestH3(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ht := NewServer("key", nil)
	srv := &http3.Server{Handler: ht, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}})}
	go srv.Serve(pc)
	defer srv.Close()

	at := pc.LocalAddr().String()
	d := NewH3Dialer("https://localhost/p", "key", func(ctx context.Context, network, _ string) (net.Conn, error) {
		return net.Dial(network, at)
	})
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	d.hc.Transport.(*http3.Transport).TLSClientConfig = &tls.Config{RootCAs: roots}
	c, _ := d.Dial()
	defer c.Close()
	want := bytes.Repeat([]byte("h3"), 300<<10)
	go c.Write(want)
	s, err := ht.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("push: %v", err)
	}
	go s.Write(want)
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("pull: %v", err)
	}
}

// The first push can fail authentication and close the carrier before
// pull 0 arrives. Neither it nor an in-flight push may reopen that session.
func TestTSudokuHTTPHTLateRequests(t *testing.T) {
	ht := NewServer("key", nil)
	defer ht.Close()
	srv := httptest.NewServer(ht)
	defer srv.Close()
	client := srv.Client()
	client.Timeout = 3 * time.Second
	sid := [16]byte{1}
	post := func(kind byte, seq uint32) int {
		t.Helper()
		tok := token{sid: sid, kind: kind, seq: seq}.encode(ht.key)
		resp, err := client.Post(srv.URL+"/"+tok, "", bytes.NewReader([]byte("hello")))
		if err != nil {
			t.Fatal("HTTPHT request failed")
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if post(kindPush, 0) != http.StatusOK {
		t.Fatal("first push rejected")
	}
	c, err := ht.Accept()
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if post(kindPull, 0) != http.StatusNotFound || post(kindPush, 1) != http.StatusNotFound {
		t.Fatal("late request reopened closed carrier")
	}
	if len(ht.accepts) != 0 {
		t.Fatal("unexpected second admission")
	}
	// Churn past the bounded history without filling the active backlog.
	for i := range backlog + 1 {
		sid[0]++
		if post(kindPush, 0) != http.StatusOK {
			t.Fatal("new session rejected", i)
		}
		c, err := ht.Accept()
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	if post(kindPull, 0) != http.StatusNotFound || len(ht.retired) != backlog {
		t.Fatal("closed session history did not rotate")
	}
}
