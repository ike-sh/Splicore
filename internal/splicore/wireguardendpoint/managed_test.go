//go:build with_gvisor

package wireguardendpoint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
	"github.com/ike-sh/Splicore/internal/splicore/underlay"
)

func managedTestStart(t *testing.T, c E.WireGuard) *Endpoint {
	t.Helper()
	e, err := New(t.Context(), c, Options{Dispatcher: &echoDispatcher{}, Underlay: underlay.New()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	if err = e.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	return e
}

// Each probe reuses exactly the original TCP stream and UDP association.
// Creating replacement clients on a failed read would hide interruptions.
type livePeer struct {
	c    net.Conn
	p    net.PacketConn
	addr *net.UDPAddr
}

func connectManaged(t *testing.T, client *Endpoint) livePeer {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	remote := access.Endpoint{Host: "10.66.0.1", Port: 5100}
	c, err := client.DialContext(ctx, remote)
	if err != nil {
		status := client.Status()
		p := status.Peers[0]
		t.Fatalf("TCP setup: %v, client=%v listen=%d handshake=%t tx=%d rx=%d queued=%d", err, status.Addresses, status.ListenPort, !p.LastHandshake.IsZero(), p.TXBytes, p.RXBytes, status.QueuedPackets)
	}
	t.Cleanup(func() { _ = c.Close() })
	p, err := client.ListenPacket(ctx, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return livePeer{c, p, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("10.66.0.1:5100"))}
}

func (p livePeer) check(t *testing.T, seq int) {
	t.Helper()
	msg := fmt.Appendf(nil, "round-%03d", seq)
	deadline := time.Now().Add(4 * time.Second)
	_ = p.c.SetDeadline(deadline)
	_ = p.p.SetDeadline(deadline)
	if _, err := p.c.Write(msg); err != nil {
		t.Fatal(seq, "TCP write", err)
	}
	buf := make([]byte, len(msg)+1)
	if _, err := io.ReadFull(p.c, buf[:len(msg)]); err != nil || !bytes.Equal(buf[:len(msg)], msg) {
		t.Fatal(seq, "TCP reply", err)
	}
	if _, err := p.p.WriteTo(msg, p.addr); err != nil {
		t.Fatal(seq, "UDP write", err)
	}
	if n, src, err := p.p.ReadFrom(buf); err != nil || !bytes.Equal(buf[:n], msg) || src.String() != p.addr.String() {
		t.Fatal(seq, "UDP reply", err)
	}
}

func (original livePeer) checkRevoked(t *testing.T) {
	t.Helper()
	if err := original.p.SetDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := original.p.WriteTo([]byte("stale"), original.addr); err != nil {
		t.Fatal(err)
	}
	var timeout net.Error
	if n, _, err := original.p.ReadFrom(make([]byte, 64)); n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatal("revoked UDP access", n, err)
	}
	if err := original.c.SetDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := original.c.Write([]byte("stale")); err == nil {
		if n, err := original.c.Read(make([]byte, 64)); n != 0 || err == nil {
			t.Fatal("revoked TCP access", n, err)
		}
	}
}

func TestManagedWireGuardTenLivePeers(t *testing.T) {
	sk, pk := testKeys(t)
	config := E.WireGuard{Tag: "managed", Managed: true, PrivateKey: sk, Addresses: []string{"10.66.0.1/32"}}
	var keys []E.Secret
	for i := 0; i < 11; i++ {
		key, pub := testKeys(t)
		keys = append(keys, key)
		config.Peers = append(config.Peers, E.WireGuardPeer{ID: fmt.Sprintf("peer-%d", i), PublicKey: pub, AllowedIPs: []string{fmt.Sprintf("10.66.0.%d/32", i+2)}})
	}
	config.Peers[9].PreSharedKey, _ = testKeys(t)
	extra := config.Peers[10]
	config.Peers = config.Peers[:10]
	server := managedTestStart(t, config)
	port := server.Status().ListenPort
	dev := server.device
	var live []livePeer
	dial := func(i int, k, psk E.Secret) livePeer {
		client := managedTestStart(t, E.WireGuard{Tag: "client", PrivateKey: k, Addresses: []string{fmt.Sprintf("10.66.0.%d/32", i+2)}, Peers: []E.WireGuardPeer{{PublicKey: pk, PreSharedKey: psk, Endpoint: net.JoinHostPort("127.0.0.1", itoa(port)), AllowedIPs: []string{"10.66.0.1/32"}}}})
		defer func() {
			if t.Failed() {
				status := server.Status()
				for _, p := range status.Peers {
					if p.ID == fmt.Sprintf("peer-%d", i) {
						t.Logf("server=%d peer=%s handshake=%t tx=%d rx=%d queued=%d", status.ListenPort, p.ID, !p.LastHandshake.IsZero(), p.TXBytes, p.RXBytes, status.QueuedPackets)
					}
				}
			}
		}()
		return connectManaged(t, client)
	}
	for i := range 10 {
		live = append(live, dial(i, keys[i], config.Peers[i].PreSharedKey))
	}
	check := func(round int) {
		t.Helper()
		if server.device != dev || server.Status().ListenPort != port {
			t.Fatal("endpoint was replaced")
		}
		for i, peer := range live {
			peer.check(t, round*100+i)
		}
	}
	change := func(action, id string, req E.PeerChange) {
		t.Helper()
		// Exercise unaffected connections inside the commit window, before the
		// new route is published, as well as after ChangePeer returns.
		if _, err := server.ChangePeer(t.Context(), action, id, req, func(state ManagedState) error {
			for i, peer := range live {
				if fmt.Sprintf("peer-%d", i) != id {
					peer.check(t, int(state.Revision)*1000+i)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(action, id, err)
		}
	}
	check(0)
	// Exercise the outbound direction on the managed device as well.
	transferUDP(t, server, "10.66.0.2", 128)
	transferTCP(t, server, "10.66.0.2")
	change("add", "", E.PeerChange{ID: extra.ID, PublicKey: extra.PublicKey, AllowedIPs: extra.AllowedIPs})
	eleventh := dial(10, keys[10], extra.PreSharedKey)
	eleventh.check(t, 11)
	check(1)
	sentinel := errors.New("commit failed")
	before := server.Status()
	if _, err := server.ChangePeer(t.Context(), "remove", extra.ID, E.PeerChange{}, func(ManagedState) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatal("missing commit failure", err)
	}
	if after := server.Status(); after.Revision != before.Revision || len(after.Peers) != 11 {
		t.Fatal("rollback lost committed state")
	}
	check(2)
	retired := server.managed.lookup(netip.MustParseAddr("10.66.0.12"))
	change("disable", extra.ID, E.PeerChange{})
	if server.managed.lookup(netip.MustParseAddr("10.66.0.12")) != nil || server.Status().Peers[10].Enabled {
		t.Fatal("disabled peer retained route")
	}
	select {
	case <-retired.device.done:
	default:
		t.Fatal("old IP stack still open")
	}
	eleventh.checkRevoked(t)
	check(3)
	change("enable", extra.ID, E.PeerChange{})
	reenabled := dial(10, keys[10], extra.PreSharedKey)
	reenabled.check(t, 41)
	check(4)
	newKey, newPub := testKeys(t)
	change("rotate", extra.ID, E.PeerChange{PublicKey: newPub})
	reenabled.checkRevoked(t)
	rotated := dial(10, newKey, extra.PreSharedKey)
	rotated.check(t, 51)
	if s := server.Status().Peers[10]; s.ID != extra.ID || s.CreatedAt != before.Peers[10].CreatedAt || s.PublicKey != newPub {
		t.Fatal("identity changed during key rotation")
	}
	check(5)
	change("update", extra.ID, E.PeerChange{AllowedIPs: []string{"10.66.0.20/32", "fd66::14/128"}})
	if _, ok := server.peerFor(netip.MustParseAddr("10.66.0.12")); ok {
		t.Fatal("stale IPv4 route")
	}
	if k, ok := server.peerFor(netip.MustParseAddr("fd66::14")); !ok || k != newPub {
		t.Fatal("missing IPv6 route")
	}
	check(6)
	change("remove", extra.ID, E.PeerChange{})
	check(7)
	// Changing just the PSK must revoke the negotiated session immediately.
	// Reuse the same client key and address for the new handshake.
	beforePSK := server.Status().Peers[9]
	newPSK, _ := testKeys(t)
	change("rotate", "peer-9", E.PeerChange{PreSharedKey: &newPSK})
	live[9].checkRevoked(t)
	live[9] = dial(9, keys[9], newPSK)
	check(8)
	if s := server.Status().Peers[9]; s.ID != beforePSK.ID || s.PublicKey != beforePSK.PublicKey || s.CreatedAt != beforePSK.CreatedAt {
		t.Fatal("identity changed during PSK rotation")
	}
	// Removing one of the original ten must leave the other nine intact.
	change("remove", "peer-9", E.PeerChange{})
	live[9].checkRevoked(t)
	live = live[:9]
	check(9)
	transferUDP(t, server, "10.66.0.2", 128)
	transferTCP(t, server, "10.66.0.2")
}

func TestManagedWireGuardEmptyAndConcurrent(t *testing.T) {
	private, _ := testKeys(t)
	_, public := testKeys(t)
	e := managedTestStart(t, E.WireGuard{Tag: "managed", Managed: true, PrivateKey: private, Addresses: []string{"10.66.0.1/32"}, Peers: []E.WireGuardPeer{}})
	if e.device != nil || e.Status().State != Created {
		t.Fatal("empty endpoint should be idle")
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			_, err := e.ChangePeer(context.Background(), "add", "", E.PeerChange{ExpectedRevision: 1, ID: "phone", PublicKey: public, AllowedIPs: []string{"10.66.0.2/32"}}, nil)
			errs <- err
		})
	}
	wg.Wait()
	if (<-errs == nil) == (<-errs == nil) || e.Status().State != Active || e.Status().Revision != 2 {
		t.Fatal("stale update was accepted or activation failed")
	}
	if _, err := e.ChangePeer(t.Context(), "remove", "phone", E.PeerChange{ExpectedRevision: 2}, nil); err != nil {
		t.Fatal(err)
	}
	if e.device != nil || e.Status().UDPResources != 0 || e.Status().State != Created {
		t.Fatal("last peer did not release endpoint")
	}
}

func TestManagedWireGuardReassignmentAndPolicy(t *testing.T) {
	sk, pk := testKeys(t)
	first, key := testKeys(t)
	other, otherKey := testKeys(t)
	second, newKey := testKeys(t)
	ip := netip.MustParseAddr("10.66.0.2")
	source := netip.AddrPortFrom(ip, 42142)
	server := managedTestStart(t, E.WireGuard{Tag: "managed", Managed: true, PrivateKey: sk, Addresses: []string{"10.66.0.1/32", "fd66::1/128"}, Peers: []E.WireGuardPeer{
		{ID: "old", PublicKey: key, AllowedIPs: []string{"10.66.0.2/32", "fd66::2/128"}},
		{ID: "other", PublicKey: otherKey, AllowedIPs: []string{"10.66.0.3/32", "fd66::3/128"}},
	}})
	dial := func(private E.Secret, host, v6 string) *Endpoint {
		return managedTestStart(t, E.WireGuard{Tag: "client", PrivateKey: private, Addresses: []string{host + "/32", v6 + "/128"}, Peers: []E.WireGuardPeer{{PublicKey: pk, Endpoint: net.JoinHostPort("127.0.0.1", itoa(server.Status().ListenPort)), AllowedIPs: []string{"10.66.0.1/32", "fd66::1/128"}}}})
	}
	old := dial(first, "10.66.0.2", "fd66::2")
	original := connectManaged(t, old)
	original.check(t, 1)
	transferUDP(t, old, "fd66::1", 128)
	unaffected := connectManaged(t, dial(other, "10.66.0.3", "fd66::3"))
	previous := server.managed.lookup(ip)
	if _, ok := previous.admit(t.Context(), source, netip.MustParseAddrPort("10.66.0.3:443")); ok {
		t.Fatal("lateral access allowed")
	}
	if _, err := server.ChangePeer(t.Context(), "remove", "old", E.PeerChange{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := server.ChangePeer(t.Context(), "add", "", E.PeerChange{ID: "new", PublicKey: newKey, AllowedIPs: []string{"10.66.0.2/32", "fd66::2/128"}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := previous.admit(t.Context(), source, original.addr.AddrPort()); ok {
		t.Fatal("retired identity admitted after reassignment")
	}
	fresh := dial(second, "10.66.0.2", "fd66::2")
	connectManaged(t, fresh).check(t, 2)
	transferTCP(t, fresh, "fd66::1")
	original.checkRevoked(t)
	unaffected.check(t, 3)
	policy := &E.PeerPolicy{PublicOnly: true, Deny: []string{"8.8.8.8/32"}, Allow: []string{"8.0.0.0/8", "2606:4700::/32"}}
	if _, err := server.ChangePeer(t.Context(), "update", "new", E.PeerChange{Policy: policy}, nil); err != nil {
		t.Fatal(err)
	}
	active := server.managed.lookup(ip)
	for _, dst := range []string{"10.66.0.3", "10.66.0.1", "127.0.0.1", "169.254.169.254", "100.100.100.200", "fd00:ec2::254", "::1", "8.8.8.8", "1.1.1.1"} {
		if _, ok := active.admit(t.Context(), source, netip.AddrPortFrom(netip.MustParseAddr(dst), 443)); ok {
			t.Fatal("policy allowed", dst)
		}
	}
	for _, dst := range []string{"8.8.4.4", "2606:4700:4700::1111"} {
		ctx, ok := active.admit(t.Context(), source, netip.AddrPortFrom(netip.MustParseAddr(dst), 443))
		id, found := PeerIdentity(ctx)
		if !ok || !found || id.PeerID != "new" || id.PeerPublicKey != newKey {
			t.Fatal("policy rejected or misattributed", dst)
		}
	}
	unaffected.check(t, 4)
}

func TestManagedWireGuardIndependentPeer(t *testing.T) {
	private, public := testKeys(t)
	psk, _ := testKeys(t)
	addresses := []string{"10.34.0.1/32", "fd34::1/128"}
	peerIPs := []string{"10.34.0.2/32", "fd34::2/128"}
	host := []string{"10.34.0.2", "fd34::2"}
	first := startOracle(t, public, host, addresses, E.EncodeKey(psk.Reveal()), 0)
	addr := net.JoinHostPort("127.0.0.1", itoa(first.ListenPort))
	server := managedTestStart(t, E.WireGuard{Tag: "independent", Managed: true, PrivateKey: private, Addresses: addresses, Peers: []E.WireGuardPeer{}})
	if _, err := server.ChangePeer(t.Context(), "add", "", E.PeerChange{ID: "client", Endpoint: &addr, PreSharedKey: &psk, PublicKey: first.PublicKey, AllowedIPs: peerIPs}, nil); err != nil {
		t.Fatal(err)
	}
	port := server.Status().ListenPort
	first.endpoint(t, port)
	exchange := func(peer *oracle) {
		t.Helper()
		for _, ip := range host {
			oracleTCP(t, server, ip)
			oracleUDP(t, server, ip)
		}
		for _, ip := range []string{"10.34.0.1", "fd34::1"} {
			peer.dial(t, "tcp", ip, false)
			peer.dial(t, "udp", ip, false)
		}
	}
	exchange(first)
	nextPrivate, nextPublic := testKeys(t)
	req := E.ServerRotation{PrivateKey: nextPrivate, ExpectedRevision: server.Status().Revision}
	if server.RotateServerKey(t.Context(), req, nil) == nil {
		t.Fatal("missing confirmation accepted")
	}
	req.ConfirmAllPeers = "independent"
	if err := server.RotateServerKey(t.Context(), req, nil); err != nil {
		t.Fatal(err)
	}
	if server.Status().ListenPort != port {
		t.Fatal("server rotation moved listener")
	}
	first.dial(t, "udp", "10.34.0.1", true)
	second := startOracle(t, nextPublic, host, addresses, E.EncodeKey(psk.Reveal()), 0)
	second.endpoint(t, port)
	if _, err := server.ChangePeer(t.Context(), "rotate", "client", E.PeerChange{PublicKey: second.PublicKey}, nil); err != nil {
		t.Fatal(err)
	}
	endpoint := net.JoinHostPort("127.0.0.1", itoa(second.ListenPort))
	if _, err := server.ChangePeer(t.Context(), "update", "client", E.PeerChange{Endpoint: &endpoint}, nil); err != nil {
		t.Fatal(err)
	}
	exchange(second)
	if _, err := server.ChangePeer(t.Context(), "disable", "client", E.PeerChange{}, nil); err != nil {
		t.Fatal(err)
	}
	second.dial(t, "udp", "10.34.0.1", true)
}

func TestManagedWireGuardUnverifiedCommitStopsAdmission(t *testing.T) {
	private, _ := testKeys(t)
	_, key := testKeys(t)
	e := managedTestStart(t, E.WireGuard{Managed: true, Tag: "sealed", PrivateKey: private, Addresses: []string{"10.66.0.1/32"}, Peers: []E.WireGuardPeer{{ID: "client", PublicKey: key, AllowedIPs: []string{"10.66.0.2/32"}}}})
	cause := identity.Err(identity.StorageIntegrityUnverified, "unverified witness")
	if _, err := e.ChangePeer(t.Context(), "remove", "client", E.PeerChange{}, func(ManagedState) error { return cause }); !errors.Is(err, cause) {
		t.Fatal("unexpected failure", err)
	}
	if _, ok := e.peerFor(netip.MustParseAddr("10.66.0.2")); ok {
		t.Fatal("indeterminate state admitted traffic")
	}
	select {
	case <-e.done:
	case <-time.After(3 * time.Second):
		t.Fatal("failed to join the unverified endpoint")
	}
	if status := e.Status(); status.State != Closed || status.UDPResources != 0 || status.QueuedPackets != 0 {
		t.Fatal("unverified endpoint retained resources")
	}
}

// Withdraw a route while saving its replacement. Neither prefix may become an
// ordinary outbound destination, even when the write is rolled back.
func TestManagedWireGuardCommitIsolation(t *testing.T) {
	private, _ := testKeys(t)
	_, first := testKeys(t)
	_, second := testKeys(t)
	disabled := false
	server := managedTestStart(t, E.WireGuard{Tag: "managed", Managed: true, PrivateKey: private, Addresses: []string{"10.66.0.1/32", "fd66::1/128"}, Peers: []E.WireGuardPeer{
		{ID: "one", PublicKey: first, AllowedIPs: []string{"10.66.0.2/32"}},
		{ID: "two", PublicKey: second, Enabled: &disabled, AllowedIPs: []string{"10.67.0.0/24", "fd67::/64"}},
	}})
	source := netip.MustParseAddrPort("10.66.0.2:30123")
	one := server.managed.lookup(source.Addr())
	check := func(dst string, want bool) {
		t.Helper()
		_, ok := one.admit(t.Context(), source, netip.AddrPortFrom(netip.MustParseAddr(dst), 443))
		if ok != want {
			t.Errorf("admission to %s = %t, want %t", dst, ok, want)
		}
	}
	old := netip.MustParseAddr("10.67.0.2")
	check("10.67.0.2", false)
	check("fd67::2", false)
	if server.managed.lookup(old) != nil {
		t.Fatal("disabled peer has an active route")
	}
	if _, err := server.ChangePeer(t.Context(), "enable", "two", E.PeerChange{}, nil); err != nil {
		t.Fatal(err)
	}
	before := server.managed.lookup(old)
	if before == nil {
		t.Fatal("missing enabled route")
	}
	rev := server.Status().Revision
	abort := errors.New("abort")
	_, err := server.ChangePeer(t.Context(), "update", "two", E.PeerChange{AllowedIPs: []string{"10.68.0.0/24", "fd68::/64"}}, func(ManagedState) error {
		check("10.67.0.2", false)
		check("fd67::2", false)
		check("10.68.0.2", false)
		check("fd68::2", false)
		check("10.69.0.2", true)
		if server.managed.lookup(old) != nil || server.managed.lookup(netip.MustParseAddr("10.68.0.2")) != nil {
			t.Error("in-flight peer became routable")
		}
		// A dispatcher can dial back through this endpoint. Retirement joins
		// dispatchers while holding the mutation lock, so dials cannot take it.
		result := make(chan error, 1)
		go func() {
			packet, err := server.ListenPacket(t.Context(), access.Endpoint{Host: "10.66.0.2", Port: 5100})
			if err == nil {
				err = packet.Close()
			}
			result <- err
		}()
		select {
		case err := <-result:
			if err != nil {
				t.Error("unaffected peer dial", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("unrelated peer blocked behind commit")
		}
		return abort
	})
	if !errors.Is(err, abort) || server.Status().Revision != rev || server.managed.lookup(old) != before {
		t.Fatal("failed update changed the active generation", err)
	}
	check("10.67.0.2", false)
	check("10.68.0.2", true)
	if _, err = server.ChangePeer(t.Context(), "disable", "two", E.PeerChange{}, nil); err != nil {
		t.Fatal(err)
	}
	check("10.67.0.2", false)
	if _, err = server.ChangePeer(t.Context(), "remove", "two", E.PeerChange{}, nil); err != nil {
		t.Fatal(err)
	}
	check("10.67.0.2", true)
}
