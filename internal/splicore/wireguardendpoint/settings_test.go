//go:build with_gvisor

package wireguardendpoint

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/ike-sh/Splicore/internal/splicore/domain/access"
	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
	"github.com/ike-sh/Splicore/internal/splicore/domain/identity"
)

func TestManagedWireGuardSettingsRollback(t *testing.T) {
	ctx := t.Context()
	sk, pk := testKeys(t)
	key, pub := testKeys(t)
	server := managedTestStart(t, E.WireGuard{Tag: "server", Managed: true, PrivateKey: sk, Addresses: []string{"10.66.0.1/32"}, Peers: []E.WireGuardPeer{{ID: "phone", PublicKey: pub, AllowedIPs: []string{"10.66.0.2/32"}}}})
	port := server.Status().ListenPort
	client := managedTestStart(t, E.WireGuard{Tag: "client", PrivateKey: key, Addresses: []string{"10.66.0.2/32"}, Peers: []E.WireGuardPeer{{PublicKey: pk, Endpoint: net.JoinHostPort("127.0.0.1", itoa(port)), AllowedIPs: []string{"10.66.0.1/32"}}}})
	live := connectManaged(t, client)
	live.check(t, 1)
	save := func(ManagedState) error { return nil }
	if err := server.UpdateManaged(ctx, E.EndpointUpdate{ExpectedRevision: 1, ListenPort: &port}, save); err != nil {
		t.Fatal(err)
	}
	before := server.ManagedState()
	if before.Revision != 2 || before.Config.ListenPort != port {
		t.Fatal("pinning the assigned port failed")
	}
	live.check(t, 2)
	unexpected := func(ManagedState) error { t.Fatal("unexpected commit"); return nil }
	occupied := E.EndpointUpdate{ExpectedRevision: 2, ListenPort: new(client.Status().ListenPort)}
	var problem *identity.Error
	if err := server.UpdateManaged(ctx, occupied, unexpected); !errors.As(err, &problem) || problem.Code != identity.PortConflict {
		t.Fatal("busy port did not fail before commit", err)
	}
	change := E.EndpointUpdate{ExpectedRevision: 2, ListenPort: new(0), MTU: new(1350), Addresses: []string{"10.66.0.10/32"}}
	abort := errors.New("abort")
	err := server.UpdateManaged(ctx, change, func(next ManagedState) error {
		if next.Revision != 3 || !next.StartRequested || next.Config.MTU != 1350 || next.Config.ListenPort != 0 {
			t.Fatal("incorrect staged state")
		}
		live.check(t, 3)
		return abort
	})
	if !errors.Is(err, abort) || server.bind.reserved != nil {
		t.Fatal("failed update retained staged resources", err)
	}
	if err = server.DeleteManaged(ctx, E.EndpointDelete{ExpectedRevision: 2}, func() error { return abort }); !errors.Is(err, abort) {
		t.Fatal("unexpected delete outcome", err)
	}
	if !reflect.DeepEqual(server.ManagedState(), before) || server.Status().ListenPort != port {
		t.Fatal("failed mutation changed the endpoint")
	}
	live.check(t, 4)
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(server.UpdateManaged(ctx, change, unexpected), context.Canceled) {
		t.Fatal("canceled request accepted")
	}
	if err = server.UpdateManaged(t.Context(), E.EndpointUpdate{ExpectedRevision: 2, ListenPort: &port}, unexpected); err != nil || server.Status().Revision != 2 {
		t.Fatal("no-op changed revision", err)
	}
	unverified := identity.Err(identity.StorageIntegrityUnverified, "witness")
	if err = server.DeleteManaged(t.Context(), E.EndpointDelete{ExpectedRevision: 2}, func() error { return unverified }); !errors.Is(err, unverified) {
		t.Fatal(err)
	}
	if _, ok := server.peerFor(netip.MustParseAddr("10.66.0.2")); ok {
		t.Fatal("unverified delete admitted traffic")
	}
	select {
	case <-server.done:
	case <-time.After(3 * time.Second):
		t.Fatal("unverified delete retained the listener")
	}
}

func TestManagedWireGuardEndpointUpdate(t *testing.T) {
	sk, pk := testKeys(t)
	host := []string{"10.34.0.2", "fd34::2"}
	allowed := []string{"10.34.0.1/32", "fd34::1/128", "10.34.0.3/32", "fd34::3/128"}
	peer := startOracle(t, pk, host, allowed, "", 0)
	server := managedTestStart(t, E.WireGuard{Tag: "server", Managed: true, PrivateKey: sk, Addresses: allowed[:2], Peers: []E.WireGuardPeer{{
		ID: "peer", PublicKey: peer.PublicKey, Endpoint: net.JoinHostPort("127.0.0.1", itoa(peer.ListenPort)), AllowedIPs: []string{"10.34.0.2/32", "fd34::2/128"},
	}}})
	dev, oldPort := server.device, server.Status().ListenPort
	peer.endpoint(t, oldPort)
	peer.dial(t, "tcp", "10.34.0.1", false)
	peer.dial(t, "udp", "fd34::1", false)
	save := func(ManagedState) error { return nil }
	update := func(change E.EndpointUpdate) {
		t.Helper()
		change.ExpectedRevision = server.Status().Revision
		if err := server.UpdateManaged(t.Context(), change, save); err != nil {
			t.Fatal(err)
		}
		if server.device != dev || server.Status().UDPResources != 1 {
			t.Fatal("replaced device or missing active listener")
		}
	}
	oldLink := server.managed.table.Load().links["peer"]
	update(E.EndpointUpdate{ListenPort: &oldPort})
	update(E.EndpointUpdate{ListenPort: new(0)})
	port := server.Status().ListenPort
	if port == oldPort || port == 0 || oldLink != server.managed.table.Load().links["peer"] {
		t.Fatal("port edit failed or unnecessarily retired peer stack")
	}
	released, err := net.ListenPacket("udp", net.JoinHostPort("::", itoa(oldPort)))
	if err != nil {
		t.Fatal("old port still occupied", err)
	}
	_ = released.Close()
	peer.endpoint(t, port)
	peer.dial(t, "udp", "10.34.0.1", false)
	update(E.EndpointUpdate{Addresses: allowed[2:], MTU: new(1380)})
	if server.Status().ListenPort != port || server.tun.innerMTU() != 1380 {
		t.Fatal("address/MTU update moved port or retained old MTU")
	}
	for i, ip := range host {
		_, local, link, err := server.target(t.Context(), access.Endpoint{Host: ip, Port: 12345})
		if err != nil || link == oldLink || link.device.innerMTU() != 1380 || local != netip.MustParsePrefix(allowed[i+2]).Addr() {
			t.Fatal("stale tunnel stack or source address", err)
		}
		oracleTCP(t, server, ip)
		oracleUDP(t, server, ip)
		peer.dial(t, "tcp", local.String(), false)
		peer.dial(t, "udp", local.String(), false)
	}
}

func TestManagedWireGuardSettingsConcurrent(t *testing.T) {
	key, _ := testKeys(t)
	_, pub := testKeys(t)
	server := managedTestStart(t, E.WireGuard{Tag: "race", Managed: true, PrivateKey: key, MTU: 1301, Addresses: []string{"10.66.0.1/32"}, Peers: []E.WireGuardPeer{{ID: "client", PublicKey: pub, AllowedIPs: []string{"10.66.0.2/32"}}}})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ready, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ctx.Err() == nil; i++ {
			_, local, link, err := server.target(ctx, access.Endpoint{Host: "10.66.0.2", Port: 1234})
			if i == 0 {
				close(ready)
			}
			if err == nil && (link == nil || local != link.addresses[0] || local.As4()[3] != byte(link.device.innerMTU()-1300)) {
				t.Error("mixed address and MTU generations")
				return
			}
		}
	}()
	<-ready
	save := func(ManagedState) error { return nil }
	for i := range 8 {
		n := 3 + i%2
		req := E.EndpointUpdate{ExpectedRevision: server.Status().Revision, Addresses: []string{"10.66.0." + itoa(n) + "/32"}, MTU: new(1300 + n)}
		if err := server.UpdateManaged(ctx, req, save); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	<-done
	rev := server.Status().Revision
	errs := make(chan error, 2)
	go func() {
		errs <- server.UpdateManaged(t.Context(), E.EndpointUpdate{ExpectedRevision: rev, MTU: new(1400)}, save)
	}()
	go func() {
		_, err := server.ChangePeer(t.Context(), "update", "client", E.PeerChange{ExpectedRevision: rev, Name: new("alpha")}, save)
		errs <- err
	}()
	a, b := <-errs, <-errs
	if (a == nil) == (b == nil) || server.Status().Revision != rev+1 {
		t.Fatal("expected exactly one successful mutation", a, b)
	}
	if err, ok := errors.AsType[*identity.Error](errors.Join(a, b)); !ok || err.Code != identity.Conflict || err.Current != rev+1 {
		t.Fatal("stale operation did not report current revision")
	}
}
