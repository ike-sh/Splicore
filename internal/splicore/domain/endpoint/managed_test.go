package endpoint_test

import (
	"testing"
	"time"

	E "github.com/ike-sh/Splicore/internal/splicore/domain/endpoint"
)

func TestManagedWireGuardPeerValidation(t *testing.T) {
	now := time.Now().UTC()
	c := valid(t)
	c.Managed = true
	c.Peers[0].AllowedIPs = []string{"10.55.1.0/24", "fd55::/64"}
	c, err := c.PrepareManaged(now)
	if err != nil {
		t.Fatal(err)
	}
	original := c.Peers[0]
	if !E.ValidPeerID(original.ID) || !original.CreatedAt.Equal(now) || !original.IsEnabled() {
		t.Fatal("missing defaults")
	}
	other := valid(t).Peers[0]
	psk, err := E.ParseSecret(other.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		action, id string
		change     E.PeerChange
	}{
		{"add", "", E.PeerChange{ID: "bad/ID", PublicKey: other.PublicKey, AllowedIPs: []string{"10.55.2.0/24"}}},
		{"add", "", E.PeerChange{ID: original.ID, PublicKey: other.PublicKey, AllowedIPs: []string{"10.55.2.0/24"}}},
		{"add", "", E.PeerChange{PublicKey: other.PublicKey, AllowedIPs: []string{"10.55.1.3/32"}}},
		{"add", "", E.PeerChange{PublicKey: other.PublicKey, AllowedIPs: []string{"fd55::/48"}}},
		{"add", "", E.PeerChange{PublicKey: original.PublicKey, AllowedIPs: []string{"10.55.2.0/24"}}},
		{"update", original.ID, E.PeerChange{AllowedIPs: []string{}}},
		{"update", original.ID, E.PeerChange{PublicKey: other.PublicKey}},
		{"rotate", original.ID, E.PeerChange{PreSharedKey: &psk, ClearPSK: true}},
		{"rotate", original.ID, E.PeerChange{AllowedIPs: []string{"10.55.2.0/24"}}},
		{"disable", original.ID, E.PeerChange{ClearPSK: true}},
		{"remove", "missing", E.PeerChange{}},
		{"update", original.ID, E.PeerChange{Policy: &E.PeerPolicy{Deny: []string{"10.0.0.1/8"}}}},
	} {
		if _, _, err := c.ChangePeer(tc.action, tc.id, tc.change, now); err == nil {
			t.Errorf("bad %s admitted", tc.action)
		}
	}
	next, _, err := c.ChangePeer("disable", original.ID, E.PeerChange{}, now)
	if err != nil || next.Peers[0].IsEnabled() || !original.IsEnabled() || len(next.ActivePeers()) != 0 {
		t.Fatal("disable mutated original")
	}
	next.Peers[0].AllowedIPs[0] = "mutated"
	if c.Peers[0].AllowedIPs[0] != "10.55.1.0/24" {
		t.Fatal("shared peer slice")
	}
	next, _, err = c.ChangePeer("rotate", original.ID, E.PeerChange{PreSharedKey: &psk}, now)
	if err != nil || !next.Peers[0].PreSharedKey.Present() || next.Peers[0].PublicKey != original.PublicKey {
		t.Fatal("PSK-only rotation failed")
	}
	next, _, err = next.ChangePeer("rotate", original.ID, E.PeerChange{ClearPSK: true}, now)
	if err != nil || next.Peers[0].PreSharedKey.Present() {
		t.Fatal("PSK not cleared")
	}
}
