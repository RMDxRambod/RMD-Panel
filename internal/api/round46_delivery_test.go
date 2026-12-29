package api

import (
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 46: a sub-reseller client on a shared parent/admin
// node (explicit AllowedNodeIDs assignment) got its Primary
// on web/miniapp (secondary_dns.go) but nothing from API
// v1/v2 -- the API resolver had no allowed map. Secondary
// stays empty in every shape.
func TestRound46APISubResellerSharedNodePrimary(t *testing.T) {
	mk := func(allowed map[string]map[string]bool,
		gw *database.Gateway, nodeEnabled bool) *deliveryResolver {
		if gw == nil {
			// Shared admin/parent node: no reseller owner.
			gw = &database.Gateway{ID: "gw", Enabled: true,
				ApprovalStatus: database.GatewayApproved,
				ServerIP:       "45.33.20.9",
				LastReportedIP: "45.33.20.9",
				// A distinct second address must still
				// never be handed out as Secondary.
				LastReportedSecondaryIP: "45.33.20.10"}
		}
		return &deliveryResolver{
			gateways: map[string]*database.Gateway{"gw": gw},
			nodes: map[string]*database.LogicalNode{
				"shared": {ID: "shared", GatewayID: "gw",
					Enabled: nodeEnabled}},
			// Own mode: without the explicit assignment the
			// owner filter refuses this node entirely.
			modes:   map[string]string{"sub": database.NodeModeOwn},
			allowed: allowed,
		}
	}
	client := &database.Client{NodeID: "shared",
		OwnerResellerID: "sub"}

	// Explicitly assigned shared node: Primary, Secondary "".
	assigned := map[string]map[string]bool{
		"sub": {"shared": true}}
	if p, s := mk(assigned, nil, true).pair(client); p != "45.33.20.9" || s != "" {
		t.Fatalf("assigned shared node pair = %q/%q, want Primary/empty", p, s)
	}
	// No assignment: own-mode owner filter still refuses.
	if p, s := mk(nil, nil, true).pair(client); p != "" || s != "" {
		t.Fatalf("unassigned node leaked = %q/%q", p, s)
	}
	// Assignment to a DIFFERENT node does not share this one.
	other := map[string]map[string]bool{"sub": {"other": true}}
	if p, s := mk(other, nil, true).pair(client); p != "" || s != "" {
		t.Fatalf("other-node assignment leaked = %q/%q", p, s)
	}
	// Assignment never bypasses node/gateway safety gates.
	if p, s := mk(assigned, nil, false).pair(client); p != "" || s != "" {
		t.Fatalf("disabled node advertised = %q/%q", p, s)
	}
	unapproved := &database.Gateway{ID: "gw", Enabled: true,
		ApprovalStatus: "pending", ServerIP: "45.33.20.9"}
	if p, s := mk(assigned, unapproved, true).pair(client); p != "" || s != "" {
		t.Fatalf("unapproved gateway advertised = %q/%q", p, s)
	}
}
