package web

import (
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 33: explicit admin assignment shares a node with a
// sub-reseller whatever the mode/owner.
func TestRound33AssignedNodeSharedWithSubReseller(t *testing.T) {
	reseller := &database.Reseller{ID: "sub1",
		NodeMode:       database.NodeModeOwn,
		AllowedNodeIDs: []string{"node-parent"}}
	nodes := []database.LogicalNode{
		{ID: "node-parent", GatewayID: "gw-parent", Enabled: true},
		{ID: "node-other", GatewayID: "gw-other", Enabled: true},
	}
	gateways := []database.Gateway{
		{ID: "gw-parent", OwnerResellerID: "parent",
			Enabled: true, ApprovalStatus: database.GatewayApproved,
			ServerIP: "203.0.113.5"},
		{ID: "gw-other", OwnerResellerID: "other",
			Enabled: true, ApprovalStatus: database.GatewayApproved,
			ServerIP: "203.0.113.6"},
	}
	got := allowedNodeIDsFrom(reseller, nodes, gateways)
	if len(got) != 1 || got[0] != "node-parent" {
		t.Fatalf("allowed = %v, want [node-parent]", got)
	}
	r := &dnsPairResolver{
		gateways: map[string]*database.Gateway{
			"gw-parent": &gateways[0]},
		nodes: map[string]*database.LogicalNode{
			"node-parent": &nodes[0]},
		modes: map[string]string{"sub1": database.NodeModeOwn},
		allowed: map[string]map[string]bool{
			"sub1": {"node-parent": true}},
	}
	client := &database.Client{NodeID: "node-parent",
		OwnerResellerID: "sub1"}
	primary, secondary := r.pair(client)
	if primary != "203.0.113.5" || secondary != "" {
		t.Fatalf("pair = %q/%q, want 203.0.113.5/empty",
			primary, secondary)
	}
}

// Round 33: inconclusive preserves the fail streak.
