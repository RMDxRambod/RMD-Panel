package service

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 3: a backup from a panel with nodes but NO resellers must
// restore the gateways/nodes/join codes. The empty resellers
// section used to vanish (omitempty) and restore gated the whole
// master section on it.
func TestBackupNodesWithoutResellersRoundTrip(t *testing.T) {
	src := testDB(t)
	now := time.Now().Unix()
	if err := src.SaveGateway(database.Gateway{
		ID: "g1", Name: "gw", Enabled: true,
		ApprovalStatus: database.GatewayApproved, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := src.SaveLogicalNode(database.LogicalNode{
		ID: "n1", GatewayID: "g1", TenantID: "node-1", Name: "Node 1",
		Enabled: true, Plan: "gaming", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := src.SaveJoinCode(database.GatewayJoinCode{
		ID: "j1", GatewayID: "g1", CodeHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ExpiresAt: now + 3600,
		CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	archive, err := BuildBackupArchive(src, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	dst := testDB(t)
	if _, err := RestoreBackupArchive(dst, archive, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if g, err := dst.GetGateway("g1"); err != nil || g == nil {
		t.Fatalf("gateway lost on restore without resellers: %v %v", g, err)
	}
	if nodes, _ := dst.ListLogicalNodes("g1"); len(nodes) != 1 {
		t.Fatalf("logical nodes lost on restore without resellers: %d", len(nodes))
	}
	if codes, _ := dst.ListJoinCodes("g1"); len(codes) != 1 {
		t.Fatalf("join codes lost on restore without resellers: %d", len(codes))
	}
}

// Round 3: manual traffic reset stamps TrafficManualResetAt
// (strictly increasing) and bumps the owning node gateway, so the
// reset reaches the external node instead of resurrecting.
func TestResetClientTrafficStampsAndBumps(t *testing.T) {
	db := testDB(t)
	now := time.Now().Unix()
	if err := db.SaveClient(database.Client{
		ID: "c1", Name: "Sub", Token: "tok", Enabled: true,
		ProfilePlan: "gaming", NodeID: "n1",
		TrafficUsedBytes: 12345, TrafficManualResetAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	svc := NewClientService(db, false)
	var bumped []string
	svc.SetNodeBumpHook(func(nodeID string) error {
		bumped = append(bumped, nodeID)
		return nil
	})
	if err := svc.ResetClientTraffic("c1"); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetClientRaw("c1")
	if err != nil {
		t.Fatal(err)
	}
	if got.TrafficUsedBytes != 0 {
		t.Fatalf("usage not zeroed: %d", got.TrafficUsedBytes)
	}
	if got.TrafficManualResetAt <= now {
		t.Fatalf("reset stamp not strictly increasing: %d <= %d", got.TrafficManualResetAt, now)
	}
	if len(bumped) != 1 || bumped[0] != "n1" {
		t.Fatalf("node bump not fired for n1: %v", bumped)
	}
	// Second reset in the same second still advances the stamp.
	first := got.TrafficManualResetAt
	if err := svc.ResetClientTraffic("c1"); err != nil {
		t.Fatal(err)
	}
	got, _ = db.GetClientRaw("c1")
	if got.TrafficManualResetAt <= first {
		t.Fatalf("second reset stamp did not advance: %d <= %d", got.TrafficManualResetAt, first)
	}
}
