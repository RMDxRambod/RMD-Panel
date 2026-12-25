package service

import (
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Master records (resellers, wallets, gateways, nodes, scoped bot
// state) survive a backup round-trip; a suspended reseller user
// keeps its stored toggle.
func TestBackupMasterRecordsRoundTrip(t *testing.T) {
	src := testDB(t)
	now := time.Now().Unix()
	reseller := database.Reseller{
		ID: "r1", Username: "rs-one", PasswordHash: "pbkdf2-sha256$1000$c2FsdA$aGFzaA", Enabled: true,
		NodeMode: database.NodeModeMaster, AllowedNodeIDs: []string{"n1"},
		BotToken: "999:reseller-bot-secret", CreatedAt: now, UpdatedAt: now,
	}
	if err := src.SaveReseller(reseller); err != nil {
		t.Fatal(err)
	}
	if err := src.SaveResellerWallet(database.ResellerWallet{
		ResellerID: "r1", BillingMode: database.BillingPayg,
		BalanceMicro: 0, Suspended: true, LastBilledAt: now,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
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
	// Suspended owner's user: stored Enabled=true.
	if err := src.SaveClient(database.Client{
		ID: "c9", Name: "Sub", Token: "tok-9", Enabled: true,
		ProfilePlan: "gaming", OwnerResellerID: "r1", NodeID: "n1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := src.SetSetting("sales_bot_state:r1", map[string]any{"users": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if err := src.SetSetting("payg_settings", map[string]any{"sell_mode": "both"}); err != nil {
		t.Fatal(err)
	}

	archive, err := BuildBackupArchive(src, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(archive), "reseller-bot-secret") {
		t.Fatal("archive plaintext leaks reseller bot token")
	}
	dst := testDB(t)
	if _, err := RestoreBackupArchive(dst, archive, "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	got, err := dst.GetReseller("r1")
	if err != nil || got.Username != "rs-one" || got.NodeMode != database.NodeModeMaster {
		t.Fatalf("restored reseller: %+v, %v", got, err)
	}
	wallet, err := dst.GetResellerWallet("r1")
	if err != nil || !wallet.Suspended {
		t.Fatalf("restored wallet: %+v, %v", wallet, err)
	}
	if nodes, _ := dst.ListLogicalNodes("g1"); len(nodes) != 1 {
		t.Fatalf("restored nodes=%d", len(nodes))
	}
	raw, err := dst.GetClientRaw("c9")
	if err != nil || !raw.Enabled || raw.OwnerResellerID != "r1" {
		t.Fatalf("restored client raw: %+v, %v", raw, err)
	}
	if _, ok, _ := dst.GetSettingRaw("sales_bot_state:r1"); !ok {
		t.Fatal("scoped bot state not restored")
	}
	if _, ok, _ := dst.GetSettingRaw("payg_settings"); !ok {
		t.Fatal("payg settings not restored")
	}
}
