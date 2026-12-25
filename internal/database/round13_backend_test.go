package database

// Round 13 item 10: deleting a reseller is one transaction. A
// failure anywhere (here: a corrupt client record whose ownership
// cannot be read) must leave the reseller and every child exactly
// as they were, so the admin can fix the cause and retry — the
// old cascade pressed on, deleted the reseller row over a partial
// delete, and the leftovers could never be retried.

import (
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func r13SeedTenant(t *testing.T, db *DB) {
	t.Helper()
	now := time.Now()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.SaveReseller(Reseller{ID: "r13-tenant", Username: "r13tenant", Enabled: true}))
	must(db.SaveReseller(Reseller{ID: "r13-other", Username: "r13other", Enabled: true,
		AllowedNodeIDs: []string{"r13-node", "keep-node"}}))
	must(db.SaveGateway(Gateway{ID: "r13-gw", OwnerResellerID: "r13-tenant"}))
	must(db.SaveLogicalNode(LogicalNode{ID: "r13-node", GatewayID: "r13-gw", TenantID: "r13-tenant", Enabled: true}))
	must(db.SaveJoinCode(GatewayJoinCode{ID: "r13-code", GatewayID: "r13-gw", CodeHash: "x"}))
	must(db.SaveClient(Client{ID: "r13-owned", Name: "owned", Token: "tok-owned",
		OwnerResellerID: "r13-tenant", Enabled: true, CreatedAt: now,
		ExpiresAt: now.Add(30 * 24 * time.Hour)}))
	must(db.SaveClient(Client{ID: "r13-onnode", Name: "onnode", Token: "tok-onnode",
		NodeID: "r13-node", Enabled: true, CreatedAt: now,
		ExpiresAt: now.Add(30 * 24 * time.Hour)}))
	must(db.SaveClient(Client{ID: "r13-keep", Name: "keep", Token: "tok-keep",
		OwnerResellerID: "r13-other", Enabled: true, CreatedAt: now,
		ExpiresAt: now.Add(30 * 24 * time.Hour)}))
	must(db.SaveResellerWallet(ResellerWallet{ResellerID: "r13-tenant", BillingMode: BillingPayg, BalanceMicro: 5000}))
	must(db.SaveResellerWalletTx(ResellerWalletTx{ID: "r13-tx", ResellerID: "r13-tenant", AmountMicro: 5000}))
	must(db.SaveResellerUserBilling(ResellerUserBilling{UserID: "r13-owned", ResellerID: "r13-tenant"}))
	must(db.SetSetting("sales_bot_state:r13-tenant", map[string]any{"users": map[string]any{"1": map[string]any{}}}))
}

func TestRound13DeleteResellerCascadeAtomic(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "r13.db"), testCipher(t, 0x31))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r13SeedTenant(t, db)

	if err := db.DeleteResellerCascadeAtomic("r13-tenant", "sales_bot_state:r13-tenant",
		map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetReseller("r13-tenant"); err == nil {
		t.Fatal("reseller row survived the cascade")
	}
	for _, id := range []string{"r13-owned", "r13-onnode"} {
		if _, err := db.GetClient(id); err == nil {
			t.Fatalf("client %s survived the cascade", id)
		}
	}
	if _, err := db.GetClient("r13-keep"); err != nil {
		t.Fatalf("another tenant's client was deleted: %v", err)
	}
	if _, err := db.GetGateway("r13-gw"); err == nil {
		t.Fatal("gateway survived the cascade")
	}
	if nodes, _ := db.ListLogicalNodes(""); len(nodes) != 0 {
		t.Fatalf("logical nodes survived: %v", nodes)
	}
	if codes, _ := db.ListJoinCodes(""); len(codes) != 0 {
		t.Fatalf("join codes survived: %v", codes)
	}
	if _, err := db.GetResellerWallet("r13-tenant"); err == nil {
		t.Fatal("wallet survived the cascade")
	}
	if txs, _ := db.ListResellerWalletTx("r13-tenant"); len(txs) != 0 {
		t.Fatalf("wallet ledger survived: %v", txs)
	}
	if segs, _ := db.ListResellerUserBilling("r13-tenant"); len(segs) != 0 {
		t.Fatalf("billing segments survived: %v", segs)
	}
	other, err := db.GetReseller("r13-other")
	if err != nil {
		t.Fatal(err)
	}
	if len(other.AllowedNodeIDs) != 1 || other.AllowedNodeIDs[0] != "keep-node" {
		t.Fatalf("dangling node assignment not pruned: %v", other.AllowedNodeIDs)
	}
	var state map[string]any
	if err := db.GetSetting("sales_bot_state:r13-tenant", &state); err != nil {
		t.Fatal(err)
	}
	if len(state) != 0 {
		t.Fatalf("sales state not cleared: %v", state)
	}
	// A second delete is a clean not-found, not a partial rerun.
	if err := db.DeleteResellerCascadeAtomic("r13-tenant", "", nil); err == nil {
		t.Fatal("deleting a gone reseller succeeded")
	}
}

func TestRound13DeleteResellerCascadeRollsBack(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "r13b.db"), testCipher(t, 0x32))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r13SeedTenant(t, db)

	// Corrupt one client record: ownership becomes unreadable and
	// the cascade must fail closed with NOTHING deleted.
	if err := db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketClients).Put([]byte("r13-corrupt"), []byte("{not-json"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteResellerCascadeAtomic("r13-tenant", "sales_bot_state:r13-tenant",
		map[string]any{}); err == nil {
		t.Fatal("cascade over a corrupt record succeeded")
	}
	if _, err := db.GetReseller("r13-tenant"); err != nil {
		t.Fatalf("reseller row deleted over a failed cascade (retry impossible): %v", err)
	}
	for _, id := range []string{"r13-owned", "r13-onnode", "r13-keep"} {
		if _, err := db.GetClient(id); err != nil {
			t.Fatalf("client %s deleted by the failed cascade: %v", id, err)
		}
	}
	if _, err := db.GetGateway("r13-gw"); err != nil {
		t.Fatalf("gateway deleted by the failed cascade: %v", err)
	}
	if _, err := db.GetResellerWallet("r13-tenant"); err != nil {
		t.Fatalf("wallet deleted by the failed cascade: %v", err)
	}

	// Fix the cause; the retry now succeeds whole.
	if err := db.bolt.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketClients).Delete([]byte("r13-corrupt"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteResellerCascadeAtomic("r13-tenant", "sales_bot_state:r13-tenant",
		map[string]any{}); err != nil {
		t.Fatalf("retry after fixing the cause: %v", err)
	}
	if _, err := db.GetReseller("r13-tenant"); err == nil {
		t.Fatal("reseller survived the retried cascade")
	}
}
