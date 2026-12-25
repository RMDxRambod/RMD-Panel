package database

import (
	"strings"
	"testing"
	"time"
)

// Round 9 item 14: outbox/deliveries live in their own record;
// queue mutations do not rewrite the main public_api blob, and
// the merged load still sees everything.
func TestRound9PublicWebhookQueueSplit(t *testing.T) {
	db := clientsFixture(t)
	if err := db.MutatePublicAPIState(func(st *PublicAPIState) error {
		st.Keys = append(st.Keys, PublicAPIKey{ID: "k1", Hash: "hash1"})
		st.Outbox = append(st.Outbox, PublicWebhookOutbox{ID: "o1", WebhookID: "w1", Event: "x"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Main blob no longer carries the outbox inline.
	var main PublicAPIState
	if err := db.GetSetting(publicAPISettingKey, &main); err != nil {
		t.Fatal(err)
	}
	if len(main.Outbox) != 0 {
		t.Fatalf("main blob still carries outbox: %+v", main.Outbox)
	}
	if !db.HasSetting(publicAPIQueueKey) {
		t.Fatal("queue record missing")
	}
	// Claim-style queue mutation.
	if err := db.MutatePublicWebhookQueue(func(st *PublicAPIState) error {
		if len(st.Outbox) != 1 {
			t.Fatalf("queue load outbox = %d", len(st.Outbox))
		}
		st.Outbox[0].NextAt = 999
		st.Deliveries = append(st.Deliveries, PublicWebhookDelivery{ID: "d1"})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	st := db.LoadPublicAPIState()
	if len(st.Keys) != 1 || len(st.Outbox) != 1 || st.Outbox[0].NextAt != 999 || len(st.Deliveries) != 1 {
		t.Fatalf("merged state = %+v", st)
	}
}

// Round 9 item 15: billing heads carry owner/toggle/expiry with
// no secret material; batch wallet save is all-or-nothing.
func TestRound9BillingHeadsAndBatchWallets(t *testing.T) {
	db := clientsFixture(t)
	if err := db.SaveClient(Client{
		ID: "c1", Name: "Secret Name", Token: "secret-token",
		Enabled: true, OwnerResellerID: "r1",
		ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	heads, err := db.ListClientBillingHeads()
	if err != nil {
		t.Fatal(err)
	}
	var head *Client
	for i := range heads {
		if heads[i].ID == "c1" {
			head = &heads[i]
		}
	}
	if head == nil || head.OwnerResellerID != "r1" || !head.Enabled || head.ExpiresAt.IsZero() {
		t.Fatalf("head = %+v", head)
	}
	if head.Token != "" || strings.Contains(head.Name, "Secret") {
		t.Fatal("billing head carries secret material")
	}

	pairs := []WalletTxPair{
		{Wallet: ResellerWallet{ResellerID: "r1", BalanceMicro: 100},
			Ledger: &ResellerWalletTx{ID: "tx1", ResellerID: "r1", AmountMicro: -5}},
		{Wallet: ResellerWallet{ResellerID: "r2", BalanceMicro: 200},
			Ledger: &ResellerWalletTx{ID: "tx2", ResellerID: "r2", AmountMicro: -7}},
	}
	if err := db.SaveWalletsWithTx(pairs); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]int64{"r1": 100, "r2": 200} {
		w, err := db.GetResellerWallet(id)
		if err != nil || w.BalanceMicro != want {
			t.Fatalf("wallet %s = %+v err=%v", id, w, err)
		}
	}
	// Invalid pair aborts the whole batch.
	bad := []WalletTxPair{
		{Wallet: ResellerWallet{ResellerID: "r1", BalanceMicro: 1}},
		{Wallet: ResellerWallet{ResellerID: ""}},
	}
	if err := db.SaveWalletsWithTx(bad); err == nil {
		t.Fatal("invalid batch accepted")
	}
	if w, _ := db.GetResellerWallet("r1"); w.BalanceMicro != 100 {
		t.Fatalf("partial batch applied: balance %d", w.BalanceMicro)
	}
}
