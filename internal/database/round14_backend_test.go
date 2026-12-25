package database

// Round 14 backend regressions (database surface).

import (
	"errors"
	"fmt"
	"path/filepath"
	"testing"
)

// Item 1: conditional saves never resurrect a deleted reseller or
// its wallet, and MutateReseller edits the freshest row only.
func TestRound14ConditionalResellerSaves(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "r14.db"), testCipher(t, 0x41))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.SaveReseller(Reseller{ID: "r14-a", Username: "r14a", Enabled: true, Name: "A"}))
	must(db.SaveReseller(Reseller{ID: "r14-b", Username: "r14b", Enabled: true, Name: "B"}))

	// Mutate touches only the named field on the fresh row.
	if err := db.MutateReseller("r14-a", func(r *Reseller) error {
		r.BrandName = "brand"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetReseller("r14-a")
	if err != nil || got.BrandName != "brand" || got.Name != "A" {
		t.Fatalf("mutated reseller = %+v err=%v", got, err)
	}

	must(db.DeleteReseller("r14-a"))

	// Stale snapshot update: refused, row stays deleted.
	stale := Reseller{ID: "r14-a", Username: "r14a", Enabled: true, Name: "zombie"}
	if err := db.UpdateResellerIfExists(stale); !errors.Is(err, ErrResellerNotFound) {
		t.Fatalf("UpdateResellerIfExists(deleted) = %v, want ErrResellerNotFound", err)
	}
	if err := db.MutateReseller("r14-a", func(r *Reseller) error {
		r.Name = "zombie"
		return nil
	}); !errors.Is(err, ErrResellerNotFound) {
		t.Fatalf("MutateReseller(deleted) = %v, want ErrResellerNotFound", err)
	}
	if _, err := db.GetReseller("r14-a"); err == nil {
		t.Fatal("deleted reseller was resurrected")
	}

	// Wallet saves for the deleted tenant: refused, no orphan.
	w := ResellerWallet{ResellerID: "r14-a", BillingMode: BillingPayg, BalanceMicro: 100}
	if err := db.SaveResellerWalletIfResellerExists(w); !errors.Is(err, ErrResellerNotFound) {
		t.Fatalf("SaveResellerWalletIfResellerExists(deleted) = %v", err)
	}
	if err := db.SaveWalletWithTxIfResellerExists(w, nil); !errors.Is(err, ErrResellerNotFound) {
		t.Fatalf("SaveWalletWithTxIfResellerExists(deleted) = %v", err)
	}
	if wallet, _ := db.GetResellerWallet("r14-a"); wallet != nil {
		t.Fatalf("orphan wallet created for deleted reseller: %+v", wallet)
	}

	// Batch flush skips the deleted tenant, saves the live one.
	live := ResellerWallet{ResellerID: "r14-b", BillingMode: BillingPayg, BalanceMicro: 700}
	if err := db.SaveWalletsWithTxIfResellersExist([]WalletTxPair{
		{Wallet: w}, {Wallet: live},
	}); err != nil {
		t.Fatal(err)
	}
	if wallet, _ := db.GetResellerWallet("r14-a"); wallet != nil {
		t.Fatal("batch flush created an orphan wallet")
	}
	if wallet, _ := db.GetResellerWallet("r14-b"); wallet == nil || wallet.BalanceMicro != 700 {
		t.Fatalf("live wallet after batch flush = %+v", wallet)
	}
}

// Item 6: the outbox trim never drops an unsent money event, even
// past the 1000-entry cap; non-money entries are trimmed oldest
// first.
func TestRound14OutboxKeepsMoneyEvents(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "r14-outbox.db"), testCipher(t, 0x42))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	err = db.MutatePublicWebhookQueue(func(st *PublicAPIState) error {
		for i := 0; i < 1005; i++ {
			st.Outbox = append(st.Outbox, PublicWebhookOutbox{
				ID: fmt.Sprintf("money-%d", i), Event: "wallet.charged",
			})
		}
		for i := 0; i < 100; i++ {
			st.Outbox = append(st.Outbox, PublicWebhookOutbox{
				ID: fmt.Sprintf("noise-%d", i), Event: "ticket.created",
			})
		}
		st.Outbox = append(st.Outbox, PublicWebhookOutbox{ID: "paid-1", Event: "order.paid"})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st := db.LoadPublicAPIState()
	money, noise := 0, 0
	for _, e := range st.Outbox {
		if isMoneyWebhookEvent(e.Event) {
			money++
		} else {
			noise++
		}
	}
	if money != 1006 {
		t.Fatalf("money events kept = %d, want all 1006", money)
	}
	if noise != 0 {
		t.Fatalf("non-money entries kept = %d, want 0 (trimmed to make room)", noise)
	}
}
