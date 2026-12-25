package database

// Round 15 backend regressions (database surface).

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// Item 5: the money outbox has an honest hard cap — overflow
// leaves only as explicit failed-delivery records, never as a
// silent deletion; under the cap every money event is kept.
func TestRound15MoneyOutboxCapOverflowRecorded(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "r15-outbox.db"), testCipher(t, 0x51))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Just under the cap: everything kept, no overflow records.
	err = db.MutatePublicWebhookQueue(func(st *PublicAPIState) error {
		for i := 0; i < maxMoneyOutbox; i++ {
			st.Outbox = append(st.Outbox, PublicWebhookOutbox{
				ID: fmt.Sprintf("money-%d", i), WebhookID: "wh1",
				Event: "wallet.charged", CreatedAt: int64(i),
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st := db.LoadPublicAPIState()
	if len(st.Outbox) != maxMoneyOutbox || len(st.Deliveries) != 0 {
		t.Fatalf("at cap: outbox=%d deliveries=%d, want %d/0",
			len(st.Outbox), len(st.Deliveries), maxMoneyOutbox)
	}

	// Three more money events: the three oldest leave as explicit
	// overflow delivery records; the queue stays at the cap.
	var extra []PublicWebhookOutbox
	for i := 0; i < 3; i++ {
		extra = append(extra, PublicWebhookOutbox{
			ID: fmt.Sprintf("money-new-%d", i), WebhookID: "wh1",
			Event: "order.paid", CreatedAt: int64(maxMoneyOutbox + i),
		})
	}
	if err := db.AppendPublicWebhookOutbox(extra); err != nil {
		t.Fatal(err)
	}
	st = db.LoadPublicAPIState()
	if len(st.Outbox) != maxMoneyOutbox {
		t.Fatalf("past cap: outbox=%d, want %d", len(st.Outbox), maxMoneyOutbox)
	}
	if st.Outbox[0].ID != "money-3" {
		t.Fatalf("oldest kept = %q, want money-3", st.Outbox[0].ID)
	}
	if len(st.Deliveries) != 3 {
		t.Fatalf("overflow records = %d, want 3", len(st.Deliveries))
	}
	for i, d := range st.Deliveries {
		if d.ID != fmt.Sprintf("money-%d", i) || d.Success ||
			!strings.Contains(d.Error, "outbox_overflow") {
			t.Fatalf("overflow record %d = %+v", i, d)
		}
	}
	// The newest events are queued, not dropped.
	if st.MoneyOverflowTotal != 3 {
		t.Fatalf("money_overflow_total = %d, want 3", st.MoneyOverflowTotal)
	}
	last := st.Outbox[len(st.Outbox)-1]
	if last.ID != "money-new-2" {
		t.Fatalf("newest queued = %q, want money-new-2", last.ID)
	}
}

// Item 7 (database half): ledger paging bounds, latest-page
// default, explicit offsets, stable order.
func TestRound15WalletTxPage(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "r15-page.db"), testCipher(t, 0x52))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i := 0; i < 250; i++ {
		err := db.SaveResellerWalletTx(ResellerWalletTx{
			ID: fmt.Sprintf("tx-%04d", i), ResellerID: "r1",
			AmountMicro: 1000, Kind: "charge", CreatedAt: int64(1000 + i),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Another reseller's rows never leak into the page/total.
	if err := db.SaveResellerWalletTx(ResellerWalletTx{
		ID: "tx-other", ResellerID: "r2", CreatedAt: 9999,
	}); err != nil {
		t.Fatal(err)
	}

	page, total, offset, err := db.ListResellerWalletTxPage("r1", 0, -1)
	if err != nil || total != 250 || offset != 50 || len(page) != 200 ||
		page[0].ID != "tx-0050" || page[len(page)-1].ID != "tx-0249" {
		t.Fatalf("default page: len=%d total=%d offset=%d err=%v", len(page), total, offset, err)
	}
	page, total, offset, err = db.ListResellerWalletTxPage("r1", 10, 0)
	if err != nil || total != 250 || offset != 0 || len(page) != 10 || page[0].ID != "tx-0000" {
		t.Fatalf("explicit page: len=%d total=%d offset=%d err=%v", len(page), total, offset, err)
	}
	// Limit clamps to the max; offset past the end is an empty page.
	page, _, offset, err = db.ListResellerWalletTxPage("r1", 100000, 100000)
	if err != nil || len(page) != 0 || offset != 250 {
		t.Fatalf("past-end page: len=%d offset=%d err=%v", len(page), offset, err)
	}
	page, _, _, err = db.ListResellerWalletTxPage("r1", 100000, 0)
	if err != nil || len(page) != 250 {
		t.Fatalf("clamped-limit page: len=%d err=%v", len(page), err)
	}
}
