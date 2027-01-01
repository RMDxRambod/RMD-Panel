package web

import (
	"context"
	"fmt"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 80 item 1: PAYG panel credit is the amount paid after a
// discount/campaign, never the list price.
func TestRound80PanelCreditAfterDiscount(t *testing.T) {
	for _, tc := range []struct {
		name  string
		order *salesBotOrder
		want  int64
	}{
		{"coupon", &salesBotOrder{Price: 80000, ListPrice: 100000,
			DiscountCode: "OFF20", DiscountAmount: 20000}, 80000},
		{"campaign", &salesBotOrder{Price: 70000, ListPrice: 100000,
			DiscountAmount: 30000}, 70000},
		{"full price", &salesBotOrder{Price: 100000, ListPrice: 100000}, 100000},
		{"free", &salesBotOrder{Price: 0, ListPrice: 100000,
			DiscountAmount: 100000}, 0},
	} {
		if got := panelCreditAmount(tc.order); got != tc.want {
			t.Errorf("%s: panelCreditAmount = %d, want %d", tc.name, got, tc.want)
		}
	}

	h := newShopHarness(t)
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	order := &salesBotOrder{ID: "r80-panel", Kind: "panel", TelegramUserID: 222,
		Price: 80000, ListPrice: 100000, DiscountCode: "OFF20",
		DiscountAmount: 20000, Status: "pending", CreatedAt: rt.now}
	reseller, _, err := rt.provisionPanel(order, false)
	if err != nil {
		t.Fatal(err)
	}
	wallet, err := h.ws.db.GetResellerWallet(reseller.ID)
	if err != nil || wallet == nil {
		t.Fatalf("wallet = %v err=%v", wallet, err)
	}
	if wallet.BalanceMicro != 80000*paygMicro {
		t.Fatalf("credited balance = %d micro, want paid 80000 (not list 100000)",
			wallet.BalanceMicro)
	}
}

// Round 80 item 2 (policy): ensure() normalises mode/minutes.
func TestRound80CardPolicyEnsure(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		minutes int
		wantM   string
		wantMin int
	}{
		{"", 0, "manual", 30},
		{"bogus", -5, "manual", 30},
		{"manual", 0, "manual", 30},
		{"none", 0, "none", 30},
		{"auto", 0, "auto", 30},
		{"auto", 1, "auto", 1},
		{"auto", 10080, "auto", 10080},
		{"auto", 99999, "auto", 10080},
	} {
		c := salesShopConfig{CardReviewMode: tc.mode, CardAutoMinutes: tc.minutes}
		c.ensure()
		if c.CardReviewMode != tc.wantM || c.CardAutoMinutes != tc.wantMin {
			t.Errorf("ensure(%q,%d) = (%q,%d), want (%q,%d)",
				tc.mode, tc.minutes, c.CardReviewMode, c.CardAutoMinutes,
				tc.wantM, tc.wantMin)
		}
	}
}

// Round 80 item 2 (sweep): auto approves only due pending
// card orders with a receipt; switching to none afterwards
// settles an already-pending order; zero minutes means 30.
func TestRound80CardSweepMaster(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	now := time.Now().Unix()
	mk := func(id string, updated int64) *salesBotOrder {
		return &salesBotOrder{ID: id, Kind: "topup", TelegramUserID: 222,
			Price: 100000, PayMethod: "card", Status: "pending",
			ReceiptText: "receipt " + id, CreatedAt: now - 7200, UpdatedAt: updated}
	}
	h.seed(func(st *salesBotState) {
		st.Shop.CardReviewMode = "auto"
		st.Shop.CardAutoMinutes = 0 // ensure() -> 30
		st.Orders["due"] = mk("due", now-31*60)
		st.Orders["fresh"] = mk("fresh", now-60)
		empty := mk("empty", now-7200)
		empty.ReceiptText = "  "
		st.Orders["empty"] = empty
		online := mk("online", now-7200)
		online.PayMethod = "online"
		st.Orders["online"] = online
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.now = now
	rt.sweepCardReceipts()
	st := h.ws.loadSalesBotState()
	if st.Orders["due"].Status != "approved" {
		t.Fatalf("due auto order = %s, want approved", st.Orders["due"].Status)
	}
	for _, id := range []string{"fresh", "empty", "online"} {
		if st.Orders[id].Status != "pending" {
			t.Fatalf("order %s = %s, want pending", id, st.Orders[id].Status)
		}
	}
	if got := h.user(222).WalletBalance; got != 100000 {
		t.Fatalf("wallet after sweep = %d, want 100000 (due only)", got)
	}

	// Mode switched to none after the order went pending: the
	// next sweep settles it at once; the empty-receipt order
	// still never approves.
	h.seed(func(st *salesBotState) { st.Shop.CardReviewMode = "none" })
	rt = h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.now = now
	rt.sweepCardReceipts()
	st = h.ws.loadSalesBotState()
	if st.Orders["fresh"].Status != "approved" {
		t.Fatalf("pending order after switch to none = %s, want approved",
			st.Orders["fresh"].Status)
	}
	if st.Orders["empty"].Status != "pending" {
		t.Fatalf("empty-receipt order in none mode = %s, want pending",
			st.Orders["empty"].Status)
	}
	if got := h.user(222).WalletBalance; got != 200000 {
		t.Fatalf("wallet after none sweep = %d, want 200000", got)
	}
}

// Round 80 items 2+3: the per-minute light pass sweeps card
// receipts and auto-renews in a reseller scope, not just master.
func TestRound80LightPassResellerScope(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	r := mtCreateReseller(t, h.ws, "r80-scope", database.NodeModeMaster, database.BillingLegacy, 0)
	r.BotEnabled = true
	r.BotToken = "reseller-token-r80"
	if err := h.ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	// Auto-renew client: enabled, expiry inside the window.
	expiry := time.Now().Add(12 * time.Hour)
	client := database.Client{
		ID: sbRandomHex(8), Name: "r80-user", Token: "tok-" + sbRandomHex(8),
		Enabled: true, OwnerResellerID: r.ID, ProfilePlan: "gaming",
		TrafficLimitGB: 50, ExpiresAt: expiry, CreatedAt: time.Now().UTC(),
	}
	if err := h.ws.db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	h.ws.clients.Reload()

	st := h.ws.loadSalesBotStateForScope(r.ID)
	st.Shop.CardReviewMode = "auto"
	st.Shop.CardAutoMinutes = 1
	st.Users["333"] = &salesBotUser{ID: 333, Lang: "en", WalletBalance: 500000}
	st.Orders["r80-topup"] = &salesBotOrder{ID: "r80-topup", Kind: "topup",
		TelegramUserID: 333, Price: 100000, PayMethod: "card", Status: "pending",
		ReceiptText: "receipt", CreatedAt: now - 3600, UpdatedAt: now - 120}
	st.Subscriptions[client.ID] = &salesBotSubscription{
		TelegramUserID: 333, PanelClientID: client.ID, Profile: "gaming",
		PlanID: "gaming-30", ExpiresAt: expiry.Unix(),
		AutoRenew: true, AutoRenewMaxAmount: 150000,
	}
	if err := h.ws.saveSalesBotStateForScope(r.ID, st); err != nil {
		t.Fatal(err)
	}

	h.ws.runSalesLightJobsAllScopes(context.Background())

	st = h.ws.loadSalesBotStateForScope(r.ID)
	if st.Orders["r80-topup"].Status != "approved" {
		t.Fatalf("reseller-scope card order = %s, want approved",
			st.Orders["r80-topup"].Status)
	}
	// 500000 + 100000 topup - 150000 auto-renew.
	if got := st.Users["333"].WalletBalance; got != 450000 {
		t.Fatalf("reseller-scope wallet = %d, want 450000 (topup - auto-renew)", got)
	}
	got, err := h.ws.clients.GetClient(client.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.ExpiresAt.After(expiry.Add(29 * 24 * time.Hour)) {
		t.Fatalf("reseller-scope auto-renew expiry = %v, want ~+30d from %v",
			got.ExpiresAt, expiry)
	}
}

// Round 80 item 3: auto-renew skips disabled subscriptions and
// blocked buyers.
func TestRound80AutoRenewSkipsDisabledAndBlocked(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	h.accept(444, "blocked")
	expiry := time.Now().Add(12 * time.Hour)
	mkClient := func(enabled bool) database.Client {
		c := database.Client{
			ID: sbRandomHex(8), Name: "r80-" + sbRandomHex(3),
			Token: "tok-" + sbRandomHex(8), Enabled: enabled,
			ProfilePlan: "gaming", TrafficLimitGB: 50,
			ExpiresAt: expiry, CreatedAt: time.Now().UTC(),
		}
		if err := h.ws.db.SaveClient(c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	disabled := mkClient(false)
	blocked := mkClient(true)
	h.ws.clients.Reload()
	h.seed(func(st *salesBotState) {
		st.Users["222"].WalletBalance = 500000
		st.Users["444"].WalletBalance = 500000
		st.BlockedUsers["444"] = true
		st.Subscriptions[disabled.ID] = &salesBotSubscription{
			TelegramUserID: 222, PanelClientID: disabled.ID, Profile: "gaming",
			PlanID: "gaming-30", ExpiresAt: expiry.Unix(),
			AutoRenew: true, AutoRenewMaxAmount: 150000}
		st.Subscriptions[blocked.ID] = &salesBotSubscription{
			TelegramUserID: 444, PanelClientID: blocked.ID, Profile: "gaming",
			PlanID: "gaming-30", ExpiresAt: expiry.Unix(),
			AutoRenew: true, AutoRenewMaxAmount: 150000}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.processAutoRenewals()
	if got := h.user(222).WalletBalance; got != 500000 {
		t.Fatalf("disabled sub charged: balance %d, want 500000", got)
	}
	if got := h.user(444).WalletBalance; got != 500000 {
		t.Fatalf("blocked buyer charged: balance %d, want 500000", got)
	}
	for _, id := range []string{disabled.ID, blocked.ID} {
		c, err := h.ws.clients.GetClient(id)
		if err != nil {
			t.Fatal(err)
		}
		if !c.ExpiresAt.Equal(expiry) {
			t.Fatalf("client %s expiry moved to %v, want %v", id, c.ExpiresAt, expiry)
		}
	}
}

// Round 80 item 4: renewal preserves usage and adds the plan
// volume to the remaining volume; unlimited/lifetime stay so;
// a retry does not add the volume twice.
func TestRound80RenewalKeepsRemainingVolume(t *testing.T) {
	const gib = 1024 * 1024 * 1024
	for _, tc := range []struct {
		old, plan float64
		used      uint64
		want      float64
	}{
		{50, 50, 20 * gib, 100}, // 20 used + 30 remaining + 50 new (80 left)
		{50, 50, 60 * gib, 110}, // over quota: 60 + 0 + 50
		{50, 10, 0, 60},         // untouched: 0 + 50 + 10
		{0, 50, 20 * gib, 0},    // unlimited stays unlimited
		{50, 0, 20 * gib, 0},    // unlimited plan
	} {
		if got := renewalQuotaGB(tc.old, tc.used, tc.plan); got != tc.want {
			t.Errorf("renewalQuotaGB(%v,%d,%v) = %v, want %v",
				tc.old, tc.used, tc.plan, got, tc.want)
		}
	}

	h := newShopHarness(t)
	h.accept(222, "buyer")
	mkClient := func(expiry time.Time) database.Client {
		c := database.Client{
			ID: sbRandomHex(8), Name: "r80-vol-" + sbRandomHex(3),
			Token: "tok-" + sbRandomHex(8), Enabled: true,
			ProfilePlan: "gaming", TrafficLimitGB: 50,
			TrafficUsedBytes: 20 * gib, ExpiresAt: expiry,
			CreatedAt: time.Now().UTC(),
		}
		if err := h.ws.db.SaveClient(c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	timed := mkClient(time.Now().Add(10 * 24 * time.Hour))
	lifetime := mkClient(time.Time{})
	h.ws.clients.Reload()
	h.seed(func(st *salesBotState) {
		st.Orders["r80-ren"] = &salesBotOrder{ID: "r80-ren", Kind: "renewal",
			TelegramUserID: 222, Profile: "gaming", Days: 30, QuotaGB: 50,
			Status: "provisioning", PanelClientID: timed.ID}
		st.Orders["r80-life"] = &salesBotOrder{ID: "r80-life", Kind: "renewal",
			TelegramUserID: 222, Profile: "gaming", Days: 30, QuotaGB: 50,
			Status: "provisioning", PanelClientID: lifetime.ID}
	})
	provision := func(orderID string) *database.Client {
		rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
		client, err := rt.provisionOrder(rt.state.Orders[orderID])
		if err != nil {
			t.Fatalf("provision %s: %v", orderID, err)
		}
		return client
	}
	client := provision("r80-ren")
	if client.TrafficLimitGB != 100 || client.TrafficUsedBytes != 20*gib {
		t.Fatalf("renewed quota/usage = %v GB / %d B, want 100 GB / %d B (remaining kept)",
			client.TrafficLimitGB, client.TrafficUsedBytes, 20*gib)
	}
	// Retry: same absolute quota, no second volume grant.
	client = provision("r80-ren")
	if client.TrafficLimitGB != 100 || client.TrafficUsedBytes != 20*gib {
		t.Fatalf("retry quota/usage = %v GB / %d B, want 100 GB / %d B",
			client.TrafficLimitGB, client.TrafficUsedBytes, 20*gib)
	}
	client = provision("r80-life")
	if !client.ExpiresAt.IsZero() {
		t.Fatalf("lifetime expiry became %v, want zero", client.ExpiresAt)
	}
	if client.TrafficLimitGB != 100 || client.TrafficUsedBytes != 20*gib {
		t.Fatalf("lifetime quota/usage = %v GB / %d B, want 100 GB / %d B",
			client.TrafficLimitGB, client.TrafficUsedBytes, 20*gib)
	}
}

// Round 80 item 5: bulk renewal failures are reported, kept out
// of DoneSubs, and retried on resume with the same key.
func TestRound80BulkRenewalFailures(t *testing.T) {
	h := newShopHarness(t)
	var ids []string
	for i := 0; i < 2; i++ {
		c, err := h.ws.clients.CreateClient(fmt.Sprintf("r80-bulk-%d", i), 30, "")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	const missing = "r80-missing-sub"
	h.seed(func(st *salesBotState) {
		for _, id := range append(ids, missing) {
			st.Subscriptions[id] = &salesBotSubscription{PanelClientID: id}
		}
	})
	bulk := func() map[string]any {
		res, err := panelDo(t, h.ws, "bulk_users", map[string]any{
			"mode": "bot", "amount": 0, "days": 30,
			"confirm": true, "idempotency_key": "r80-bulk",
		})
		if err != nil {
			t.Fatal(err)
		}
		return res.(map[string]any)
	}
	res := bulk()
	if res["extended"] != 2 || res["failed"] != 1 {
		t.Fatalf("bulk result = %v, want extended 2 failed 1", res)
	}
	run := h.ws.loadSalesBotState().Shop.BulkRuns["r80-bulk"]
	if run.Finished {
		t.Fatal("run finished despite a failed renewal")
	}
	for _, id := range run.DoneSubs {
		if id == missing {
			t.Fatal("failed sub recorded in DoneSubs")
		}
	}
	if len(run.FailedSubs) != 1 || run.FailedSubs[0] != missing {
		t.Fatalf("FailedSubs = %v, want [%s]", run.FailedSubs, missing)
	}
	// Resume while still missing: retries, no double extension.
	res = bulk()
	if res["extended"] != 2 || res["failed"] != 1 {
		t.Fatalf("resume result = %v, want extended 2 failed 1", res)
	}
	// The client appears; resume now lands it exactly once.
	expiry := time.Now().Add(30 * 24 * time.Hour)
	if err := h.ws.db.SaveClient(database.Client{
		ID: missing, Name: "r80-missing", Token: "tok-" + sbRandomHex(8),
		Enabled: true, ProfilePlan: "gaming", ExpiresAt: expiry,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	h.ws.clients.Reload()
	res = bulk()
	if res["extended"] != 3 || res["failed"] != 0 {
		t.Fatalf("final resume = %v, want extended 3 failed 0", res)
	}
	run = h.ws.loadSalesBotState().Shop.BulkRuns["r80-bulk"]
	if !run.Finished || len(run.FailedSubs) != 0 {
		t.Fatalf("run after success = %+v, want finished, no failures", run)
	}
	found := false
	for _, id := range run.DoneSubs {
		if id == missing {
			found = true
		}
	}
	if !found {
		t.Fatal("recovered sub not in DoneSubs")
	}
	c, err := h.ws.clients.GetClient(missing)
	if err != nil {
		t.Fatal(err)
	}
	want := expiry.Add(30 * 24 * time.Hour)
	if diff := c.ExpiresAt.Sub(want); diff < -time.Minute || diff > time.Minute {
		t.Fatalf("recovered client expiry = %v, want ~%v (extended once)", c.ExpiresAt, want)
	}
	// Replay of the finished run reports no failure, extends nobody.
	res = bulk()
	if res["replayed"] != true || res["failed"] != 0 || res["extended"] != 3 {
		t.Fatalf("replay = %v, want replayed extended 3 failed 0", res)
	}
}
