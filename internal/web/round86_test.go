package web

import (
	"context"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 86 item 1: continue-payment on a pending+Paid order is
// refused explicitly (no second link), and can_continue_pay is
// false for it while an unpaid awaiting order keeps the button.
func TestRound86ContinuePaymentPaidRefused(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		st.Orders["ord-paid"] = &salesBotOrder{
			ID: "ord-paid", Kind: "new", TelegramUserID: 222,
			Status: "pending", PayMethod: "online", Paid: true,
			GatewayID: "zarinpal", GatewayTxID: "zarinpal:111",
			Price: 150000, ListPrice: 150000, CreatedAt: now, UpdatedAt: now,
		}
		st.Orders["ord-unpaid"] = &salesBotOrder{
			ID: "ord-unpaid", Kind: "new", TelegramUserID: 222,
			Status: "awaiting_payment", PayMethod: "online",
			GatewayID: "zarinpal",
			Price:     150000, ListPrice: 150000, CreatedAt: now, UpdatedAt: now,
		}
	})
	init := h.initData(222, "buyer")
	r := h.miniAPI(t, map[string]any{"action": "me", "init_data": init})
	state, _ := r["state"].(map[string]any)
	orders, _ := state["orders"].([]any)
	canPay := map[string]bool{}
	for _, raw := range orders {
		o, _ := raw.(map[string]any)
		id, _ := o["id"].(string)
		canPay[id], _ = o["can_continue_pay"].(bool)
	}
	if canPay["ord-paid"] {
		t.Fatal("can_continue_pay true for a paid order")
	}
	if !canPay["ord-unpaid"] {
		t.Fatal("can_continue_pay false for an unpaid awaiting order")
	}
	r = h.miniAPI(t, map[string]any{"action": "orders/continue-payment",
		"init_data": init, "order_id": "ord-paid"})
	if r["ok"] == true || r["error"] != "already_paid" {
		t.Fatalf("continue-payment on paid order = %v, want already_paid refusal", r)
	}
	got := h.ws.loadSalesBotState().Orders["ord-paid"]
	if got.PayLinkURL != "" || got.GatewayRef != "" || got.GatewayTxID != "zarinpal:111" {
		t.Fatalf("paid order mutated by refused continue-payment: %+v", got)
	}
}

// Round 86 item 2: a verified second payment (different tx) on an
// approved order refunds the external share to the buyer's wallet
// exactly once per tx; the original tx stays a no-op success.
func TestRound86DuplicateApprovedPaymentRefunded(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	h.accept(222, "buyer")
	now := time.Now().Unix()
	refID := float64(22222)
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		if strings.Contains(req.URL, "verify.json") {
			return 200, map[string]any{"data": map[string]any{
				"message": "Verified", "ref_id": refID}}, nil
		}
		return 404, nil, fmt.Errorf("unexpected %s", req.URL)
	})
	// Split order: wallet share 50000 already debited, external
	// share 100000 settled by tx zarinpal:11111.
	h.seed(func(st *salesBotState) {
		st.Users["222"].WalletBalance = 7000
		st.Orders["ord-dup"] = &salesBotOrder{
			ID: "ord-dup", Kind: "new", TelegramUserID: 222,
			Status: "approved", PayMethod: "wallet_online", Paid: true,
			GatewayID: "zarinpal", GatewayRef: "A0002",
			GatewayTxID: "zarinpal:11111",
			Price:       150000, ListPrice: 150000, WalletUsed: 50000,
			CreatedAt: now, UpdatedAt: now,
		}
	})
	// Second payment, different tx: external share returns.
	w := h.callback("gw=zarinpal&order=ord-dup&Authority=A0002&Status=OK")
	if !strings.Contains(w.Body.String(), "مبلغ اضافه به کیف پول شما برگشت") {
		t.Fatalf("duplicate payment page = %q", w.Body.String())
	}
	if got := h.user(222).WalletBalance; got != 107000 {
		t.Fatalf("balance after duplicate refund = %d, want 107000 (external share only)", got)
	}
	st := h.ws.loadSalesBotState()
	if st.Orders["ord-dup"].GatewayTxID != "zarinpal:11111" {
		t.Fatalf("recorded tx overwritten: %+v", st.Orders["ord-dup"])
	}
	tombstones := 0
	for _, txn := range st.WalletTxns {
		if txn.Kind == "refund" && txn.OrderID == "ord-dup:dup-refund:zarinpal:22222" {
			tombstones++
			if txn.Delta != 100000 {
				t.Fatalf("tombstone delta = %d, want 100000", txn.Delta)
			}
		}
	}
	if tombstones != 1 {
		t.Fatalf("dup-refund tombstones = %d, want 1", tombstones)
	}
	// Repeat callback with the same second tx: no second credit.
	h.callback("gw=zarinpal&order=ord-dup&Authority=A0002&Status=OK")
	if got := h.user(222).WalletBalance; got != 107000 {
		t.Fatalf("repeat duplicate callback credited again: %d", got)
	}
	// Callback with the original tx: already-confirmed no-op.
	refID = 11111
	w = h.callback("gw=zarinpal&order=ord-dup&Authority=A0002&Status=OK")
	if !strings.Contains(w.Body.String(), "قبلاً تأیید شده") {
		t.Fatalf("original tx page = %q", w.Body.String())
	}
	if got := h.user(222).WalletBalance; got != 107000 {
		t.Fatalf("original tx callback moved money: %d", got)
	}
	// A third distinct tx is another extra payment: refunded too.
	refID = 33333
	h.callback("gw=zarinpal&order=ord-dup&Authority=A0002&Status=OK")
	if got := h.user(222).WalletBalance; got != 207000 {
		t.Fatalf("third payment refund balance = %d, want 207000", got)
	}
}

// Round 86 item 2 (fallback): when the duplicate refund cannot be
// applied (wallet overflow), the order is MoneyPending, admins are
// alerted and the buyer sees an under-review page — never a fake
// already-confirmed.
func TestRound86DuplicateRefundPendingOnOverflow(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	h.accept(222, "buyer")
	now := time.Now().Unix()
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		if strings.Contains(req.URL, "verify.json") {
			return 200, map[string]any{"data": map[string]any{
				"message": "Verified", "ref_id": float64(22222)}}, nil
		}
		return 404, nil, fmt.Errorf("unexpected %s", req.URL)
	})
	h.seed(func(st *salesBotState) {
		st.Users["222"].WalletBalance = math.MaxInt64 - 10
		st.Orders["ord-dup"] = &salesBotOrder{
			ID: "ord-dup", Kind: "new", TelegramUserID: 222,
			Status: "approved", PayMethod: "online", Paid: true,
			GatewayID: "zarinpal", GatewayRef: "A0002",
			GatewayTxID: "zarinpal:11111",
			Price:       150000, ListPrice: 150000,
			CreatedAt: now, UpdatedAt: now,
		}
	})
	w := h.callback("gw=zarinpal&order=ord-dup&Authority=A0002&Status=OK")
	if !strings.Contains(w.Body.String(), "در حال بررسی") {
		t.Fatalf("overflow duplicate page = %q, want under-review", w.Body.String())
	}
	st := h.ws.loadSalesBotState()
	if !st.Orders["ord-dup"].MoneyPending {
		t.Fatalf("order not MoneyPending: %+v", st.Orders["ord-dup"])
	}
	if got := h.user(222).WalletBalance; got != math.MaxInt64-10 {
		t.Fatalf("balance moved on refused refund: %d", got)
	}
	if !strings.Contains(h.fake.allTextsTo(111), "پرداخت دوم") &&
		!strings.Contains(h.fake.allTextsTo(999), "پرداخت دوم") {
		t.Fatal("admin duplicate-payment alert not sent")
	}
}

// Round 86 item 3: receipt resend obeys the sales pause for the
// order kind in both the mini app and the bot; admin, existing
// panel owner (round 82) and wallet-charge orders stay exempt.
func TestRound86ResendReceiptPause(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	h.accept(111, "admin")
	now := time.Now().Unix()
	mk := func(id, kind string, userID int64) *salesBotOrder {
		return &salesBotOrder{
			ID: id, Kind: kind, TelegramUserID: userID,
			Status: "rejected", PayMethod: "card",
			Price: 150000, ListPrice: 150000, CreatedAt: now, UpdatedAt: now,
		}
	}
	h.seed(func(st *salesBotState) {
		st.Shop.PauseDNS = true
		st.Shop.PausePanel = true
		st.Orders["ord-dns"] = mk("ord-dns", "new", 222)
		st.Orders["ord-panel"] = mk("ord-panel", "panel", 222)
		st.Orders["ord-top"] = mk("ord-top", "topup", 222)
		st.Orders["ord-admin"] = mk("ord-admin", "new", 111)
	})
	init := h.initData(222, "buyer")
	r := h.miniAPI(t, map[string]any{"action": "orders/resend",
		"init_data": init, "order_id": "ord-dns", "receipt": "receipt dns 1"})
	if r["ok"] == true || r["error"] != "paused" {
		t.Fatalf("mini resend DNS during pause = %v, want paused", r)
	}
	r = h.miniAPI(t, map[string]any{"action": "orders/resend",
		"init_data": init, "order_id": "ord-panel", "receipt": "receipt panel 1"})
	if r["ok"] == true || r["error"] != "paused" {
		t.Fatalf("mini resend panel during pause = %v, want paused", r)
	}
	st := h.ws.loadSalesBotState()
	if st.Orders["ord-dns"].Status != "rejected" || st.Orders["ord-panel"].Status != "rejected" {
		t.Fatalf("paused resend re-entered pending: dns=%q panel=%q",
			st.Orders["ord-dns"].Status, st.Orders["ord-panel"].Status)
	}
	// Bot path: same pause, order stays rejected.
	h.cb(222, "buyer", "order:resend:ord-dns")
	h.msg(222, "buyer", "receipt dns bot 1")
	if got := h.ws.loadSalesBotState().Orders["ord-dns"]; got.Status != "rejected" {
		t.Fatalf("bot resend bypassed pause: %+v", got)
	}
	if last := h.fake.lastTextTo(222); !strings.Contains(last, "متوقف") &&
		!strings.Contains(last, "paused") {
		t.Fatalf("bot paused message missing: %q", h.fake.lastTextTo(222))
	}
	// Wallet charge stays exempt in the bot during both pauses.
	h.cb(222, "buyer", "order:resend:ord-top")
	h.msg(222, "buyer", "receipt topup 1")
	if got := h.ws.loadSalesBotState().Orders["ord-top"]; got.Status != "pending" {
		t.Fatalf("topup resend blocked by pause: %+v", got)
	}
	// Admin stays exempt in the mini app.
	r = h.miniAPI(t, map[string]any{"action": "orders/resend",
		"init_data": h.initData(111, "admin"), "order_id": "ord-admin",
		"receipt": "receipt admin 1"})
	if r["ok"] != true {
		t.Fatalf("admin resend during pause = %v", r)
	}
	// Existing panel owner renewal stays exempt (round 82).
	owner := mtCreateReseller(t, h.ws, "r86-owner", database.NodeModeMaster, database.BillingManual, 0)
	owner.TelegramUserID = "222"
	if err := h.ws.db.SaveReseller(*owner); err != nil {
		t.Fatal(err)
	}
	r = h.miniAPI(t, map[string]any{"action": "orders/resend",
		"init_data": init, "order_id": "ord-panel", "receipt": "receipt panel 2"})
	if r["ok"] != true {
		t.Fatalf("panel owner resend during pause = %v", r)
	}
	if got := h.ws.loadSalesBotState().Orders["ord-panel"]; got.Status != "pending" {
		t.Fatalf("panel owner order = %+v, want pending", got)
	}
	// DNS order is still paused for the same buyer.
	r = h.miniAPI(t, map[string]any{"action": "orders/resend",
		"init_data": init, "order_id": "ord-dns", "receipt": "receipt dns 2"})
	if r["ok"] == true || r["error"] != "paused" {
		t.Fatalf("mini resend DNS still paused = %v", r)
	}
}

// Round 86 item 4: a failed bulk charge lands in FailedUsers (not
// DoneUsers), keeps the run unfinished, is reported in the
// response, and a resume retries only the failed user.
func TestRound86BulkChargeFailures(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Users["222"] = &salesBotUser{ID: 222, Lang: "en"}
		// Overflow: walletMove refuses the credit whole.
		st.Users["333"] = &salesBotUser{ID: 333, Lang: "en",
			WalletBalance: math.MaxInt64 - 10}
	})
	bulk := func() map[string]any {
		res, err := panelDo(t, h.ws, "bulk_users", map[string]any{
			"mode": "bot", "amount": 1000, "days": 0,
			"confirm": true, "idempotency_key": "r86-bulk",
		})
		if err != nil {
			t.Fatal(err)
		}
		return res.(map[string]any)
	}
	res := bulk()
	if res["charged"] != 1 || res["failed"] != 1 || res["failed_users_count"] != 1 {
		t.Fatalf("bulk result = %v, want charged 1 failed 1", res)
	}
	if fu, _ := res["failed_users"].([]int64); len(fu) != 1 || fu[0] != 333 {
		t.Fatalf("failed_users = %v, want [333]", res["failed_users"])
	}
	run := h.ws.loadSalesBotState().Shop.BulkRuns["r86-bulk"]
	if run.Finished {
		t.Fatal("run finished despite a failed charge")
	}
	for _, id := range run.DoneUsers {
		if id == 333 {
			t.Fatal("failed user recorded in DoneUsers")
		}
	}
	if len(run.FailedUsers) != 1 || run.FailedUsers[0] != 333 {
		t.Fatalf("FailedUsers = %v, want [333]", run.FailedUsers)
	}
	if got := h.user(222).WalletBalance; got != 1000 {
		t.Fatalf("charged user balance = %d, want 1000", got)
	}
	// Resume while still overflowing: retries, no double charge.
	res = bulk()
	if res["charged"] != 1 || res["failed"] != 1 {
		t.Fatalf("resume result = %v, want charged 1 failed 1", res)
	}
	if got := h.user(222).WalletBalance; got != 1000 {
		t.Fatalf("resume double-charged done user: %d", got)
	}
	// Fix the balance; resume lands the failed user exactly once.
	h.seed(func(st *salesBotState) { st.Users["333"].WalletBalance = 500 })
	res = bulk()
	if res["charged"] != 2 || res["failed"] != 0 || res["failed_users_count"] != 0 {
		t.Fatalf("final resume = %v, want charged 2 failed 0", res)
	}
	if got := h.user(333).WalletBalance; got != 1500 {
		t.Fatalf("recovered user balance = %d, want 1500", got)
	}
	if got := h.user(222).WalletBalance; got != 1000 {
		t.Fatalf("done user charged again on final resume: %d", got)
	}
	run = h.ws.loadSalesBotState().Shop.BulkRuns["r86-bulk"]
	if !run.Finished || len(run.FailedUsers) != 0 {
		t.Fatalf("run after success = %+v, want finished, no failures", run)
	}
	found := false
	for _, id := range run.DoneUsers {
		if id == 333 {
			found = true
		}
	}
	if !found {
		t.Fatal("recovered user not in DoneUsers")
	}
}

// Round 86 item 4 (panel mode): a user without a panel wallet —
// no panel at all, or a manual panel — is an expected skip, not
// a failure.
func TestRound86BulkPanelSkipNoWallet(t *testing.T) {
	h := newShopHarness(t)
	owner := mtCreateReseller(t, h.ws, "r86-manual", database.NodeModeMaster, database.BillingManual, 0)
	owner.TelegramUserID = "333"
	if err := h.ws.db.SaveReseller(*owner); err != nil {
		t.Fatal(err)
	}
	h.seed(func(st *salesBotState) {
		st.Users["222"] = &salesBotUser{ID: 222, Lang: "en"}
		st.Users["333"] = &salesBotUser{ID: 333, Lang: "en"}
	})
	res, err := panelDo(t, h.ws, "bulk_users", map[string]any{
		"mode": "panel", "amount": 1000, "days": 0,
		"confirm": true, "idempotency_key": "r86-bulk-panel",
	})
	if err != nil {
		t.Fatal(err)
	}
	got := res.(map[string]any)
	if got["charged"] != 0 || got["failed"] != 0 {
		t.Fatalf("panel bulk result = %v, want charged 0 failed 0 (expected skips)", got)
	}
	run := h.ws.loadSalesBotState().Shop.BulkRuns["r86-bulk-panel"]
	if !run.Finished || len(run.FailedUsers) != 0 || len(run.DoneUsers) != 2 {
		t.Fatalf("panel bulk run = %+v, want finished with 2 done skips", run)
	}
	if h.user(222).WalletBalance != 0 || h.user(333).WalletBalance != 0 {
		t.Fatal("panel-mode skip touched a bot wallet")
	}
}

// Round 86 item 5: an auto-renew claim orphaned by a crash (stale
// timestamp, or legacy claim without one) with no corresponding
// order is freed and the cycle still charges; a fresh claim and a
// claim with a corresponding order are kept.
func TestRound86AutoRenewStaleClaimReleased(t *testing.T) {
	h := newShopHarness(t)
	expiry := time.Now().Add(12 * time.Hour)
	now := time.Now().Unix()
	type tc struct {
		userID   int64
		claimAt  int64
		withOrd  bool
		charged  bool
		clientID string
	}
	cases := []tc{
		{userID: 222, claimAt: now - 3600, charged: true}, // stale, no order
		{userID: 333, claimAt: 0, charged: true},          // legacy, no order
		{userID: 444, claimAt: now, charged: false},       // fresh claim
		{userID: 555, claimAt: now - 3600, withOrd: true}, // stale, order exists
	}
	h.seed(func(st *salesBotState) {
		for _, c := range cases {
			st.Users[fmt.Sprint(c.userID)] = &salesBotUser{
				ID: c.userID, Lang: "en", WalletBalance: 500000}
		}
	})
	for i := range cases {
		c := &cases[i]
		client := database.Client{
			ID: sbRandomHex(8), Name: fmt.Sprintf("r86-%d", c.userID),
			Token: "tok-" + sbRandomHex(8), Enabled: true,
			ProfilePlan: "gaming", TrafficLimitGB: 50,
			ExpiresAt: expiry, CreatedAt: time.Now().UTC(),
		}
		if err := h.ws.db.SaveClient(client); err != nil {
			t.Fatal(err)
		}
		c.clientID = client.ID
	}
	h.ws.clients.Reload()
	h.seed(func(st *salesBotState) {
		for _, c := range cases {
			st.Subscriptions[c.clientID] = &salesBotSubscription{
				TelegramUserID: c.userID, PanelClientID: c.clientID,
				Profile: "gaming", PlanID: "gaming-30",
				ExpiresAt: expiry.Unix(), AutoRenew: true,
				AutoRenewMaxAmount:   150000,
				AutoRenewClaimExpiry: expiry.Unix(),
				AutoRenewClaimAt:     c.claimAt,
			}
			if c.withOrd {
				st.Orders["ord-r86-555"] = &salesBotOrder{
					ID: "ord-r86-555", Kind: "renewal", TelegramUserID: c.userID,
					PanelClientID: c.clientID, Status: "provisioning",
					PayMethod: "wallet", Paid: true, Price: 150000,
					PreExpiry: expiry.Unix(),
					CreatedAt: c.claimAt + 10, UpdatedAt: c.claimAt + 10,
				}
			}
		}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.processAutoRenewals()
	for _, c := range cases {
		want := int64(500000)
		if c.charged {
			want -= 150000
		}
		if got := h.user(c.userID).WalletBalance; got != want {
			t.Errorf("user %d balance = %d, want %d", c.userID, got, want)
		}
		client, err := h.ws.clients.GetClient(c.clientID)
		if err != nil {
			t.Fatal(err)
		}
		if c.charged && !client.ExpiresAt.After(expiry.Add(29*24*time.Hour)) {
			t.Errorf("user %d expiry = %v, want ~+30d from %v", c.userID, client.ExpiresAt, expiry)
		}
		if !c.charged && !client.ExpiresAt.Equal(expiry) {
			t.Errorf("user %d expiry moved to %v, want unchanged %v", c.userID, client.ExpiresAt, expiry)
		}
		sub := h.ws.loadSalesBotState().Subscriptions[c.clientID]
		if c.charged && sub.AutoRenewClaimAt == 0 {
			t.Errorf("user %d new claim has no timestamp", c.userID)
		}
		if !c.charged && sub.AutoRenewClaimExpiry != expiry.Unix() {
			t.Errorf("user %d claim was freed: %+v", c.userID, sub)
		}
	}
	// Second run charges nobody again for the same cycle.
	rt = h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.processAutoRenewals()
	for _, c := range cases {
		want := int64(500000)
		if c.charged {
			want -= 150000
		}
		if got := h.user(c.userID).WalletBalance; got != want {
			t.Errorf("second run user %d balance = %d, want %d", c.userID, got, want)
		}
	}
}
