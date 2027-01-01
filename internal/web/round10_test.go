package web

import (
	"fmt"
	"testing"
	"time"
)

// Round 10 bug 9: cheap idempotency records (accept_rules, ticket
// replies) must not evict financial ones, per-user floods evict
// only their own oldest same-class records, and stored responses
// carry no state/pay_url/note.
func TestRound10IdemCheapFloodKeepsFinancial(t *testing.T) {
	now := time.Now().Unix()
	records := map[string]miniAppIdemRecord{}
	financial := miniAppIdemRecord{
		UserID: 1, Action: "buy", Financial: true, At: now - 3600,
		Response: map[string]any{"ok": true, "order_id": "ord-1",
			"state": map[string]any{"balance": 1}, "pay_url": "https://pay.example/x",
			"note": "card 6037", "session_token": "secret"},
	}
	if !miniAppIdemStore(records, "1|buy-key", financial, now) {
		t.Fatal("financial record refused")
	}
	stored := records["1|buy-key"].Response
	for _, sensitive := range []string{"state", "pay_url", "note", "session_token"} {
		if _, held := stored[sensitive]; held {
			t.Errorf("stored response still holds %q: %v", sensitive, stored)
		}
	}
	if stored["detail_omitted"] != true || stored["order_id"] != "ord-1" {
		t.Errorf("stored response = %v, want order_id + detail_omitted", stored)
	}

	// Flood cheap records from many users past the cheap cap: the
	// financial record (the oldest overall) must survive.
	for i := 0; i < miniAppIdemCheapCap+500; i++ {
		user := int64(1000 + i/miniAppIdemPerUserCheap)
		miniAppIdemStore(records, fmt.Sprintf("%d|cheap-%d", user, i),
			miniAppIdemRecord{UserID: user, Action: "accept_rules",
				Response: map[string]any{"ok": true}, At: now - 1800 + int64(i)}, now)
	}
	if _, held := records["1|buy-key"]; !held {
		t.Fatal("cheap flood evicted the financial record")
	}
	cheap := 0
	for _, r := range records {
		if !r.financial() {
			cheap++
		}
	}
	if cheap != miniAppIdemCheapCap {
		t.Fatalf("cheap records = %d, want cap %d", cheap, miniAppIdemCheapCap)
	}

	// One user flooding cheap keys evicts only their own oldest.
	for i := 0; i < miniAppIdemPerUserCheap+10; i++ {
		miniAppIdemStore(records, fmt.Sprintf("7|cheap-%d", i),
			miniAppIdemRecord{UserID: 7, Action: "ticket_reply",
				Response: map[string]any{"ok": true}, At: now + int64(i)}, now)
	}
	own := 0
	for _, r := range records {
		if r.UserID == 7 {
			own++
		}
	}
	if own != miniAppIdemPerUserCheap {
		t.Fatalf("per-user cheap records = %d, want %d", own, miniAppIdemPerUserCheap)
	}
	if _, held := records["7|cheap-0"]; held {
		t.Fatal("oldest own cheap record kept past the per-user cap")
	}
	if _, held := records["1|buy-key"]; !held {
		t.Fatal("per-user cheap flood evicted the financial record")
	}
}

// Round 10 bug 9 (cont.): with the global cap full of financial
// records, a cheap record is refused instead of evicting a
// purchase; a new financial record evicts the oldest financial.
func TestRound10IdemFullOfFinancialRefusesCheap(t *testing.T) {
	now := time.Now().Unix()
	records := map[string]miniAppIdemRecord{}
	for i := 0; i < miniAppIdemCap; i++ {
		user := int64(2000 + i/miniAppIdemPerUserFinancial)
		if !miniAppIdemStore(records, fmt.Sprintf("%d|fin-%d", user, i),
			miniAppIdemRecord{UserID: user, Action: "buy", Financial: true,
				Response: map[string]any{"ok": true}, At: now - 3600 + int64(i)}, now) {
			t.Fatalf("financial record %d refused below the cap", i)
		}
	}
	if len(records) != miniAppIdemCap {
		t.Fatalf("records = %d, want cap %d", len(records), miniAppIdemCap)
	}
	if miniAppIdemStore(records, "9|cheap",
		miniAppIdemRecord{UserID: 9, Action: "accept_rules",
			Response: map[string]any{"ok": true}, At: now}, now) {
		t.Fatal("cheap record stored by evicting a financial one")
	}
	if len(records) != miniAppIdemCap {
		t.Fatalf("records after refused cheap = %d, want %d", len(records), miniAppIdemCap)
	}
	if !miniAppIdemStore(records, "9|fin-new",
		miniAppIdemRecord{UserID: 9, Action: "topup", Financial: true,
			Response: map[string]any{"ok": true}, At: now}, now) {
		t.Fatal("new financial record refused at the cap")
	}
	if len(records) != miniAppIdemCap {
		t.Fatalf("records after financial insert = %d, want %d", len(records), miniAppIdemCap)
	}
}

// Round 10 bugs 3+4+5+9 (API): empty coupon_check is refused, the
// state exposes only any_online for servers and the real panel
// trial days, and a replayed buy carries fresh state, no stored
// pay_url/state, and does not charge twice.
func TestRound10MiniAppCouponServersTrialReplay(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Users["444"] = &salesBotUser{ID: 444, Username: "buyer", Lang: "fa", WalletBalance: 500000}
		st.Shop.PanelTrialDays = intPtr84(7)
	})
	init := h.initData(444, "buyer")
	if res := h.miniAPI(t, map[string]any{
		"init_data": init, "action": "accept_rules"}); res["ok"] != true {
		t.Fatalf("accept_rules = %v", res)
	}
	res := h.miniAPI(t, map[string]any{"init_data": init, "action": "me"})
	state, _ := res["state"].(map[string]any)
	servers, _ := state["servers"].(map[string]any)
	if len(servers) != 1 {
		t.Fatalf("servers = %v, want only any_online", servers)
	}
	if _, held := servers["any_online"]; !held {
		t.Fatalf("servers = %v, want any_online", servers)
	}
	panel, _ := state["panel"].(map[string]any)
	if panel["trial_days"] != float64(7) {
		t.Fatalf("panel trial_days = %v, want the shop setting 7", panel["trial_days"])
	}

	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "coupon_check",
		"plan_id": "gaming-30", "coupon_code": "  "})
	if res["ok"] == true || res["error"] != "coupon_empty" {
		t.Fatalf("empty coupon_check = %v, want coupon_empty refusal", res)
	}

	buy := map[string]any{
		"init_data": init, "action": "buy", "plan_id": "gaming-30",
		"pay_method": "wallet", "idempotency_key": "r10-buy"}
	res = h.miniAPI(t, buy)
	if res["ok"] != true {
		t.Fatalf("buy = %v", res)
	}
	balanceAfterBuy := h.user(444).WalletBalance
	rec, held := h.ws.loadSalesBotState().MiniAppIdem["444|r10-buy"]
	if !held {
		t.Fatal("buy idempotency record not stored")
	}
	if !rec.Financial || rec.Action != "buy" {
		t.Fatalf("stored record class = %+v, want financial buy", rec)
	}
	for _, sensitive := range []string{"state", "pay_url", "note", "session_token"} {
		if _, held := rec.Response[sensitive]; held {
			t.Errorf("stored buy response holds %q", sensitive)
		}
	}
	res = h.miniAPI(t, buy)
	if res["ok"] != true || res["replayed"] != true {
		t.Fatalf("buy replay = %v", res)
	}
	if _, held := res["state"].(map[string]any); !held {
		t.Fatalf("buy replay carries no fresh state: %v", res)
	}
	if got := h.user(444).WalletBalance; got != balanceAfterBuy {
		t.Fatalf("replay charged again: balance %d, want %d", got, balanceAfterBuy)
	}
}
