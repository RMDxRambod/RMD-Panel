package web

import (
	"strings"
	"testing"
)

// Round 7 (mini app): coupon_check, the plan price in state,
// expected_price / expected_wallet_share and the charge all quote
// through quotePlan — coupon, then campaign + first-buy on the
// remainder. Quoting only the coupon in the mini app made the page
// send an expected_price the charge never matched, looping on
// price_changed whenever a campaign/first-buy discount was active.
func TestRound7MiniAppQuoteParity(t *testing.T) {
	seed := func(balance int64) func(st *salesBotState) {
		return func(st *salesBotState) {
			st.Shop.CampaignEnabled = true
			st.Shop.CampaignPercent = 20
			st.Shop.FirstBuyPercent = 10
			st.Coupons["SALE10"] = &salesCoupon{Code: "SALE10", Kind: "percent",
				Value: 10, Enabled: true}
			st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer",
				Lang: "fa", WalletBalance: balance}
		}
	}

	// Largest discount only: campaign 20% beats coupon/first-buy 10%.
	h := newShopHarness(t)
	h.seed(seed(200000))
	init := h.initData(222, "buyer")
	if res := h.miniAPI(t, map[string]any{
		"init_data": init, "action": "accept_rules"}); res["ok"] != true {
		t.Fatalf("accept_rules = %v", res)
	}
	// State plan price is the no-coupon quote (150000 -20% = 120000),
	// so a buy without checking a coupon sends a matching
	// expected_price instead of the list price.
	res := h.miniAPI(t, map[string]any{"init_data": init, "action": "me"})
	state, _ := res["state"].(map[string]any)
	plans, _ := state["plans"].([]any)
	if len(plans) != 1 {
		t.Fatalf("state plans = %v", state["plans"])
	}
	plan0, _ := plans[0].(map[string]any)
	if plan0["price"] != float64(120000) || plan0["list_price"] != float64(150000) {
		t.Fatalf("state plan quote = %v, want price 120000 list 150000", plan0)
	}
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "coupon_check",
		"plan_id": "gaming-30", "coupon_code": "SALE10"})
	if res["ok"] != true || res["due"] != float64(120000) ||
		res["discount"] != float64(30000) {
		t.Fatalf("coupon_check = %v, want due 120000 discount 30000", res)
	}
	// The due coupon_check quoted is accepted as expected_price and
	// is exactly what the wallet is charged (no price_changed loop).
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "buy", "plan_id": "gaming-30",
		"coupon_code": "SALE10", "pay_method": "wallet",
		"expected_price": 120000})
	if res["ok"] != true || res["status"] != "approved" ||
		res["price"] != float64(120000) {
		t.Fatalf("buy at quoted due = %v", res)
	}
	if got := h.user(222).WalletBalance; got != 200000-120000 {
		t.Fatalf("balance = %d, want %d", got, 200000-94500)
	}

	// Without a coupon, split payment: quoted due 120000, wallet
	// share 100000, external 20000. expected_price comes from the
	// state plan price; expected_wallet_share is the full balance
	// the page sends for a split.
	h2 := newShopHarness(t)
	h2.enableZarinpal()
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		if strings.Contains(req.URL, "request.json") {
			return 200, map[string]any{"data": map[string]any{"authority": "AQ7"}}, nil
		}
		return 200, map[string]any{"data": map[string]any{"message": "Verified", "ref_id": float64(7)}}, nil
	})
	h2.seed(seed(100000))
	init2 := h2.initData(222, "buyer")
	if res := h2.miniAPI(t, map[string]any{
		"init_data": init2, "action": "accept_rules"}); res["ok"] != true {
		t.Fatalf("accept_rules h2 = %v", res)
	}
	res = h2.miniAPI(t, map[string]any{
		"init_data": init2, "action": "buy", "plan_id": "gaming-30",
		"pay_method": "wallet_online", "online_id": "zarinpal",
		"expected_price": 120000, "expected_wallet_share": 100000})
	if res["ok"] != true || res["price"] != float64(120000) ||
		res["wallet_used"] != float64(100000) ||
		res["external_due"] != float64(20000) {
		t.Fatalf("split buy at quoted due = %v", res)
	}
	if got := h2.user(222).WalletBalance; got != 0 {
		t.Fatalf("h2 balance = %d, want 0 (wallet share debited)", got)
	}
}
