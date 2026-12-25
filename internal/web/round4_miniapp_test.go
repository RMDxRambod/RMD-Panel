package web

import "testing"

// Round 4: initData one-time + session reuse, idempotency replay
// and conflict, price_changed on stale expected price.
func TestRound4MiniAppReplayIdempotencyPrice(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "fa", WalletBalance: 500000}
	})
	init := h.initData(222, "buyer")
	res := h.miniAPI(t, map[string]any{"init_data": init, "action": "accept_rules", "idempotency_key": "r4-rules"})
	if res["ok"] != true {
		t.Fatalf("accept_rules = %v", res)
	}
	// Replay same key+body: stored response, no double effect.
	res2 := h.miniAPI(t, map[string]any{"init_data": init, "action": "accept_rules", "idempotency_key": "r4-rules"})
	if res2["ok"] != true {
		t.Fatalf("idempotent replay = %v", res2)
	}
	// Same key, different body: conflict.
	res3 := h.miniAPI(t, map[string]any{"init_data": init, "action": "gift", "coupon_code": "X", "idempotency_key": "r4-rules"})
	if res3["error"] != "idempotency_conflict" {
		t.Fatalf("idempotency conflict = %v", res3)
	}
	// Raw initData replay without session token (bypass harness
	// session cache by clearing it) must be refused.
	h.miniSess = map[string]string{}
	res4 := h.miniAPI(t, map[string]any{"init_data": init, "action": "me"})
	if res4["error"] != "init_data_replayed" {
		t.Fatalf("initData replay = %v", res4)
	}
	// Fresh session: stale expected price refused.
	init2 := h.initData(333, "buyer2")
	h.seed(func(st *salesBotState) {
		st.Users["333"] = &salesBotUser{ID: 333, Username: "buyer2", Lang: "fa", WalletBalance: 500000}
	})
	h.miniAPI(t, map[string]any{"init_data": init2, "action": "accept_rules", "idempotency_key": "r4-rules2"})
	res5 := h.miniAPI(t, map[string]any{"init_data": init2, "action": "buy", "plan_id": "gaming-30",
		"pay_method": "wallet", "expected_price": 1, "idempotency_key": "r4-buy"})
	if res5["error"] != "price_changed" {
		t.Fatalf("stale price = %v", res5)
	}
}
