package web

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// Split payment: wallet share + external share (online/card).

func splitSeedBalance(h *shopHarness, userID, balance int64) {
	h.seed(func(st *salesBotState) {
		key := fmt.Sprint(userID)
		u := st.Users[key]
		if u == nil {
			u = &salesBotUser{ID: userID, Lang: "en"}
			st.Users[key] = u
		}
		u.WalletBalance = balance
	})
}

func splitOnlyOrder(t *testing.T, h *shopHarness) *salesBotOrder {
	t.Helper()
	st := h.ws.loadSalesBotState()
	if len(st.Orders) != 1 {
		t.Fatalf("orders = %d, want 1", len(st.Orders))
	}
	for _, o := range st.Orders {
		return o
	}
	return nil
}

func splitBuyToPayChoice(h *shopHarness, userID int64, username string) {
	h.cb(userID, username, "menu:buy")
	h.cb(userID, username, "profile:gaming")
	h.cb(userID, username, "plan:gaming-30")
	h.cb(userID, username, h.fake.lastCallbackDataIn(float64(userID), "pay:"))
}

// Split online: the gateway is asked for, and verifies, only the
// external share; the wallet share is debited at order creation.
func TestSplitPaymentOnlineBot(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	var createAmount, verifyAmount int64
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		body, _ := req.JSONBody.(map[string]any)
		switch {
		case strings.Contains(req.URL, "request.json"):
			createAmount, _ = body["amount"].(int64)
			return 200, map[string]any{"data": map[string]any{"authority": "ASPLIT1"}}, nil
		case strings.Contains(req.URL, "verify.json"):
			verifyAmount, _ = body["amount"].(int64)
			if verifyAmount != 100000 {
				return 200, map[string]any{"data": map[string]any{"message": "NOK"}}, nil
			}
			return 200, map[string]any{"data": map[string]any{
				"message": "Verified", "ref_id": float64(4242)}}, nil
		}
		return 404, nil, fmt.Errorf("unexpected %s", req.URL)
	})
	splitSeedBalance(h, 222, 50000)
	h.accept(222, "buyer")
	splitBuyToPayChoice(h, 222, "buyer")
	if h.fake.lastCallbackDataIn(222, "paymethod:wallet_online:zarinpal") == "" {
		t.Fatalf("split online button missing; last %q", h.fake.lastTextTo(222))
	}
	if h.fake.lastCallbackDataIn(222, "paymethod:wallet_card") == "" {
		t.Fatal("split card button missing")
	}
	for _, b := range h.fake.buttonsIn(222) {
		if b["callback_data"] == "paymethod:wallet" {
			t.Fatal("pure wallet offered with insufficient balance")
		}
	}
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "50,000") ||
		!strings.Contains(text, "100,000") {
		t.Fatalf("split shares not shown: %q", text)
	}
	h.cb(222, "buyer", "paymethod:wallet_online:zarinpal")
	if createAmount != 100000 {
		t.Fatalf("gateway create amount = %d, want external share 100000", createAmount)
	}
	order := splitOnlyOrder(t, h)
	if order.PayMethod != "wallet_online" || order.Price != 150000 ||
		order.WalletUsed != 50000 || orderExternalDue(order) != 100000 ||
		order.Status != "awaiting_payment" || order.Paid {
		t.Fatalf("split online order = %+v", order)
	}
	if got := h.user(222).WalletBalance; got != 0 {
		t.Fatalf("balance after split creation = %d, want 0 (share debited)", got)
	}
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "100,000") {
		t.Fatalf("online screen does not show external share: %q", text)
	}
	w := h.callback("gw=zarinpal&order=" + order.ID + "&Authority=ASPLIT1&Status=OK")
	if verifyAmount != 100000 {
		t.Fatalf("gateway verify amount = %d, want external share 100000", verifyAmount)
	}
	if !strings.Contains(w.Body.String(), "تأیید شد") {
		t.Fatalf("verified split callback page = %q", w.Body.String())
	}
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 1 {
		t.Fatalf("clients after split callback = %d, want 1", len(clients))
	}
	if got := h.user(222).WalletBalance; got != 0 {
		t.Fatalf("balance after settle = %d, want 0", got)
	}
	// Repeat callback settles nothing twice.
	h.callback("gw=zarinpal&order=" + order.ID + "&Authority=ASPLIT1&Status=OK")
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 1 {
		t.Fatal("repeat split callback provisioned twice")
	}
	sbAssertBuyerClean(t, h.fake.allTextsTo(222))
}

// Split card: the card screen quotes the external share, the wallet
// share is debited when the receipt registers the order, rejection
// returns it exactly once, a resent receipt debits it again, and
// approval provisions. Referral commission is on the full price.
func TestSplitPaymentCardRejectResendApprove(t *testing.T) {
	h := newShopHarness(t)
	splitSeedBalance(h, 222, 50000)
	h.seed(func(st *salesBotState) {
		st.Shop.ReferralPercent = 10
		st.Users["333"] = &salesBotUser{ID: 333, Lang: "en"}
		st.Users["222"].ReferrerID = 333
	})
	h.accept(222, "buyer")
	splitBuyToPayChoice(h, 222, "buyer")
	h.cb(222, "buyer", "paymethod:wallet_card")
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "150,000") ||
		!strings.Contains(text, "50,000") || !strings.Contains(text, "100,000") {
		t.Fatalf("split card screen shares missing: %q", text)
	}
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("balance before receipt = %d, want 50000 (not yet debited)", got)
	}
	h.msg(222, "buyer", "receipt split external 100k")
	order := splitOnlyOrder(t, h)
	if order.PayMethod != "wallet_card" || order.WalletUsed != 50000 ||
		order.Status != "pending" || order.Paid {
		t.Fatalf("split card order = %+v", order)
	}
	if got := h.user(222).WalletBalance; got != 0 {
		t.Fatalf("balance after receipt = %d, want 0", got)
	}
	if text := h.fake.allTextsTo(111); !strings.Contains(text, "سهم کیف پول") ||
		!strings.Contains(text, "سهم بیرونی") {
		t.Fatalf("admin notification lacks split shares: %q", text)
	}
	// Admin rejects: wallet share returns exactly once.
	h.cb(111, "admin", "order:reject:"+order.ID)
	h.cb(111, "admin", "ord:rj:"+order.ID+":5")
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("balance after reject = %d, want 50000", got)
	}
	h.cb(111, "admin", "ord:rj:"+order.ID+":5")
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("second reject refunded again: %d", got)
	}
	// Buyer resends a fresh receipt: the returned share is debited
	// again, so approval cannot happen for the external share alone.
	h.cb(222, "buyer", "order:resend:"+order.ID)
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "100,000") {
		t.Fatalf("resend prompt lacks external share: %q", text)
	}
	h.msg(222, "buyer", "receipt split external retry")
	if got := h.user(222).WalletBalance; got != 0 {
		t.Fatalf("balance after resend = %d, want 0 (share re-debited)", got)
	}
	if got := splitOnlyOrder(t, h).Status; got != "pending" {
		t.Fatalf("order status after resend = %q, want pending", got)
	}
	h.cb(111, "admin", "order:approve:"+order.ID)
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 1 {
		t.Fatalf("clients after split card approval = %d, want 1", len(clients))
	}
	if got := h.user(222).WalletBalance; got != 0 {
		t.Fatalf("balance after approval = %d, want 0", got)
	}
	if got := h.user(333).WalletBalance; got != 15000 {
		t.Fatalf("referral commission = %d, want 10000 (round 68: 10%% of external share only)", got)
	}
	sbAssertBuyerClean(t, h.fake.allTextsTo(222))
}

// Gateway-create failure and admin rejection of an awaiting split
// online order both return the wallet share exactly once; a late
// verified callback on the rejected order provisions nothing but
// refunds the external share to the wallet (round 13 — it used to
// strand that money).
func TestSplitPaymentGatewayFailureAndAwaitingReject(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	failCreate := true
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		if strings.Contains(req.URL, "request.json") {
			if failCreate {
				return 200, map[string]any{"data": map[string]any{}}, nil
			}
			return 200, map[string]any{"data": map[string]any{"authority": "ASPLIT2"}}, nil
		}
		return 200, map[string]any{"data": map[string]any{
			"message": "Verified", "ref_id": float64(7)}}, nil
	})
	splitSeedBalance(h, 222, 50000)
	h.accept(222, "buyer")
	splitBuyToPayChoice(h, 222, "buyer")
	h.cb(222, "buyer", "paymethod:wallet_online:zarinpal")
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("balance after gateway failure = %d, want 50000 (share returned)", got)
	}
	if st := h.ws.loadSalesBotState(); len(st.Orders) != 0 {
		t.Fatalf("gateway failure left orders: %+v", st.Orders)
	}

	failCreate = false
	splitBuyToPayChoice(h, 222, "buyer")
	h.cb(222, "buyer", "paymethod:wallet_online:zarinpal")
	order := splitOnlyOrder(t, h)
	if got := h.user(222).WalletBalance; got != 0 {
		t.Fatalf("balance after split creation = %d, want 0", got)
	}
	h.cb(111, "admin", "order:reject:"+order.ID)
	h.cb(111, "admin", "ord:rj:"+order.ID+":5")
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("balance after awaiting reject = %d, want 50000", got)
	}
	h.callback("gw=zarinpal&order=" + order.ID + "&Authority=ASPLIT2&Status=OK")
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 0 {
		t.Fatal("callback on rejected split order provisioned")
	}
	if got := h.user(222).WalletBalance; got != 150000 {
		t.Fatalf("late verified payment balance = %d, want 150000 (wallet share + external refund)", got)
	}
	// Repeat callback refunds nothing twice.
	h.callback("gw=zarinpal&order=" + order.ID + "&Authority=ASPLIT2&Status=OK")
	if got := h.user(222).WalletBalance; got != 150000 {
		t.Fatalf("repeat late callback moved money again: %d", got)
	}
}

// refundPaidOrder: each share returns exactly once, in every shape.
func TestSplitRefundPaidOrderExactlyOnce(t *testing.T) {
	h := newShopHarness(t)
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.state.Users["222"] = &salesBotUser{ID: 222, Lang: "en", WalletBalance: 0}
	cases := []struct {
		name  string
		order *salesBotOrder
		want  int64
	}{
		{"split paid", &salesBotOrder{ID: "a", Kind: "new", TelegramUserID: 222,
			Price: 150000, WalletUsed: 50000, Paid: true}, 150000},
		{"split unpaid external", &salesBotOrder{ID: "b", Kind: "new", TelegramUserID: 222,
			Price: 150000, WalletUsed: 50000}, 50000},
		{"full wallet", &salesBotOrder{ID: "c", Kind: "new", TelegramUserID: 222,
			Price: 150000, WalletUsed: 150000, Paid: true}, 150000},
		{"pure online paid", &salesBotOrder{ID: "d", Kind: "new", TelegramUserID: 222,
			Price: 150000, Paid: true}, 150000},
		{"pure card unpaid", &salesBotOrder{ID: "e", Kind: "new", TelegramUserID: 222,
			Price: 150000}, 0},
		{"topup never", &salesBotOrder{ID: "f", Kind: "topup", TelegramUserID: 222,
			Price: 150000, Paid: true}, 0},
	}
	for _, tc := range cases {
		rt.state.Users["222"].WalletBalance = 0
		if got := rt.refundPaidOrder(tc.order); got != tc.want {
			t.Errorf("%s: refund = %d, want %d", tc.name, got, tc.want)
		}
		if got := rt.state.Users["222"].WalletBalance; got != tc.want {
			t.Errorf("%s: balance = %d, want %d", tc.name, got, tc.want)
		}
		if got := rt.refundPaidOrder(tc.order); got != 0 {
			t.Errorf("%s: second refund = %d, want 0", tc.name, got)
		}
		if got := rt.state.Users["222"].WalletBalance; got != tc.want {
			t.Errorf("%s: balance after second refund = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// Zero balance keeps the plain external flow (no split buttons, full
// amount); a covering balance keeps the plain wallet flow, and a
// split method requested anyway settles from the wallet alone.
func TestSplitZeroAndFullBalance(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	var createAmount int64
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		body, _ := req.JSONBody.(map[string]any)
		createAmount, _ = body["amount"].(int64)
		return 200, map[string]any{"data": map[string]any{"authority": "AZERO"}}, nil
	})
	h.accept(222, "buyer")
	splitBuyToPayChoice(h, 222, "buyer")
	if h.fake.lastCallbackDataIn(222, "paymethod:wallet_online:") != "" ||
		h.fake.lastCallbackDataIn(222, "paymethod:wallet_card") != "" {
		t.Fatal("split offered with zero balance")
	}
	h.cb(222, "buyer", "paymethod:online:zarinpal")
	if createAmount != 150000 {
		t.Fatalf("zero-balance gateway amount = %d, want full 150000", createAmount)
	}
	if order := splitOnlyOrder(t, h); order.WalletUsed != 0 {
		t.Fatalf("zero-balance order wallet share = %d", order.WalletUsed)
	}

	h2 := newShopHarness(t)
	splitSeedBalance(h2, 222, 200000)
	h2.accept(222, "buyer")
	splitBuyToPayChoice(h2, 222, "buyer")
	if h2.fake.lastCallbackDataIn(222, "paymethod:wallet") == "" {
		t.Fatal("wallet button missing with covering balance")
	}
	if h2.fake.lastCallbackDataIn(222, "paymethod:wallet_online:") != "" ||
		h2.fake.lastCallbackDataIn(222, "paymethod:wallet_card") != "" {
		t.Fatal("split offered with covering balance")
	}
	// Split requested through the mini app anyway: wallet settles it.
	init := h2.initData(222, "buyer")
	res := h2.miniAPI(t, map[string]any{
		"init_data": init, "action": "buy", "plan_id": "gaming-30",
		"pay_method": "wallet_online", "online_id": "zarinpal"})
	if res["ok"] != true || res["status"] != "approved" {
		t.Fatalf("covering-balance split buy = %v", res)
	}
	if got := h2.user(222).WalletBalance; got != 50000 {
		t.Fatalf("balance = %d, want 50000", got)
	}
}

// Mini app split online + card, and top-up split refusal.
func TestSplitMiniAppAndTopupExclusion(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	var createAmount int64
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		body, _ := req.JSONBody.(map[string]any)
		if strings.Contains(req.URL, "request.json") {
			createAmount, _ = body["amount"].(int64)
			return 200, map[string]any{"data": map[string]any{"authority": "AMINI1"}}, nil
		}
		if body["amount"] != int64(100000) {
			return 200, map[string]any{"data": map[string]any{"message": "NOK"}}, nil
		}
		return 200, map[string]any{"data": map[string]any{
			"message": "Verified", "ref_id": float64(9)}}, nil
	})
	splitSeedBalance(h, 222, 50000)
	init := h.initData(222, "buyer")
	h.miniAPI(t, map[string]any{"init_data": init, "action": "accept_rules"})

	// Top-up never splits (and never pays from the wallet).
	for _, method := range []string{"wallet_online", "wallet_card", "wallet"} {
		res := h.miniAPI(t, map[string]any{
			"init_data": init, "action": "topup", "amount": 100000,
			"pay_method": method, "online_id": "zarinpal", "receipt": "r"})
		if res["ok"] == true {
			t.Fatalf("topup with %s succeeded: %v", method, res)
		}
	}
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("refused topups moved money: %d", got)
	}
	if st := h.ws.loadSalesBotState(); len(st.Orders) != 0 {
		t.Fatalf("refused topups left orders: %+v", st.Orders)
	}

	// A stale quoted share is refused, nothing debited or registered.
	res := h.miniAPI(t, map[string]any{
		"init_data": init, "action": "buy", "plan_id": "gaming-30",
		"pay_method": "wallet_online", "online_id": "zarinpal",
		"expected_wallet_share": 40000})
	if res["ok"] == true || res["error"] != "balance_changed" {
		t.Fatalf("stale split quote = %v", res)
	}
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("stale split quote debited: %d", got)
	}

	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "buy", "plan_id": "gaming-30",
		"pay_method": "wallet_online", "online_id": "zarinpal",
		"expected_wallet_share": 50000})
	if res["ok"] != true || res["wallet_used"] != float64(50000) ||
		res["external_due"] != float64(100000) {
		t.Fatalf("miniapp split online = %v", res)
	}
	if createAmount != 100000 {
		t.Fatalf("miniapp gateway amount = %d, want 100000", createAmount)
	}
	if got := h.user(222).WalletBalance; got != 0 {
		t.Fatalf("balance after miniapp split = %d, want 0", got)
	}
	orderID, _ := res["order_id"].(string)
	h.callback("gw=zarinpal&order=" + orderID + "&Authority=AMINI1&Status=OK")
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 1 {
		t.Fatalf("clients after miniapp split callback = %d, want 1", len(clients))
	}

	// Split card renewal through the mini app on a fresh balance.
	splitSeedBalance(h, 222, 60000)
	var clientID string
	for id := range h.ws.loadSalesBotState().Subscriptions {
		clientID = id
	}
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "renew", "plan_id": "gaming-30",
		"client_id":  clientID,
		"pay_method": "wallet_card", "receipt": "receipt mini split 90k"})
	if res["ok"] != true || res["status"] != "pending" ||
		res["wallet_used"] != float64(60000) || res["external_due"] != float64(90000) {
		t.Fatalf("miniapp split card = %v", res)
	}
	if got := h.user(222).WalletBalance; got != 0 {
		t.Fatalf("balance after miniapp split card = %d, want 0", got)
	}
}

// Panel purchase splits like a plan; panel wallet charge does not.
func TestSplitPanelPurchaseAndChargeExclusion(t *testing.T) {
	h := newShopHarness(t)
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	u := &salesBotUser{ID: 222, Username: "buyer", Lang: "en", WalletBalance: 4000}
	rt.state.Users["222"] = u

	order, _, _, err := rt.createPanelOrder(u, "panel", 10000, "wallet_card", "", "receipt panel split 6k")
	if err != nil {
		t.Fatalf("panel split card: %v", err)
	}
	if order.WalletUsed != 4000 || orderExternalDue(order) != 6000 ||
		order.Status != "pending" {
		t.Fatalf("panel split order = %+v", order)
	}
	if u.WalletBalance != 0 {
		t.Fatalf("balance after panel split = %d, want 0", u.WalletBalance)
	}
	rt.saveState()
	// Admin approval settles the panel (not a DNS subscription).
	rt.decideOrder(111, &tgCallback{ID: "cb1", From: &tgUser{ID: 111}},
		"order:approve:"+order.ID)
	if got := h.ws.loadSalesBotState().Orders[order.ID].Status; got != "approved" {
		t.Fatalf("panel split order status = %q, want approved", got)
	}
	if panel := h.ws.resellerByTelegramID(222); panel == nil {
		t.Fatal("panel not provisioned after split approval")
	}
	if clients, _ := h.ws.clients.ListClients(); len(clients) != 0 {
		t.Fatalf("panel approval created %d DNS clients", len(clients))
	}

	// Split online panel purchase: gateway collects only the
	// external share, the verified callback credits the full price.
	h.enableZarinpal()
	var panelCreateAmount int64
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		body, _ := req.JSONBody.(map[string]any)
		if strings.Contains(req.URL, "request.json") {
			panelCreateAmount, _ = body["amount"].(int64)
			return 200, map[string]any{"data": map[string]any{"authority": "APANEL1"}}, nil
		}
		if body["amount"] != int64(5000) {
			return 200, map[string]any{"data": map[string]any{"message": "NOK"}}, nil
		}
		return 200, map[string]any{"data": map[string]any{
			"message": "Verified", "ref_id": float64(11)}}, nil
	})
	rtOnline := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	uOnline := rtOnline.state.Users["222"]
	uOnline.WalletBalance = 5000
	onlineOrder, _, _, err := rtOnline.createPanelOrder(uOnline, "panel", 10000,
		"wallet_online", "zarinpal", "")
	if err != nil {
		t.Fatalf("panel split online: %v", err)
	}
	if panelCreateAmount != 5000 || onlineOrder.WalletUsed != 5000 ||
		uOnline.WalletBalance != 0 {
		t.Fatalf("panel split online amount=%d order=%+v balance=%d",
			panelCreateAmount, onlineOrder, uOnline.WalletBalance)
	}
	h.callback("gw=zarinpal&order=" + onlineOrder.ID + "&Authority=APANEL1&Status=OK")
	panel := h.ws.resellerByTelegramID(222)
	wallet, _ := h.ws.db.GetResellerWallet(panel.ID)
	// The background PAYG ticker may deduct a fraction of a toman
	// during a slow (race) run; the credited total is 20000.
	if wallet == nil || wallet.BalanceMicro > 20000*paygMicro ||
		wallet.BalanceMicro < 19990*paygMicro {
		t.Fatalf("panel balance after split online = %+v, want ~20000 toman", wallet)
	}

	// Charging the panel wallet never splits.
	rt2 := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	u2 := rt2.state.Users["222"]
	u2.WalletBalance = 5000
	for _, method := range []string{"wallet_online", "wallet_card"} {
		if _, _, _, err := rt2.createPanelOrder(u2, "panel_wallet", 10000, method, "zarinpal", "r"); err == nil {
			t.Fatalf("panel charge split %s accepted", method)
		}
	}
	if u2.WalletBalance != 5000 {
		t.Fatalf("refused panel charge split moved money: %d", u2.WalletBalance)
	}
}

// Reseller scope: split checkout debits the scoped state's wallet
// and stores the order there; the master state is untouched, the
// callback URL carries the scope, and panel sales stay refused.
func TestSplitResellerScope(t *testing.T) {
	h := newShopHarness(t)
	reseller := mtCreateReseller(t, h.ws, "split-r", database.NodeModeOwn, database.BillingLegacy, 10)
	reseller.BotEnabled = true
	reseller.BotToken = sbTestToken1
	reseller.BotCardNumber = "6037-0000-0000-0000"
	if err := h.ws.db.SaveReseller(*reseller); err != nil {
		t.Fatal(err)
	}
	r18ServingNode(t, h.ws, reseller.ID) // round 18: own-mode sale needs a node
	// Master buyer balance must not be touched by the scoped sale.
	splitSeedBalance(h, 222, 999000)
	// Scoped state: own balance, own gateway config.
	scoped := h.ws.loadSalesBotStateForScope(reseller.ID)
	scoped.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "en", WalletBalance: 50000}
	scoped.Shop.Gateways["zarinpal"] = &salesGatewayConfig{
		Enabled: true, Fields: map[string]string{"merchant_id": "m-scoped"}}
	h.ws.saveSalesBotStateForScope(reseller.ID, scoped)

	var createAmount int64
	var callbackURL string
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		body, _ := req.JSONBody.(map[string]any)
		createAmount, _ = body["amount"].(int64)
		callbackURL, _ = body["callback_url"].(string)
		return 200, map[string]any{"data": map[string]any{"authority": "ASCOPE1"}}, nil
	})

	var order *salesBotOrder
	h.ws.withResellerBotScope(reseller, func() {
		rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
		u := rt.state.Users["222"]
		if u == nil || u.WalletBalance != 50000 {
			t.Fatalf("scoped user = %+v", u)
		}
		plan := service.SalesPlan{ID: "gaming-30", ProfilePlan: "gaming",
			Days: 30, TrafficGB: 50, Price: 150000, Enabled: true}
		var err error
		order, _, _, err = rt.createPlanOrder(u, "new", plan, "", "",
			"wallet_online", "zarinpal", "")
		if err != nil {
			t.Fatalf("scoped split order: %v", err)
		}
		if u.WalletBalance != 0 {
			t.Fatalf("scoped balance after split = %d, want 0", u.WalletBalance)
		}
		// Panel sale (split or not) stays master-only in this scope.
		if _, _, _, err := rt.createPanelOrder(u, "panel", 10000, "wallet_card", "", "r"); err == nil {
			t.Fatal("reseller scope sold a panel")
		}
	})
	if createAmount != 100000 {
		t.Fatalf("scoped gateway amount = %d, want external 100000", createAmount)
	}
	if !strings.Contains(callbackURL, "/"+reseller.ID+"?pay=callback") {
		t.Fatalf("scoped callback URL = %q", callbackURL)
	}
	if order == nil || order.WalletUsed != 50000 || order.Status != "awaiting_payment" {
		t.Fatalf("scoped split order = %+v", order)
	}
	after := h.ws.loadSalesBotStateForScope(reseller.ID)
	if after.Users["222"].WalletBalance != 0 || after.Orders[order.ID] == nil {
		t.Fatalf("scoped state not persisted: balance %d orders %v",
			after.Users["222"].WalletBalance, after.Orders)
	}
	master := h.ws.loadSalesBotState()
	if master.Users["222"].WalletBalance != 999000 {
		t.Fatalf("master balance touched: %d", master.Users["222"].WalletBalance)
	}
	if _, leaked := master.Orders[order.ID]; leaked {
		t.Fatal("scoped order leaked into master state")
	}
}

// If the balance moves between the split card quote and the
// receipt, nothing is registered or debited; the buyer re-picks.
func TestSplitCardBalanceChangedGuard(t *testing.T) {
	h := newShopHarness(t)
	splitSeedBalance(h, 222, 50000)
	h.accept(222, "buyer")
	splitBuyToPayChoice(h, 222, "buyer")
	h.cb(222, "buyer", "paymethod:wallet_card")
	// Balance drops meanwhile (spent elsewhere).
	splitSeedBalance(h, 222, 10000)
	h.msg(222, "buyer", "receipt split stale share")
	if st := h.ws.loadSalesBotState(); len(st.Orders) != 0 {
		t.Fatalf("stale-share receipt registered orders: %+v", st.Orders)
	}
	if got := h.user(222).WalletBalance; got != 10000 {
		t.Fatalf("stale-share receipt debited: %d", got)
	}
	if h.fake.lastCallbackDataIn(222, "paymethod:wallet_card") == "" {
		t.Fatal("pay choice not re-shown after balance change")
	}
	h.cb(222, "buyer", "paymethod:wallet_card")
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "140,000") {
		t.Fatalf("re-quoted external share missing: %q", text)
	}
	h.msg(222, "buyer", "receipt split fresh share")
	order := splitOnlyOrder(t, h)
	if order.WalletUsed != 10000 || orderExternalDue(order) != 140000 {
		t.Fatalf("fresh split order = %+v", order)
	}
	if got := h.user(222).WalletBalance; got != 0 {
		t.Fatalf("balance after fresh split = %d, want 0", got)
	}
}

// The split basis is the discounted due; a disabled wallet refuses
// split payment outright.
func TestSplitCouponBasisAndWalletDisabled(t *testing.T) {
	h := newShopHarness(t)
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	u := &salesBotUser{ID: 222, Username: "buyer", Lang: "en", WalletBalance: 50000}
	rt.state.Users["222"] = u
	rt.state.Coupons["SALE10"] = &salesCoupon{
		Code: "SALE10", Kind: "percent", Value: 10, Enabled: true, CreatedAt: 1}
	plan := service.SalesPlan{ID: "gaming-30", ProfilePlan: "gaming",
		Days: 30, TrafficGB: 50, Price: 150000, Enabled: true}
	order, _, _, err := rt.createPlanOrder(u, "new", plan, "", "SALE10",
		"wallet_card", "", "receipt split coupon")
	if err != nil {
		t.Fatalf("split with coupon: %v", err)
	}
	if order.Price != 135000 || order.WalletUsed != 50000 ||
		orderExternalDue(order) != 85000 || u.WalletBalance != 0 {
		t.Fatalf("coupon split order = %+v balance %d", order, u.WalletBalance)
	}

	rt.shop().WalletDisabled = true
	u.WalletBalance = 50000
	if _, _, _, err := rt.createPlanOrder(u, "new", plan, "", "",
		"wallet_card", "", "receipt split disabled"); err == nil {
		t.Fatal("split accepted with wallet disabled")
	}
	if u.WalletBalance != 50000 {
		t.Fatalf("disabled-wallet split debited: %d", u.WalletBalance)
	}
}
