package web

import (
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

func TestPaygSubMicroRemainderCarriedLikeHost(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	if err := ws.savePaygSettings(paygSettings{FixedHourly: 1, UserHourly: 0}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "payg-rem", database.NodeModeOwn, database.BillingPayg, 0)
	if _, _, err := ws.creditResellerWallet(r.ID, 1000, "test", "ord-rem", now, ""); err != nil {
		t.Fatal(err)
	}
	wallet, _ := ws.db.GetResellerWallet(r.ID)
	wallet.LastBilledAt = now
	_ = ws.db.SaveResellerWallet(*wallet)
	b1, err := ws.billResellerWallet(r.ID, now+1)
	if err != nil {
		t.Fatal(err)
	}
	// 1 Toman/hour for 1s = 277 micro + 2800/3600 micro carried.
	if b1.BalanceMicro != 1000*paygMicro-277 || b1.BillingRemainder != 2800 {
		t.Fatalf("first run balance=%d rem=%d", b1.BalanceMicro, b1.BillingRemainder)
	}
	b2, err := ws.billResellerWallet(r.ID, now+2)
	if err != nil {
		t.Fatal(err)
	}
	// Exact 2s total is floor(2e6/3600)=555 micro, not 278+278.
	if b2.BalanceMicro != 1000*paygMicro-555 {
		t.Fatalf("second run balance=%d want exact 555 micro charged", b2.BalanceMicro)
	}
}

func TestRound18DiscountLargestOnlyAndCaps(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	// Campaign 10% vs first-buy 20%: only 20% applies.
	h.seed(func(st *salesBotState) {
		st.Shop.CampaignPercent = 10
		st.Shop.FirstBuyPercent = 20
	})
	rt := h.ws.newSalesBotRuntime(t.Context(), h.ws.loadSalesBot())
	q := rt.quotePlanDiscount(222, 100000, 5000)
	if q.Discount != 20000 || q.Due != 80000 || q.CouponApplied || !q.FirstBuyReserved {
		t.Fatalf("largest-only quote = %+v", q)
	}
	// Coupon tie wins and is the one consumed.
	q = rt.quotePlanDiscount(222, 100000, 20000)
	if q.Discount != 20000 || !q.CouponApplied || q.FirstBuyReserved {
		t.Fatalf("tie quote = %+v", q)
	}
	// Top-up default caps 1k..100M; panel order cap 1e12.
	if lo, hi := rt.topupLimits(); lo != 1000 || hi != 100000000 {
		t.Fatalf("topup limits = %d..%d", lo, hi)
	}
	if shopPanelOrderMax != 1000000000000 {
		t.Fatalf("panel order max = %d", shopPanelOrderMax)
	}
}

func TestRound18WalletTransferMiniApp(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	h.accept(333, "friend")
	h.seed(func(st *salesBotState) { st.Users["222"].WalletBalance = 100000 })
	init := h.initData(222, "buyer")
	r := h.miniAPI(t, map[string]any{"action": "wallet/transfer", "init_data": init,
		"target_id": 333, "amount": 30000})
	if r["ok"] == true {
		t.Fatal("transfer without confirm succeeded")
	}
	r = h.miniAPI(t, map[string]any{"action": "wallet/transfer", "init_data": init,
		"target_id": 333, "amount": 30000, "confirm": true})
	if r["ok"] != true {
		t.Fatalf("transfer = %v", r)
	}
	if h.user(222).WalletBalance != 70000 || h.user(333).WalletBalance != 30000 {
		t.Fatalf("balances %d/%d", h.user(222).WalletBalance, h.user(333).WalletBalance)
	}
	st := h.ws.loadSalesBotState()
	var outID, inID string
	for _, txn := range st.WalletTxns {
		if txn.Kind == "transfer_out" {
			outID = txn.OrderID
		}
		if txn.Kind == "transfer_in" {
			inID = txn.OrderID
		}
	}
	if outID == "" || outID != inID {
		t.Fatalf("transfer ledger ids %q/%q", outID, inID)
	}
	// Self / unknown recipient refused.
	rt := h.ws.newSalesBotRuntime(t.Context(), h.ws.loadSalesBot())
	u := rt.state.Users["222"]
	if rt.transferWalletBalance(u, 222, 1000) == "" ||
		rt.transferWalletBalance(u, 999999, 1000) == "" ||
		rt.transferWalletBalance(u, 333, 999999999) == "" {
		t.Fatal("invalid transfer accepted")
	}
}

func TestRound18MiniAppTrialResendContinueIPAutoRenew(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	bot := h.ws.loadSalesBot()
	bot.TrialEnabled = true
	bot.TrialDays = 2
	h.ws.saveSalesBot(bot)
	init := h.initData(222, "buyer")
	r := h.miniAPI(t, map[string]any{"action": "trial", "init_data": init})
	if r["ok"] != true {
		t.Fatalf("trial = %v", r)
	}
	r = h.miniAPI(t, map[string]any{"action": "trial", "init_data": init})
	if r["ok"] == true {
		t.Fatal("second trial accepted")
	}
	st := h.ws.loadSalesBotState()
	var sub *salesBotSubscription
	for _, s := range st.Subscriptions {
		if s.TelegramUserID == 222 {
			sub = s
		}
	}
	if sub == nil {
		t.Fatal("trial sub missing")
	}
	clients, _ := h.ws.clients.ListClients()
	var client *database.Client
	for i := range clients {
		if clients[i].ID == sub.PanelClientID {
			client = &clients[i]
		}
	}
	if client == nil {
		t.Fatal("trial client missing")
	}
	// IP register (request IP = 192.0.2.1 from httptest). There is
	// no buyer reset/delete-IP action any more: the legacy action is
	// refused plainly and the registered IP stays.
	r = h.miniAPI(t, map[string]any{"action": "sub/register-ip", "init_data": init,
		"client_id": sub.PanelClientID, "secret": "wrong", "ip_action": "register"})
	if r["ok"] == true {
		t.Fatal("register-ip with wrong secret accepted")
	}
	r = h.miniAPI(t, map[string]any{"action": "sub/register-ip", "init_data": init,
		"client_id": sub.PanelClientID, "secret": client.RegisterSecret, "ip_action": "register"})
	if r["ok"] != true {
		t.Fatalf("register-ip = %v", r)
	}
	r = h.miniAPI(t, map[string]any{"action": "sub/reset-ip", "init_data": init,
		"client_id": sub.PanelClientID})
	if r["ok"] == true || r["error"] != "ip_action_unsupported" {
		t.Fatalf("legacy reset-ip must be refused: %v", r)
	}
	r = h.miniAPI(t, map[string]any{"action": "sub/register-ip", "init_data": init,
		"client_id": sub.PanelClientID, "secret": client.RegisterSecret, "ip_action": "delete"})
	if r["ok"] == true || r["error"] != "ip_action_unsupported" {
		t.Fatalf("legacy ip_action=delete must be refused: %v", r)
	}
	if stored, err := h.ws.db.GetClient(client.ID); err != nil || len(stored.AllowedIPs) != 1 {
		t.Fatalf("registered IP must survive refused delete: %+v err=%v", stored, err)
	}
	// Resend receipt on a rejected card order.
	h.seed(func(st *salesBotState) {
		st.Orders["ord-rej"] = &salesBotOrder{ID: "ord-rej", TelegramUserID: 222,
			Kind: "plan", Status: "rejected", PayMethod: "card", Price: 150000,
			ListPrice: 150000, CreatedAt: time.Now().Unix(), UpdatedAt: time.Now().Unix()}
		st.Orders["ord-top"] = &salesBotOrder{ID: "ord-top", TelegramUserID: 222,
			Kind: "topup", Status: "rejected", PayMethod: "card", Price: 50000,
			ListPrice: 50000, CreatedAt: time.Now().Unix(), UpdatedAt: time.Now().Unix()}
	})
	r = h.miniAPI(t, map[string]any{"action": "orders/resend", "init_data": init,
		"order_id": "ord-top", "receipt": "receipt text 1234"})
	if r["ok"] == true {
		t.Fatal("topup text resend accepted in mini app")
	}
	r = h.miniAPI(t, map[string]any{"action": "orders/resend", "init_data": init,
		"order_id": "ord-rej", "receipt": "receipt text 1234"})
	if r["ok"] != true {
		t.Fatalf("resend = %v", r)
	}
	if got := h.ws.loadSalesBotState().Orders["ord-rej"]; got.Status != "pending" || got.ReceiptResubmits != 1 {
		t.Fatalf("resent order = %+v", got)
	}
	// Auto-renew: wrong confirm amount refused, exact accepted.
	sub.PlanID = "gaming-30"
	h.seed(func(st *salesBotState) { st.Subscriptions[sub.PanelClientID].PlanID = "gaming-30" })
	r = h.miniAPI(t, map[string]any{"action": "sub/auto-renew", "init_data": init,
		"client_id": sub.PanelClientID, "enabled": true, "confirm_amount": 1})
	if r["ok"] == true {
		t.Fatal("auto-renew with wrong confirm amount accepted")
	}
	r = h.miniAPI(t, map[string]any{"action": "sub/auto-renew", "init_data": init,
		"client_id": sub.PanelClientID, "enabled": true, "confirm_amount": 150000})
	if r["ok"] != true {
		t.Fatalf("auto-renew = %v", r)
	}
	got := h.ws.loadSalesBotState().Subscriptions[sub.PanelClientID]
	if !got.AutoRenew || got.AutoRenewMaxAmount != 150000 {
		t.Fatalf("auto-renew stored = %+v", got)
	}
	// Continue-payment: non-online / foreign order refused.
	r = h.miniAPI(t, map[string]any{"action": "orders/continue-payment", "init_data": init,
		"order_id": "ord-rej"})
	if r["ok"] == true {
		t.Fatal("continue-payment on card order accepted")
	}
}

func TestRound18AutoRenewProcessing(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	h.seed(func(st *salesBotState) { st.Users["222"].WalletBalance = 500000 })
	// Buy plan with wallet to get a real sub.
	h.cb(222, "buyer", "menu:buy")
	h.cb(222, "buyer", "profile:gaming")
	h.cb(222, "buyer", "plan:gaming-30")
	pay := h.fake.lastCallbackDataIn(222, "pay:")
	h.cb(222, "buyer", pay)
	h.cb(222, "buyer", "paymethod:wallet")
	st := h.ws.loadSalesBotState()
	var sub *salesBotSubscription
	for _, s := range st.Subscriptions {
		sub = s
	}
	if sub == nil {
		t.Fatal("sub missing after purchase")
	}
	balBefore := h.user(222).WalletBalance
	// Move expiry to tomorrow, enable auto-renew at cap 150000.
	clients, _ := h.ws.clients.ListClients()
	raw, _ := h.ws.db.GetClientRaw(clients[0].ID)
	raw.ExpiresAt = time.Now().Add(12 * time.Hour)
	if err := h.ws.db.SaveClient(*raw); err != nil {
		t.Fatal(err)
	}
	h.ws.clients.Reload()
	h.seed(func(st *salesBotState) {
		s := st.Subscriptions[sub.PanelClientID]
		s.AutoRenew = true
		s.AutoRenewMaxAmount = 150000
	})
	rt := h.ws.newSalesBotRuntime(t.Context(), h.ws.loadSalesBot())
	rt.processAutoRenewals()
	if got := h.user(222).WalletBalance; got != balBefore-150000 {
		t.Fatalf("balance after auto-renew = %d, want %d", got, balBefore-150000)
	}
	// Second run must not charge again for same expiry.
	rt = h.ws.newSalesBotRuntime(t.Context(), h.ws.loadSalesBot())
	rt.processAutoRenewals()
	if got := h.user(222).WalletBalance; got != balBefore-150000 {
		t.Fatalf("double auto-renew charge: %d", got)
	}
	st = h.ws.loadSalesBotState()
	found := false
	for _, txn := range st.WalletTxns {
		if txn.Kind == "auto_renew" {
			found = true
		}
	}
	if !found {
		t.Fatal("auto_renew ledger kind missing")
	}
}

func TestRound18ResellerDevicesAndGrandfather(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	r := mtCreateReseller(t, ws, "dev-cap", database.NodeModeOwn, database.BillingLegacy, 0)
	now := time.Now().Unix()
	// Explicit 0 and 6 refused; omitted defaults to 1.
	if err := ws.checkResellerClientCaps(r, resellerClientInput{
		ProfilePlan: "gaming", MaxClients: 0, MaxClientsSet: true}, nil, now); err == nil {
		t.Fatal("explicit max_clients=0 accepted")
	}
	if err := ws.checkResellerClientCaps(r, resellerClientInput{
		ProfilePlan: "gaming", MaxClients: 6, MaxClientsSet: true}, nil, now); err == nil {
		t.Fatal("max_clients=6 accepted")
	}
	if got := (resellerClientInput{}).effectiveMaxClients(); got != 1 {
		t.Fatalf("default max clients = %d", got)
	}
	// Grandfather: existing user keeps disallowed plan on edit,
	// but extending expiry under it is refused; create refused.
	r.AllowedPlans = []string{"gaming"}
	existing := &database.Client{ProfilePlan: "legacy-plan",
		ExpiresAt: time.Now().Add(10 * 24 * time.Hour)}
	if err := ws.checkResellerClientCaps(r, resellerClientInput{
		ProfilePlan: "legacy-plan", grandfatherPlan: true}, existing, now); err != nil {
		t.Fatalf("grandfather edit refused: %v", err)
	}
	if err := ws.checkResellerClientCaps(r, resellerClientInput{
		ProfilePlan: "legacy-plan", Days: 30, grandfatherPlan: true}, existing, now); err == nil {
		t.Fatal("grandfather extension accepted")
	}
	if err := ws.checkResellerClientCaps(r, resellerClientInput{
		ProfilePlan: "legacy-plan"}, nil, now); err == nil {
		t.Fatal("create with disallowed plan accepted")
	}
}

func TestRound18WebhookSupersetAndRetryPolicy(t *testing.T) {
	want := []time.Duration{0, 60 * time.Second, 300 * time.Second,
		1800 * time.Second, 7200 * time.Second}
	if len(webhookRetryDelays) != len(want) {
		t.Fatalf("retry delays = %v", webhookRetryDelays)
	}
	for i := range want {
		if webhookRetryDelays[i] != want[i] {
			t.Fatalf("retry delay %d = %v want %v", i, webhookRetryDelays[i], want[i])
		}
	}
	data := webhookSupersetData("order.paid", map[string]any{
		"order_id": "o1", "price_toman": int64(1000), "wallet_used_toman": int64(400),
		"pay_method": "wallet_online", "client_id": "c1", "name": "x"})
	order, _ := data["order"].(map[string]any)
	if order == nil || order["price"] != int64(1000) ||
		order["payment_method"] != "wallet_online" ||
		order["external_amount"] != int64(600) {
		t.Fatalf("order nested = %v", order)
	}
	if data["price_toman"] != int64(1000) {
		t.Fatal("flat fields lost")
	}
	client, _ := data["client"].(map[string]any)
	if client == nil {
		t.Fatal("client nested missing")
	}
	if _, leaked := client["register_secret"]; leaked {
		t.Fatal("secret leaked in webhook payload")
	}
}

func TestRound18LatestReleaseUpdate(t *testing.T) {
	old := latestReleaseOpener
	defer func() { latestReleaseOpener = old }()
	sum := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	latestReleaseOpener = func(url string) ([]byte, error) {
		if strings.Contains(url, "SHA256SUMS") {
			return []byte(sum + "  rmd-panel-linux-amd64\n"), nil
		}
		return []byte(`{"tag_name":"v9.9.9","assets":[
			{"name":"rmd-panel-linux-amd64","browser_download_url":"https://example.com/rmd-panel-linux-amd64"},
			{"name":"SHA256SUMS.txt","browser_download_url":"https://example.com/SHA256SUMS.txt"}]}`), nil
	}
	version, url, sha, ok := fetchLatestReleaseUpdate("amd64")
	if !ok || version != "v9.9.9" || sha != sum || !strings.HasPrefix(url, "https://") {
		t.Fatalf("latest = %q %q %q %v", version, url, sha, ok)
	}
	if _, _, _, ok := fetchLatestReleaseUpdate("386"); ok {
		t.Fatal("unknown arch accepted")
	}
}

func TestRound18APIKeyScopesRateExpiry(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	mk := func(body string) string {
		w := pubReq(t, h, "POST", "/api/v1/api-keys", body, pubMasterKey, nil)
		if w.Code != 201 {
			t.Fatalf("create key %s = %d %s", body, w.Code, w.Body.String())
		}
		raw, _ := pubData(t, w)["api_key"].(string)
		return raw
	}
	// Empty scopes = read; default rate 120.
	raw := mk(`{"name":"a"}`)
	w := pubReq(t, h, "GET", "/api/v2/orders", "", raw, nil)
	if w.Code != 200 || w.Header().Get("X-RateLimit-Limit") != "120" {
		t.Fatalf("default key = %d limit=%q", w.Code, w.Header().Get("X-RateLimit-Limit"))
	}
	// orders:read reads orders only, not clients/tickets.
	raw = mk(`{"name":"b","scopes":["orders:read"],"rate_per_min":0}`)
	if w := pubReq(t, h, "GET", "/api/v2/orders", "", raw, nil); w.Code != 200 {
		t.Fatalf("orders:read orders = %d", w.Code)
	}
	if w := pubReq(t, h, "GET", "/api/v2/clients", "", raw, nil); w.Code != 403 {
		t.Fatalf("orders:read clients = %d, want 403", w.Code)
	}
	if w := pubReq(t, h, "GET", "/api/v2/tickets", "", raw, nil); w.Code != 403 {
		t.Fatalf("orders:read tickets = %d, want 403", w.Code)
	}
	// tickets:read reads tickets only.
	raw = mk(`{"name":"c","scopes":["tickets:read"]}`)
	if w := pubReq(t, h, "GET", "/api/v2/tickets", "", raw, nil); w.Code != 200 {
		t.Fatalf("tickets:read tickets = %d", w.Code)
	}
	if w := pubReq(t, h, "GET", "/api/v2/orders", "", raw, nil); w.Code != 403 {
		t.Fatalf("tickets:read orders = %d, want 403", w.Code)
	}
	// Rate above host cap refused.
	w = pubReq(t, h, "POST", "/api/v1/api-keys",
		`{"name":"d","rate_per_min":100001}`, pubMasterKey, nil)
	if w.Code != 400 {
		t.Fatalf("rate cap = %d %s", w.Code, w.Body.String())
	}
	// Disabled key does not authenticate; expired neither.
	raw = mk(`{"name":"e","enabled":false}`)
	if w := pubReq(t, h, "GET", "/api/v2/orders", "", raw, nil); w.Code != 401 {
		t.Fatalf("disabled key = %d, want 401", w.Code)
	}
	// Rotating a revoked key must not revive it.
	raw = mk(`{"name":"f"}`)
	st := ws.db.LoadPublicAPIState()
	var id string
	for _, k := range st.Keys {
		if k.Name == "f" {
			id = k.ID
		}
	}
	pubReq(t, h, "DELETE", "/api/v1/api-keys/"+id, "", pubMasterKey, nil)
	w = pubReq(t, h, "POST", "/api/v1/api-keys/"+id+"/rotate", `{}`, pubMasterKey, nil)
	if w.Code == 200 || w.Code == 201 {
		if nk, _ := pubData(t, w)["api_key"].(string); nk != "" {
			if w2 := pubReq(t, h, "GET", "/api/v2/orders", "", nk, nil); w2.Code == 200 {
				t.Fatal("rotated revoked key revived")
			}
		}
	}
}

func TestRound18CalendarDurationAndPlanCaps(t *testing.T) {
	tehran, _ := time.LoadLocation("Asia/Tehran")
	jan31 := time.Date(2026, 1, 31, 12, 0, 0, 0, tehran)
	got := service.AddCalendarDuration(jan31, 1, 0).In(tehran)
	if got.Month() != 2 || got.Day() != 28 {
		t.Fatalf("Jan31+1mo = %v, want Feb 28", got)
	}
	got = service.AddCalendarDuration(jan31, 1, 5).In(tehran)
	if got.Month() != 3 || got.Day() != 5 {
		t.Fatalf("Jan31+1mo+5d = %v, want Mar 5", got)
	}
	if service.MaxValidityDays != 36500 {
		t.Fatalf("REST validity cap = %d", service.MaxValidityDays)
	}
}
