package web

// Round-84 regressions (Go/frontend): public plans panel
// parity + partial PATCH, monthly panel model, PAYG discount
// floor, mini-app panel coupon/due, campaign start/title cap,
// coupon caps + max_uses contract, panel trial 0=disabled,
// auto-renew save failure, order lifetime cap, gateway
// delete resurrection, own-theme activation.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

func r84Items(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	var env struct {
		Data struct {
			Items []map[string]any `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("bad plans JSON %s: %v", body, err)
	}
	return env.Data.Items
}

// 1+2: panel products (manual monthly + PAYG) list in v1/v2
// with kind/billing_mode/caps/price; price-only PATCH keeps
// the rest; DNS price-only PATCH keeps the rest too.
func TestRound84PublicPlansPanelParityAndPartialPatch(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pmSetProducts(t, ws, []panelProduct{
		{ID: "pp-manual", Name: "Manual M", BillingMode: database.BillingManual,
			Enabled: true, DurationMonths: 2, MaxUsers: 10, TrafficCapGB: 100,
			PricePerUserMonth: 3000},
		{ID: "pp-payg", BillingMode: database.BillingPayg, Enabled: true,
			DurationDays: 30, MaxUsers: 5},
	})
	// Stored monthly price derived: 3000*10*2.
	for _, p := range panelProductsOf(ws.loadPaygSettings()) {
		if p.ID == "pp-manual" && p.Price != 60000 {
			t.Fatalf("derived monthly price = %d, want 60000", p.Price)
		}
	}
	for _, path := range []string{"/api/v1/plans", "/api/v2/plans"} {
		w := pubReq(t, h, "GET", path, "", pubMasterKey, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body.String())
		}
		byID := map[string]map[string]any{}
		for _, it := range r84Items(t, w.Body.Bytes()) {
			byID[it["id"].(string)] = it
		}
		m := byID["pp-manual"]
		if m == nil || m["kind"] != "reseller" || m["billing_mode"] != "manual" ||
			m["duration_months"] != float64(2) || m["max_users"] != float64(10) ||
			m["traffic_cap_gb"] != float64(100) || m["price"] != float64(60000) ||
			m["price_per_user_month"] != float64(3000) {
			t.Fatalf("%s manual panel product view = %v", path, m)
		}
		g := byID["pp-payg"]
		if g == nil || g["kind"] != "reseller" || g["billing_mode"] != "payg" ||
			g["duration_days"] != float64(30) || g["price"] != float64(ws.loadPaygSettings().PanelMinBalance) {
			t.Fatalf("%s payg panel product view = %v", path, g)
		}
	}
	// Detail + price-only PATCH on the manual product: only the
	// rate changes via price_per_user_month; caps/months stay.
	w := pubReq(t, h, "GET", "/api/v2/plans/pp-manual", "", pubMasterKey, nil)
	if pubData(t, w)["kind"] != "reseller" {
		t.Fatalf("detail = %s", w.Body.String())
	}
	w = pubReq(t, h, "PATCH", "/api/v1/plans/pp-manual",
		`{"price_per_user_month":4000}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("PATCH panel = %d %s", w.Code, w.Body.String())
	}
	d := pubData(t, w)
	if d["price"] != float64(80000) || d["duration_months"] != float64(2) ||
		d["max_users"] != float64(10) || d["traffic_cap_gb"] != float64(100) ||
		d["billing_mode"] != "manual" || d["name"] != "Manual M" {
		t.Fatalf("price-only PATCH zeroed panel fields: %v", d)
	}
	// Create a PAYG panel product through the API.
	w = pubReq(t, h, "POST", "/api/v2/plans",
		`{"kind":"reseller","billing_mode":"payg","name":"P2","duration_days":0,"max_users":0}`,
		pubMasterKey, nil)
	if w.Code != http.StatusCreated || pubData(t, w)["kind"] != "reseller" {
		t.Fatalf("POST panel product = %d %s", w.Code, w.Body.String())
	}
	// DNS plan price-only PATCH keeps name/days/quota/enabled.
	w = pubReq(t, h, "POST", "/api/v1/plans",
		`{"id":"dns84","name":"DNS84","profile_plan":"gaming","days":30,"traffic_gb":50,"price_toman":100000,"enabled":true}`,
		pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("POST dns plan = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "PATCH", "/api/v2/plans/dns84", `{"price_toman":120000}`, pubMasterKey, nil)
	d = pubData(t, w)
	if d["price"] != float64(120000) || d["name"] != "DNS84" ||
		d["days"] != float64(30) || d["traffic_gb"] != float64(50) ||
		d["enabled"] != true || d["kind"] != "dns" {
		t.Fatalf("price-only PATCH zeroed DNS fields: %v", d)
	}
	// Delete panel product.
	w = pubReq(t, h, "DELETE", "/api/v1/plans/pp-payg", "", pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE panel = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v1/plans/pp-payg", "", pubMasterKey, nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("deleted panel still readable = %d", w.Code)
	}
}

// 2: calendar-month term end (Jan 31 + 1 month = Feb 28) and
// monthly validation rules.
func TestRound84MonthlyModelCalendarAndValidation(t *testing.T) {
	tehran, _ := time.LoadLocation("Asia/Tehran")
	base := time.Date(2026, 1, 31, 12, 0, 0, 0, tehran).Unix()
	end := time.Unix(panelTermEnd(base, 1, 0), 0).In(tehran)
	if end.Month() != time.February || end.Day() != 28 {
		t.Fatalf("Jan31+1mo = %v, want Feb 28", end)
	}
	if got := panelTermEnd(base, 0, 0); got != 0 {
		t.Fatalf("no term = %d, want 0", got)
	}
	bad := []panelProduct{
		{ID: "a", BillingMode: "manual", Enabled: true, DurationMonths: 1,
			MaxUsers: 0, PricePerUserMonth: 1000}, // no user cap
		{ID: "b", BillingMode: "manual", Enabled: true, DurationDays: 30,
			MaxUsers: 5, PricePerUserMonth: 1000}, // no months
		{ID: "c", BillingMode: "payg", Enabled: true, PricePerUserMonth: 1000},
		{ID: "d", BillingMode: "manual", Enabled: true, DurationMonths: 121,
			MaxUsers: 5, Price: 1000},
		{ID: "e", BillingMode: "manual", Enabled: true, DurationMonths: 1,
			MaxUsers: 1000000, PricePerUserMonth: 1000000000000}, // overflow cap
	}
	for _, p := range bad {
		if err := validatePanelProducts([]panelProduct{p}); err == nil {
			t.Errorf("invalid monthly product accepted: %+v", p)
		}
	}
}

// 3+4: PAYG discount never delivers below the minimum
// balance; mini-app state carries the real due and the panel
// coupon check quotes it; page has the panel coupon field.
func TestRound84PaygDiscountFloorAndMiniAppDue(t *testing.T) {
	h := newShopHarness(t)
	pmSetProducts(t, h.ws, []panelProduct{
		{ID: "pp-payg", BillingMode: database.BillingPayg, Enabled: true},
		{ID: "pp-manual", BillingMode: database.BillingManual, Enabled: true,
			DurationDays: 30, MaxUsers: 2, Price: 100000},
	})
	min := h.ws.loadPaygSettings().PanelMinBalance
	h.seed(func(st *salesBotState) {
		st.Shop.CampaignEnabled = true
		st.Shop.CampaignPercent = 100
		st.Coupons["FULL84"] = &salesCoupon{Code: "FULL84", Kind: "percent",
			Value: 100, Enabled: true, CreatedAt: 1}
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer",
			Lang: "fa", WalletBalance: 1000000}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	product, _ := h.ws.panelProductByID("pp-payg")
	q, reason := rt.quotePanel(222, product, min, "FULL84")
	if reason != "" || q.Due != min || q.Discount != 0 || q.CouponApplied {
		t.Fatalf("PAYG quote at minimum = %+v reason %q, want due=%d no discount", q, reason, min)
	}
	q = rt.quotePanelDiscount(222, product, min*3, 0)
	if q.Due != min || q.Discount != min*2 {
		t.Fatalf("PAYG quote above minimum = %+v, want due floored at %d", q, min)
	}
	// Creating the order at the minimum with a 100% campaign
	// charges the minimum (never free) and credits >= minimum.
	u := rt.state.Users["222"]
	order, _, _, err := rt.createPanelOrderProductCoupon(u, "panel", "pp-payg",
		min, "wallet", "", "", "FULL84")
	if err != nil {
		t.Fatalf("create PAYG panel order: %v", err)
	}
	if order.Price != min || order.Status != "approved" {
		t.Fatalf("PAYG order = price %d status %s, want %d approved", order.Price, order.Status, min)
	}
	if c := rt.state.Coupons["FULL84"]; c.UsedCount != 0 {
		t.Fatalf("capped-to-zero coupon consumed: %+v", c)
	}
	panel := h.ws.resellerByTelegramID(222)
	wallet, _ := h.ws.db.GetResellerWallet(panel.ID)
	if wallet.BalanceMicro < min*paygMicro {
		t.Fatalf("delivered balance %d micro < minimum %d", wallet.BalanceMicro, min)
	}
	// Mini-app state due for the manual product: 100% campaign
	// due 0 with discount shown; PAYG due floored at minimum.
	st := rt.miniAppState(u)
	panelView, _ := st["panel"].(map[string]any)
	products, _ := panelView["products"].([]map[string]any)
	byID := map[string]map[string]any{}
	for _, p := range products {
		byID[p["id"].(string)] = p
	}
	if byID["pp-payg"]["due"] != min || byID["pp-manual"]["due"] != int64(0) ||
		byID["pp-manual"]["discount"] != int64(100000) {
		t.Fatalf("miniapp product dues = %v", byID)
	}
	if !strings.Contains(miniAppHTML, `id="panelCoupon"`) ||
		!strings.Contains(miniAppHTML, "panelCouponCheck") {
		t.Fatal("mini-app page missing panel coupon field")
	}
}

// 5+6+7: campaign start/title, coupon caps/contract, trial 0.
func TestRound84CampaignCouponTrialRules(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		st.Shop.CampaignEnabled = true
		st.Shop.CampaignPercent = 50
		st.Shop.CampaignStartsAt = now + 3600
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if rt.campaignPercent() != 0 {
		t.Fatal("campaign applied before campaign_starts_at")
	}
	h.seed(func(st *salesBotState) { st.Shop.CampaignStartsAt = now - 10 })
	rt = h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if rt.campaignPercent() != 50 {
		t.Fatal("campaign not applied after start")
	}
	long := salesShopConfig{CampaignTitle: strings.Repeat("x", 81)}
	if err := validateShopConfigForSave(&long); err == nil {
		t.Fatal("campaign title >80 accepted")
	}
	window := salesShopConfig{CampaignStartsAt: 200, CampaignEndsAt: 100}
	if err := validateShopConfigForSave(&window); err == nil {
		t.Fatal("campaign starts>=ends accepted")
	}
	// Coupon contract: percent/fixed 0 = unlimited stays 0;
	// gift 0 -> 1; caps reject.
	for _, c := range []salesCoupon{
		{Code: "PCT84", Kind: "percent", Value: 10, MaxUses: 0, Enabled: true},
		{Code: "FIX84", Kind: "fixed", Value: 5000, MaxUses: 0, Enabled: true},
	} {
		cp := c
		if err := normalizeCouponForSave(&cp); err != nil || cp.MaxUses != 0 {
			t.Errorf("coupon %s max_uses contract: %+v err %v", c.Code, cp, err)
		}
	}
	gift := salesCoupon{Code: "GIFT84", Kind: "gift", Value: 5000, MaxUses: 0, Enabled: true}
	if err := normalizeCouponForSave(&gift); err != nil || gift.MaxUses != 1 {
		t.Errorf("gift max_uses: %+v err %v", gift, err)
	}
	for _, c := range []salesCoupon{
		{Code: "BIG84", Kind: "fixed", Value: paygMaxAmountToman + 1, Enabled: true},
		{Code: "BIG85", Kind: "gift", Value: paygMaxAmountToman, MaxUses: 2, Enabled: true},
		{Code: "BIG86", Kind: "percent", Value: 10, MaxUses: 1000001, Enabled: true},
	} {
		cp := c
		if err := normalizeCouponForSave(&cp); err == nil {
			t.Errorf("oversized coupon accepted: %+v", cp)
		}
	}
	// Trial: explicit 0 disables, nil keeps legacy default.
	h.seed(func(st *salesBotState) { st.Shop.PanelTrialDays = intPtr84(0) })
	rt = h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if rt.panelTrialEnabled() || rt.panelTrialDays() != 0 {
		t.Fatal("panel_trial_days=0 did not disable the trial")
	}
	u := &salesBotUser{ID: 333}
	if _, _, _, err := rt.createPanelOrder(u, "panel_trial", 0, "free", "", ""); err == nil {
		t.Fatal("disabled panel trial order created")
	}
	h.seed(func(st *salesBotState) { st.Shop.PanelTrialDays = nil })
	rt = h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if rt.panelTrialDays() != 1 {
		t.Fatalf("unset trial days = %d, want legacy 1", rt.panelTrialDays())
	}
}

// 8: auto-renew save failure is an error, state rolled back.
func TestRound84AutoRenewSaveFailureNotSuccess(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now()
	if err := h.ws.db.SaveClient(database.Client{
		ID: "r84-sub", UUID: database.GenerateUUID(), Name: "r84",
		Token: "tok-r84", Enabled: true,
		ExpiresAt: now.Add(30 * 24 * time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	h.ws.clients.Reload()
	h.seed(func(st *salesBotState) {
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "fa"}
		st.Subscriptions["r84-sub"] = &salesBotSubscription{
			TelegramUserID: 222, PanelClientID: "r84-sub",
			Profile: "gaming", PlanID: "gaming-30",
			AutoRenew: true, AutoRenewMaxAmount: 150000,
		}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.state.loadErr = errors.New("injected save failure")
	u := rt.state.Users["222"]
	if code := rt.setAutoRenew(u, "r84-sub", false, 0); code != "state_unavailable" {
		t.Fatalf("disable with failing save = %q, want state_unavailable", code)
	}
	if sub := rt.state.Subscriptions["r84-sub"]; !sub.AutoRenew || sub.AutoRenewMaxAmount != 150000 {
		t.Fatalf("failed save left mutation behind: %+v", sub)
	}
}

// 9: continue-payment cannot extend past the overall cap.
func TestRound84ContinuePaymentLifetimeCap(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "fa"}
		st.Orders["r84-old"] = &salesBotOrder{
			ID: "r84-old", TelegramUserID: 222, Kind: "new",
			Status: "awaiting_payment", PayMethod: "online",
			Price: 100000, CreatedAt: now - maxOrderPaymentLifetimeSeconds - 10,
			PaymentExpiresAt: now + 3600,
		}
		st.Orders["r84-fresh"] = &salesBotOrder{
			ID: "r84-fresh", TelegramUserID: 222, Kind: "new",
			Status: "awaiting_payment", PayMethod: "online",
			Price: 100000, CreatedAt: now - 60,
		}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	u := rt.state.Users["222"]
	if _, _, code := rt.continuePaymentOrder(u, "r84-old", ""); code == "" {
		t.Fatal("continue-payment past lifetime cap minted a link")
	}
	if rt.state.Orders["r84-old"].Status != "rejected" {
		t.Fatalf("expired order status = %s", rt.state.Orders["r84-old"].Status)
	}
	// Deadline helper: fresh order gets now+TTL, old gets cap.
	if d := orderPaymentDeadlineFor(rt.state.Orders["r84-fresh"], now); d != now+awaitingPaymentTTLSeconds {
		t.Fatalf("fresh deadline = %d", d)
	}
	almost := &salesBotOrder{CreatedAt: now - maxOrderPaymentLifetimeSeconds + 100}
	if d := orderPaymentDeadlineFor(almost, now); d != almost.CreatedAt+maxOrderPaymentLifetimeSeconds {
		t.Fatalf("capped deadline = %d", d)
	}
}

// 10: deleting every reseller gateway does not resurrect the
// old configs; own theme activates despite the allowlist.
func TestRound84GatewayDeleteAndOwnTheme(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	reseller, err := ws.createReseller(resellerInput{
		Username: "r84shop", Password: testAdminPassword,
		BillingMode: database.BillingPayg,
	}, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	// Seed an old gateway config on the row, then run a scope
	// pass that deletes every gateway.
	old := `{"zarinpal":{"enabled":true,"fields":{"merchant_id":"old-secret"}}}`
	if err := ws.db.MutateReseller(reseller.ID, func(f *database.Reseller) error {
		f.BotGatewaysJSON = old
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fresh, _ := ws.db.GetReseller(reseller.ID)
	ws.salesBotMu.Lock()
	err = ws.withResellerBotScope(fresh, func() {
		st := ws.loadSalesBotState()
		st.Shop.Gateways = map[string]*salesGatewayConfig{}
		if err := ws.saveSalesBotState(st); err != nil {
			t.Error(err)
		}
	})
	ws.salesBotMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	after, _ := ws.db.GetReseller(reseller.ID)
	if after.BotGatewaysJSON != "" {
		t.Fatalf("deleted gateways mirrored back: %q", after.BotGatewaysJSON)
	}
	// Next scope pass must not resurrect them.
	ws.salesBotMu.Lock()
	err = ws.withResellerBotScope(after, func() {
		st := ws.loadSalesBotState()
		if len(st.Shop.Gateways) != 0 {
			t.Errorf("gateways resurrected: %v", st.Shop.Gateways)
		}
	})
	ws.salesBotMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// Own theme: allowlist names another theme only.
	if err := ws.db.MutateReseller(reseller.ID, func(f *database.Reseller) error {
		f.AllowedThemeIDs = []string{"gaming-neon"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	st, err := ws.loadThemesErr()
	if err != nil {
		t.Fatal(err)
	}
	st.Imported = append(st.Imported, importedTheme{
		ID: "imp-r84", Name: "Mine", CSS: "body{}",
		OwnerResellerID: reseller.ID, CreatedAt: time.Now().Unix(),
	})
	if err := ws.saveThemes(st); err != nil {
		t.Fatal(err)
	}
	owner, _ := ws.db.GetReseller(reseller.ID)
	req := httptest.NewRequest(http.MethodPost, "/themes",
		strings.NewReader(`{"action":"activate","id":"imp-r84"}`))
	rec := httptest.NewRecorder()
	ws.handleResellerThemes(rec, req, owner)
	if rec.Code != http.StatusOK {
		t.Fatalf("own theme activate = %d %s", rec.Code, rec.Body.String())
	}
	after, _ = ws.db.GetReseller(reseller.ID)
	if after.SubThemeID != "imp-r84" {
		t.Fatalf("own theme not active: %q", after.SubThemeID)
	}
}
