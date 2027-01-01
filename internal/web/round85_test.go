package web

// Round-85 regressions (Go panel/bot/API): monthly panel
// product creation inside the admin bot chat, admin shop
// mutations must not report success when the state save
// fails, and public-plans write aliases (duration_days /
// max_users / traffic_cap_gb) must not be silently dropped
// on POST/PUT (a dropped duration minted a lifetime plan).

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

// The open item from round 84: the monthly manual model
// (calendar months + price per user per month) could be
// created from the web panels and the public API, but not
// from the admin bot chat — the in-bot manual flow only
// asked days + fixed price.
func TestRound85MonthlyPanelProductInBotAdmin(t *testing.T) {
	h := newShopHarness(t)
	h.cb(111, "admin", "adm:shop")
	h.cb(111, "admin", "adm:paneloffer")
	if btn := h.fake.callbackDataIn(111, "adm:panelproduct:manual-monthly"); btn == "" {
		t.Fatal("monthly manual product button missing in admin bot")
	}
	h.cb(111, "admin", "adm:panelproduct:manual-monthly")
	h.msg(111, "admin", "0") // months must be > 0: re-prompt
	h.msg(111, "admin", "2") // 2 calendar months
	h.msg(111, "admin", "0") // monthly needs a positive user cap
	h.msg(111, "admin", "10")
	h.msg(111, "admin", "100")  // traffic cap GB
	h.msg(111, "admin", "3000") // price per user per month
	got := h.ws.loadPaygSettings()
	found := false
	legacyKept := false
	for _, p := range panelProductsOf(got) {
		if p.BillingMode == database.BillingManual && p.DurationMonths == 2 &&
			p.DurationDays == 0 && p.MaxUsers == 10 && p.TrafficCapGB == 100 &&
			p.PricePerUserMonth == 3000 && p.Price == 60000 && p.Enabled {
			found = true
		}
		if p.BillingMode == database.BillingPayg {
			legacyKept = true
		}
	}
	if !found {
		t.Fatalf("in-bot monthly product not saved: %+v", got.PanelProducts)
	}
	if !legacyKept {
		t.Fatalf("legacy PAYG product dropped: %+v", got.PanelProducts)
	}
}

// Admin shop mutations with a failing state save: the wallet
// adjustment must not move money or notify the buyer, and a
// coupon toggle must not flip in memory (a disabled leaked
// code would come back on restart while the admin saw the
// success screen).
func TestRound85AdminShopSaveFailureNotSuccess(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Users["111"] = &salesBotUser{ID: 111, Username: "admin", Lang: "fa"}
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "fa", WalletBalance: 50000}
		st.Coupons["SAVE85"] = &salesCoupon{
			Code: "SAVE85", Kind: "percent", Value: 10,
			PerUserLimit: 1, Enabled: true,
		}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	rt.state.loadErr = errors.New("injected save failure")
	admin := rt.state.Users["111"]
	retry := func(title, guide string) { t.Fatalf("unexpected retry %q %q", title, guide) }

	// Wallet adjustment +20000 with a failing save.
	if !rt.shopAdminInput(111, "fa", admin, "wallet_adj_amount", "222", "20000", retry) {
		t.Fatal("wallet_adj_amount not handled")
	}
	if got := rt.state.Users["222"].WalletBalance; got != 50000 {
		t.Fatalf("failed save moved wallet: balance = %d, want 50000", got)
	}
	if len(rt.state.WalletTxns) != 0 {
		t.Fatalf("failed save left wallet txns: %+v", rt.state.WalletTxns)
	}
	if len(rt.pendingPublicEvents) != 0 {
		t.Fatalf("failed save queued wallet event: %+v", rt.pendingPublicEvents)
	}
	for _, call := range h.fake.sentTo(222) {
		text, _ := call.payload["text"].(string)
		if strings.Contains(text, "به‌روز شد") {
			t.Fatalf("buyer notified of an unsaved wallet adjustment: %q", text)
		}
	}

	// Coupon toggle (disable) with a failing save.
	if !rt.shopAdminAction(111, "fa", admin, "adm:coupon:toggle:SAVE85") {
		t.Fatal("coupon toggle not handled")
	}
	if c := rt.state.Coupons["SAVE85"]; c == nil || !c.Enabled {
		t.Fatalf("failed save flipped coupon in memory: %+v", c)
	}
	// Coupon delete with a failing save.
	if !rt.shopAdminAction(111, "fa", admin, "adm:coupon:delete:SAVE85") {
		t.Fatal("coupon delete not handled")
	}
	if _, ok := rt.state.Coupons["SAVE85"]; !ok {
		t.Fatal("failed save deleted coupon in memory")
	}

	// Plan price edit whose bot-settings save fails (tenant
	// record gone mid-flow): no ✅, price rolled back.
	h.ws.salesScope = "missing-tenant"
	note := rt.setPriceValue("gaming-30", 999000, "fa")
	if strings.Contains(note, "✅") {
		t.Fatalf("failed save reported price success: %q", note)
	}
	for _, p := range rt.bot.Plans {
		if p.ID == "gaming-30" && p.Price != 150000 {
			t.Fatalf("failed save left price mutated: %d", p.Price)
		}
	}
}

// Mini-app panel coupon_check must refuse when panel sales
// are off (sell_mode=dns, and by the same gate a reseller
// bot): it quoted the master panel catalogue price/discount
// for a product the buyer could not buy there.
func TestRound85MiniAppPanelCouponCheckGate(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Coupons["SALE10"] = &salesCoupon{Code: "SALE10", Kind: "percent",
			Value: 10, Enabled: true}
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "fa"}
	})
	pmSetProducts(t, h.ws, []panelProduct{
		{ID: "pp-monthly", BillingMode: database.BillingManual, Enabled: true,
			DurationMonths: 1, MaxUsers: 10, PricePerUserMonth: 3000},
	})
	settings := h.ws.loadPaygSettings()
	settings.SellMode = "dns"
	if err := h.ws.savePaygSettings(settings); err != nil {
		t.Fatal(err)
	}
	init := h.initData(222, "buyer")
	if res := h.miniAPI(t, map[string]any{
		"init_data": init, "action": "accept_rules"}); res["ok"] != true {
		t.Fatalf("accept_rules = %v", res)
	}
	res := h.miniAPI(t, map[string]any{
		"init_data": init, "action": "coupon_check",
		"product_id": "pp-monthly", "coupon_code": "SALE10"})
	if res["ok"] == true {
		t.Fatalf("panel coupon_check quoted while panel sales off: %v", res)
	}
}

// Public plans POST/PUT with the documented alias fields:
// duration_days/max_users/traffic_cap_gb used to be dropped
// for DNS plans (only PATCH applied them), silently minting
// a lifetime, unlimited-traffic plan.
func TestRound85PublicPlanWriteAliases(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	w := pubReq(t, h, "POST", "/api/v1/plans",
		`{"id":"alias85","name":"Alias85","profile_plan":"gaming","duration_days":30,"max_users":2,"traffic_cap_gb":50,"price_toman":100000,"enabled":true}`,
		pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("POST alias plan = %d %s", w.Code, w.Body.String())
	}
	d := pubData(t, w)
	if d["days"] != float64(30) || d["max_clients"] != float64(2) ||
		d["traffic_gb"] != float64(50) || d["price"] != float64(100000) {
		t.Fatalf("POST dropped alias fields: %v", d)
	}
	w = pubReq(t, h, "PUT", "/api/v2/plans/alias85",
		`{"name":"Alias85","profile_plan":"gaming","duration_days":60,"max_users":3,"traffic_cap_gb":80,"price_toman":150000,"enabled":true}`,
		pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT alias plan = %d %s", w.Code, w.Body.String())
	}
	d = pubData(t, w)
	if d["days"] != float64(60) || d["max_clients"] != float64(3) ||
		d["traffic_gb"] != float64(80) || d["price"] != float64(150000) {
		t.Fatalf("PUT dropped alias fields: %v", d)
	}
}
