package web

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Manual («دستی») panel model beside Pay as you go: explicit
// model choice at creation and at product creation (no PAYG
// default), fixed duration/user/traffic caps enforced for
// real, renewal of the same panel, PAYG unchanged.

func pmSetProducts(t *testing.T, ws *WebServer, products []panelProduct) {
	t.Helper()
	s := ws.loadPaygSettings()
	s.PanelProducts = products
	s.PanelProductsSet = true
	if err := ws.savePaygSettings(s); err != nil {
		t.Fatal(err)
	}
}

func pmManualProduct() panelProduct {
	return panelProduct{
		ID: "manual-30", BillingMode: database.BillingManual, Enabled: true,
		DurationDays: 30, MaxUsers: 2, TrafficCapGB: 10, Price: 100000,
	}
}

func pmBuy(t *testing.T, rt *salesBotRuntime, tgID int64, productID string, amount int64) *database.Reseller {
	t.Helper()
	u := rt.state.Users[fmt.Sprint(tgID)]
	if u == nil {
		u = &salesBotUser{ID: tgID, WalletBalance: 1000000}
		rt.state.Users[fmt.Sprint(tgID)] = u
	}
	order, _, _, err := rt.createPanelOrderProduct(u, "panel", productID, amount, "wallet", "", "")
	if err != nil {
		t.Fatalf("buy product %s: %v", productID, err)
	}
	if order.Status != "approved" {
		t.Fatalf("panel order not approved: %+v", order)
	}
	if order.PanelBillingMode == "" || order.PanelProductID != productID {
		t.Fatalf("order snapshot missing product/model: %+v", order)
	}
	panel := rt.ws.resellerByTelegramID(tgID)
	if panel == nil {
		t.Fatal("panel not provisioned")
	}
	r19Node(t, rt.ws, "gw-"+panel.ID, panel.ID, "n-"+panel.ID)
	return panel
}

func pmSetClientUsed(t *testing.T, ws *WebServer, clientID string, gb float64) {
	t.Helper()
	raw, err := ws.db.GetClientRaw(clientID)
	if err != nil || raw == nil {
		t.Fatalf("client reload: %v", err)
	}
	raw.TrafficUsedBytes = uint64(gb * 1024 * 1024 * 1024)
	if err := ws.db.SaveClient(*raw); err != nil {
		t.Fatal(err)
	}
}

func TestManualCreateRequiresExplicitMode(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	// No billing_mode: clear error, never a silent PAYG panel.
	if _, err := ws.createReseller(resellerInput{
		Username: "nomode", Password: testAdminPassword,
	}, now); err == nil || !strings.Contains(err.Error(), "نوع پنل را انتخاب کنید") {
		t.Fatalf("create without billing_mode: %v", err)
	}
	if _, err := ws.db.GetResellerByUsername("nomode"); err == nil {
		t.Fatal("panel without a model was saved")
	}
	// Unknown mode likewise.
	if _, err := ws.createReseller(resellerInput{
		Username: "badmode", Password: testAdminPassword, BillingMode: "weekly",
	}, now); err == nil {
		t.Fatal("create with unknown billing_mode accepted")
	}
	// Manual without a fixed term is refused.
	if _, err := ws.createReseller(resellerInput{
		Username: "manual-noterm", Password: testAdminPassword,
		BillingMode: database.BillingManual, MaxUsers: 5,
	}, now); err == nil || !strings.Contains(err.Error(), "مدت ثابت") {
		t.Fatalf("manual create without term: %v", err)
	}
	// Manual with term/caps (0 traffic = unlimited variant below).
	manual, err := ws.createReseller(resellerInput{
		Username: "manual1", Password: testAdminPassword,
		BillingMode: database.BillingManual, DurationDays: 30,
		MaxUsers: 2, TrafficCapGB: 10,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	wallet, _ := ws.db.GetResellerWallet(manual.ID)
	if wallet.BillingMode != database.BillingManual || wallet.Suspended {
		t.Fatalf("manual wallet: %+v", wallet)
	}
	if manual.PanelOfferExpiresAt != now+30*86400 || manual.MaxUsers != 2 ||
		manual.TrafficCapBytes != 10*1024*1024*1024 || !manual.UserCapEnforced {
		t.Fatalf("manual caps: %+v", manual)
	}
	if _, active := ws.resellerWalletState(manual, now, true); !active {
		t.Fatal("fresh manual panel not service-active")
	}
	// PAYG creation unchanged.
	payg, err := ws.createReseller(resellerInput{
		Username: "payg1", Password: testAdminPassword,
		BillingMode: database.BillingPayg, MaxUsers: 3,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	wallet, _ = ws.db.GetResellerWallet(payg.ID)
	if wallet.BillingMode != database.BillingPayg {
		t.Fatalf("payg wallet: %+v", wallet)
	}
	// The admin route carries the same contract.
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)
	w := mtReq(t, h, http.MethodPost, "/api/resellers",
		`{"username":"route-nomode","password":"`+testAdminPassword+`"}`, admin)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "billing_mode") {
		t.Fatalf("route create without mode: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, h, http.MethodPost, "/api/resellers",
		`{"username":"route-manual","password":"`+testAdminPassword+`","billing_mode":"manual","duration_days":30,"max_users":5,"traffic_cap_gb":0}`, admin)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"billing_mode":"manual"`) {
		t.Fatalf("route manual create: %d %s", w.Code, w.Body.String())
	}
}

func TestManualProductValidationNoDefault(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	// A product without a model is an error, not PAYG by default.
	s := ws.loadPaygSettings()
	s.PanelProducts = []panelProduct{{ID: "x", Enabled: true, DurationDays: 30}}
	s.PanelProductsSet = true
	if err := ws.savePaygSettings(s); err == nil ||
		!strings.Contains(err.Error(), "نوع محصول پنل را انتخاب کنید") {
		t.Fatalf("product without billing_mode saved: %v", err)
	}
	// Manual product needs duration + fixed price.
	for _, p := range []panelProduct{
		{ID: "m1", BillingMode: "manual", Enabled: true, Price: 1000},
		{ID: "m2", BillingMode: "manual", Enabled: true, DurationDays: 30},
		{ID: "m3", BillingMode: "manual", Enabled: true, DurationDays: 30, Price: 1000, TrafficCapGB: -1},
	} {
		s.PanelProducts = []panelProduct{p}
		if err := ws.savePaygSettings(s); err == nil {
			t.Fatalf("invalid manual product saved: %+v", p)
		}
	}
	// The settings route refuses it too.
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)
	w := mtReq(t, h, http.MethodPost, "/api/payg/settings",
		`{"panel_products_set":true,"panel_products":[{"id":"x","enabled":true,"duration_days":30}]}`, admin)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("settings route accepted model-less product: %d %s", w.Code, w.Body.String())
	}
}

func TestManualBotPurchaseEnforceAndRenew(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pmSetProducts(t, ws, []panelProduct{
		{ID: "payg-1", BillingMode: database.BillingPayg, Enabled: true, DurationDays: 30, MaxUsers: 50},
		pmManualProduct(),
	})
	rt := pocRuntime(ws, now)
	panel := pmBuy(t, rt, 2001, "manual-30", 100000)
	firstID, firstEnd := panel.ID, panel.PanelOfferExpiresAt
	if panel.MaxUsers != 2 || panel.TrafficCapBytes != 10*1024*1024*1024 {
		t.Fatalf("manual caps not landed: %+v", panel)
	}
	wallet, _ := ws.db.GetResellerWallet(panel.ID)
	if wallet.BillingMode != database.BillingManual || wallet.BalanceMicro != 0 {
		t.Fatalf("manual purchase credited a wallet: %+v", wallet)
	}
	// Delivery card names the model and the caps.
	delivery := rt.panelDeliveryText("fa", panel, "")
	for _, want := range []string{"دستی", "سقف کاربر: 2 کاربر", "سقف حجم: 10 گیگ"} {
		if !strings.Contains(delivery, want) {
			t.Fatalf("delivery card missing %q:\n%s", want, delivery)
		}
	}
	if en := rt.panelDeliveryText("en", panel, ""); !strings.Contains(en, "Manual") {
		t.Fatalf("en delivery card missing Manual:\n%s", en)
	}
	// A manual panel has no wallet to charge.
	u := rt.state.Users["2001"]
	if _, _, _, err := rt.createPanelOrder(u, "panel_wallet", 50000, "wallet", "", ""); err == nil {
		t.Fatal("manual panel wallet charge accepted")
	}
	// User cap enforced.
	c1, err := ws.createResellerClient(panel, resellerClientInput{Name: "u1", Days: 30}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := pocCreate(t, ws, panel, "u2", now); err != nil {
		t.Fatal(err)
	}
	if err := pocCreate(t, ws, panel, "u3", now); err == nil ||
		!strings.Contains(err.Error(), "حداکثر 2 کاربر") {
		t.Fatalf("manual over-cap create: %v", err)
	}
	// Traffic: 4 GB of 10 consumed, panel still active.
	pmSetClientUsed(t, ws, c1.ID, 4)
	wallet, err = ws.billResellerWallet(panel.ID, now+60)
	if err != nil {
		t.Fatal(err)
	}
	if wallet.ManualTrafficUsedBytes != 4*1024*1024*1024 || wallet.Suspended {
		t.Fatalf("manual usage sync: %+v", wallet)
	}
	// Early renewal: same panel, term extends from the current
	// end, remaining volume (6 GB) carries over the new cap.
	panel = pmBuy(t, rt, 2001, "manual-30", 100000)
	if panel.ID != firstID {
		t.Fatalf("renewal created a new panel: %s -> %s", firstID, panel.ID)
	}
	if panel.PanelOfferExpiresAt != firstEnd+30*86400 {
		t.Fatalf("renewal end=%d, want %d", panel.PanelOfferExpiresAt, firstEnd+30*86400)
	}
	if panel.TrafficCapBytes != 16*1024*1024*1024 {
		t.Fatalf("renewal effective cap=%d, want 16 GB", panel.TrafficCapBytes)
	}
	wallet, _ = ws.db.GetResellerWallet(panel.ID)
	if wallet.ManualTrafficUsedBytes != 0 {
		t.Fatalf("renewal did not reset accumulator: %+v", wallet)
	}
	// Exhaust the volume: panel + users pause, data kept,
	// creates refuse with the volume message.
	pmSetClientUsed(t, ws, c1.ID, 4+17)
	wallet, err = ws.billResellerWallet(panel.ID, now+120)
	if err != nil {
		t.Fatal(err)
	}
	if !wallet.Suspended {
		t.Fatalf("exhausted manual panel not suspended: %+v", wallet)
	}
	fresh, _ := ws.db.GetReseller(panel.ID)
	if _, active := ws.resellerWalletState(fresh, now+120, false); active {
		t.Fatal("exhausted manual panel still service-active")
	}
	if err := pocCreate(t, ws, fresh, "u4", now+120); err == nil ||
		!strings.Contains(err.Error(), "حجم پنل شما تمام شده است") {
		t.Fatalf("create on exhausted manual panel: %v", err)
	}
	clients, _ := ws.db.ListClientsRaw()
	owned := 0
	for _, c := range clients {
		if c.OwnerResellerID == panel.ID {
			owned++
		}
	}
	if owned != 2 {
		t.Fatalf("users deleted on exhaustion: %d", owned)
	}
	// Renewal after exhaustion grants exactly the new volume
	// and reactivates the same panel.
	panel = pmBuy(t, rt, 2001, "manual-30", 100000)
	if panel.ID != firstID || panel.TrafficCapBytes != 10*1024*1024*1024 {
		t.Fatalf("post-exhaustion renewal: %+v", panel)
	}
	if _, active := ws.resellerWalletState(panel, now, true); !active {
		t.Fatal("renewed manual panel not active again")
	}
	// Term expiry pauses too; renewal restarts from now.
	if err := ws.db.MutateReseller(panel.ID, func(r *database.Reseller) error {
		r.PanelOfferExpiresAt = now - 3600
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	fresh, _ = ws.db.GetReseller(panel.ID)
	if _, active := ws.resellerWalletState(fresh, now, true); active {
		t.Fatal("expired manual panel still service-active")
	}
	if err := pocCreate(t, ws, fresh, "u5", now); err == nil ||
		!strings.Contains(err.Error(), "مدت پنل شما تمام شده است") {
		t.Fatalf("create on expired manual panel: %v", err)
	}
	panel = pmBuy(t, rt, 2001, "manual-30", 100000)
	if panel.ID != firstID || panel.PanelOfferExpiresAt < now+29*86400 {
		t.Fatalf("expired renewal did not restart term: %+v", panel)
	}
}

func TestManualUnlimitedCapsAndPaygUnchanged(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pmSetProducts(t, ws, []panelProduct{
		{ID: "payg-1", BillingMode: database.BillingPayg, Enabled: true},
		{ID: "manual-unlimited", BillingMode: database.BillingManual, Enabled: true,
			DurationDays: 30, MaxUsers: 0, TrafficCapGB: 0, Price: 50000},
	})
	rt := pocRuntime(ws, now)
	// Unlimited manual: many users, huge usage, still active
	// inside the term.
	panel := pmBuy(t, rt, 2002, "manual-unlimited", 50000)
	for i := 0; i < 6; i++ {
		if err := pocCreate(t, ws, panel, fmt.Sprint("u", i), now); err != nil {
			t.Fatalf("unlimited manual create %d: %v", i, err)
		}
	}
	clients, _ := ws.db.ListClientsRaw()
	for _, c := range clients {
		if c.OwnerResellerID == panel.ID {
			pmSetClientUsed(t, ws, c.ID, 500)
			break
		}
	}
	if _, active := ws.resellerWalletState(panel, now+60, true); !active {
		t.Fatal("unlimited manual panel suspended by volume")
	}
	// PAYG product beside it: wallet credited, hourly billing
	// deducts, balance exhaustion suspends — as before.
	paygPanel := pmBuy(t, rt, 2003, "payg-1", 10000)
	wallet, _ := ws.db.GetResellerWallet(paygPanel.ID)
	if wallet.BillingMode != database.BillingPayg || wallet.BalanceMicro != 10000*paygMicro {
		t.Fatalf("payg purchase wallet: %+v", wallet)
	}
	billed, err := ws.billResellerWallet(paygPanel.ID, now+3600)
	if err != nil {
		t.Fatal(err)
	}
	if billed.BalanceMicro >= wallet.BalanceMicro {
		t.Fatalf("payg hourly fee not deducted: %d -> %d", wallet.BalanceMicro, billed.BalanceMicro)
	}
	// Converting the manual panel by buying PAYG lands on the
	// same panel with a credited wallet and no traffic cap.
	converted := pmBuy(t, rt, 2002, "payg-1", 20000)
	if converted.ID != panel.ID || converted.TrafficCapBytes != 0 {
		t.Fatalf("manual->payg conversion: %+v", converted)
	}
	wallet, _ = ws.db.GetResellerWallet(converted.ID)
	if wallet.BillingMode != database.BillingPayg || wallet.BalanceMicro != 20000*paygMicro {
		t.Fatalf("converted wallet: %+v", wallet)
	}
}

func TestManualTrialConversionAndMiniAppState(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pmSetProducts(t, ws, []panelProduct{pmManualProduct()})
	rt := pocRuntime(ws, now)
	// Trial stays 1 day / 5 users, then a manual purchase
	// converts the same panel.
	u := &salesBotUser{ID: 2004, WalletBalance: 1000000}
	rt.state.Users["2004"] = u
	if _, _, _, err := rt.createPanelOrder(u, "panel_trial", 0, "free", "", ""); err != nil {
		t.Fatal(err)
	}
	trial := ws.resellerByTelegramID(2004)
	if trial.MaxUsers != 5 {
		t.Fatalf("trial cap=%d, want 5", trial.MaxUsers)
	}
	panel := pmBuy(t, rt, 2004, "manual-30", 100000)
	if panel.ID != trial.ID || panel.MaxUsers != 2 {
		t.Fatalf("trial->manual conversion: %+v", panel)
	}
	wallet, _ := ws.db.GetResellerWallet(panel.ID)
	if wallet.BillingMode != database.BillingManual {
		t.Fatalf("trial->manual wallet: %+v", wallet)
	}
	// Mini-app state: catalogue with model/caps/price and the
	// owner's current manual state, before purchase.
	state := rt.miniAppState(u)
	panelState, _ := state["panel"].(map[string]any)
	products, _ := panelState["products"].([]map[string]any)
	if len(products) != 1 || products[0]["billing_mode"] != "manual" ||
		products[0]["traffic_cap_gb"] != float64(10) || products[0]["price"] != int64(100000) {
		t.Fatalf("miniapp products: %+v", panelState["products"])
	}
	if panelState["billing_mode"] != "manual" ||
		panelState["traffic_cap_gb"] != float64(10) {
		t.Fatalf("miniapp current manual state: %+v", panelState)
	}
	// The mini-app page renders the product choice and names
	// the model in both languages.
	for _, want := range []string{"panelProducts", "data-panel-product",
		"product_id", "دستی", "Manual", "Pay as you go"} {
		if !strings.Contains(miniAppHTML, want) {
			t.Fatalf("miniapp page missing %q", want)
		}
	}
}

func TestManualAdminConversionBaselinesUsage(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	// Existing PAYG panel with a user who already consumed 8 GB.
	panel := mtCreateReseller(t, ws, "conv-manual", database.NodeModeOwn, database.BillingPayg, 0)
	r19Node(t, ws, "gw-conv-manual", panel.ID, "n-conv-manual")
	if _, _, err := ws.creditResellerWallet(panel.ID, 100000, "test", "pm-conv", now, ""); err != nil {
		t.Fatal(err)
	}
	c1, err := ws.createResellerClient(panel, resellerClientInput{Name: "u1", Days: 30}, now)
	if err != nil {
		t.Fatal(err)
	}
	pmSetClientUsed(t, ws, c1.ID, 8)
	// Admin converts to manual: past usage is baselined, only
	// consumption from now counts against the 10 GB cap.
	if err := ws.updateReseller(panel, resellerInput{
		BillingMode: database.BillingManual, DurationDays: 30,
		MaxUsers: 5, TrafficCapGB: 10,
	}, now, map[string]bool{
		"billing_mode": true, "duration_days": true,
		"max_users": true, "traffic_cap_gb": true,
	}); err != nil {
		t.Fatal(err)
	}
	wallet, _ := ws.db.GetResellerWallet(panel.ID)
	if wallet.BillingMode != database.BillingManual || wallet.ManualTrafficUsedBytes != 0 {
		t.Fatalf("converted wallet: %+v", wallet)
	}
	pmSetClientUsed(t, ws, c1.ID, 8+9)
	wallet, err = ws.billResellerWallet(panel.ID, now+60)
	if err != nil {
		t.Fatal(err)
	}
	if wallet.ManualTrafficUsedBytes != 9*1024*1024*1024 || wallet.Suspended {
		t.Fatalf("post-conversion usage: %+v", wallet)
	}
	// Wallet charge on a manual panel is refused clearly.
	if _, _, err := ws.creditResellerWallet(panel.ID, 10000, "test", "pm-manual-credit", now, ""); err == nil ||
		!strings.Contains(err.Error(), "پنل دستی کیف پول ندارد") {
		t.Fatalf("manual wallet credit: %v", err)
	}
}

func TestManualInBotAdminAddProduct(t *testing.T) {
	h := newShopHarness(t)
	h.cb(111, "admin", "adm:shop")
	h.cb(111, "admin", "adm:paneloffer")
	h.cb(111, "admin", "adm:panelproduct:manual")
	h.msg(111, "admin", "0") // manual term must be > 0: re-prompt
	h.msg(111, "admin", "30")
	h.msg(111, "admin", "50")
	h.msg(111, "admin", "100")
	h.msg(111, "admin", "200000")
	got := h.ws.loadPaygSettings()
	found := false
	for _, p := range panelProductsOf(got) {
		if p.BillingMode == database.BillingManual && p.DurationDays == 30 &&
			p.MaxUsers == 50 && p.TrafficCapGB == 100 && p.Price == 200000 && p.Enabled {
			found = true
		}
	}
	if !found {
		t.Fatalf("in-bot manual product not saved: %+v", got.PanelProducts)
	}
	// The legacy PAYG product already on sale was not dropped.
	legacyKept := false
	for _, p := range panelProductsOf(got) {
		if p.BillingMode == database.BillingPayg {
			legacyKept = true
		}
	}
	if !legacyKept {
		t.Fatalf("legacy PAYG product dropped: %+v", got.PanelProducts)
	}
}

// The bot web panel contract: state.payg carries the product
// catalogue; save_payg without panel_products preserves it,
// with panel_products + panel_products_set it replaces it.
func TestManualSalesPanelCatalogueContract(t *testing.T) {
	h := newShopHarness(t)
	pmSetProducts(t, h.ws, []panelProduct{pmManualProduct()})
	h.ws.salesBotMu.Lock()
	view := h.ws.salesPanelView()
	h.ws.salesBotMu.Unlock()
	payg, _ := view["payg"].(paygSettings)
	if len(payg.PanelProducts) != 1 || payg.PanelProducts[0].BillingMode != "manual" ||
		!payg.PanelProductsSet {
		t.Fatalf("sales panel payg view: %+v", payg)
	}
	// Saving other payg fields without the catalogue keeps it.
	if _, err := panelDo(t, h.ws, "save_payg", map[string]any{
		"fixed_hourly": 90, "user_hourly": 90, "min_charge": 10000,
		"panel_min_balance": 10000,
	}); err != nil {
		t.Fatal(err)
	}
	if got := h.ws.loadPaygSettings(); len(got.PanelProducts) != 1 {
		t.Fatalf("save_payg without products wiped catalogue: %+v", got.PanelProducts)
	}
	// Explicit catalogue save replaces it (both models).
	if _, err := panelDo(t, h.ws, "save_payg", map[string]any{
		"fixed_hourly": 90, "user_hourly": 90, "min_charge": 10000,
		"panel_min_balance": 10000, "panel_products_set": true,
		"panel_products": []map[string]any{
			{"id": "p1", "billing_mode": "payg", "enabled": true, "duration_days": 30, "max_users": 10},
			{"billing_mode": "manual", "enabled": true, "duration_days": 30,
				"max_users": 0, "traffic_cap_gb": 0, "price": 300000},
		},
	}); err != nil {
		t.Fatal(err)
	}
	got := h.ws.loadPaygSettings()
	if len(got.PanelProducts) != 2 || got.PanelProducts[1].ID == "" ||
		got.PanelProducts[1].BillingMode != "manual" {
		t.Fatalf("catalogue save: %+v", got.PanelProducts)
	}
	// A model-less product is refused through this route too.
	if _, err := panelDo(t, h.ws, "save_payg", map[string]any{
		"panel_products_set": true,
		"panel_products":     []map[string]any{{"enabled": true, "duration_days": 30}},
	}); err == nil {
		t.Fatal("save_payg accepted a product without billing_mode")
	}
}
