package web

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func panelDo(t *testing.T, ws *WebServer, action string, data any) (any, error) {
	t.Helper()
	raw, _ := json.Marshal(data)
	ws.salesBotMu.Lock()
	defer ws.salesBotMu.Unlock()
	return ws.salesPanelDo(context.Background(), salesPanelAction{Action: action, Data: raw})
}

func TestSalesPanelShopConfigAndGatewaySecrets(t *testing.T) {
	h := newShopHarness(t)
	// Save extended shop config.
	if _, err := panelDo(t, h.ws, "save_shop", map[string]any{
		"pause_dns": true, "campaign_enabled": true, "campaign_percent": 10,
		"extra_admins": []int64{999}, "referral_percent": 5,
	}); err != nil {
		t.Fatalf("save_shop: %v", err)
	}
	st := h.ws.loadSalesBotState()
	if !st.Shop.PauseDNS || st.Shop.CampaignPercent != 10 || len(st.Shop.ExtraAdmins) != 1 {
		t.Fatalf("shop not saved: %+v", st.Shop)
	}
	// Gateway secret is write-only in the panel view.
	if _, err := panelDo(t, h.ws, "save_gateway", map[string]any{
		"id": "zarinpal", "enabled": true,
		"fields": map[string]string{"merchant_id": "secret-merchant-123"},
	}); err != nil {
		t.Fatalf("save_gateway: %v", err)
	}
	h.ws.salesBotMu.Lock()
	view := h.ws.salesPanelView()
	h.ws.salesBotMu.Unlock()
	raw, _ := json.Marshal(view)
	if strings.Contains(string(raw), "secret-merchant-123") {
		t.Fatal("gateway secret leaked into panel view")
	}
	if !strings.Contains(string(raw), `"has_value":true`) {
		t.Fatal("gateway field has_value missing")
	}
	// Blank secret on re-save keeps the stored value.
	if _, err := panelDo(t, h.ws, "save_gateway", map[string]any{
		"id": "zarinpal", "enabled": false, "fields": map[string]string{},
	}); err != nil {
		t.Fatalf("save_gateway blank: %v", err)
	}
	st = h.ws.loadSalesBotState()
	if got := st.Shop.Gateways["zarinpal"].field("merchant_id"); got != "secret-merchant-123" {
		t.Fatalf("blank save wiped secret: %q", got)
	}
	// Backup export carries no secrets.
	res, err := panelDo(t, h.ws, "backup_export", map[string]any{})
	if err != nil {
		t.Fatalf("backup_export: %v", err)
	}
	raw, _ = json.Marshal(res)
	if strings.Contains(string(raw), "secret-merchant-123") || strings.Contains(string(raw), h.ws.loadSalesBot().Token) {
		t.Fatal("backup leaked a secret")
	}
}

func TestSalesPanelWalletCouponBroadcast(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	if _, err := panelDo(t, h.ws, "wallet_adjust", map[string]any{"user_id": 222, "delta": 50000}); err != nil {
		t.Fatalf("wallet_adjust: %v", err)
	}
	if got := h.user(222).WalletBalance; got != 50000 {
		t.Fatalf("balance = %d, want 50000", got)
	}
	if _, err := panelDo(t, h.ws, "coupon_save", map[string]any{
		"code": "welcome10", "kind": "percent", "value": 10, "enabled": true,
	}); err != nil {
		t.Fatalf("coupon_save: %v", err)
	}
	st := h.ws.loadSalesBotState()
	if st.Coupons["WELCOME10"] == nil {
		t.Fatalf("coupon not stored: %v", st.Coupons)
	}
	// Scheduled broadcast is stored, then cancelled.
	res, err := panelDo(t, h.ws, "broadcast_schedule", map[string]any{
		"audience": "all", "text": "hello", "delay_hours": 2,
	})
	if err != nil {
		t.Fatalf("broadcast_schedule: %v", err)
	}
	id := res.(map[string]any)["id"].(string)
	if len(h.ws.loadSalesBotState().Shop.Scheduled) != 1 {
		t.Fatal("scheduled broadcast not stored")
	}
	if _, err := panelDo(t, h.ws, "broadcast_cancel", map[string]any{"id": id}); err != nil {
		t.Fatalf("broadcast_cancel: %v", err)
	}
	if len(h.ws.loadSalesBotState().Shop.Scheduled) != 0 {
		t.Fatal("scheduled broadcast not cancelled")
	}
}

func TestShopPauseAndExtraAdminAndCampaign(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	h.seed(func(st *salesBotState) {
		st.Shop.PauseDNS = true
		st.Shop.ExtraAdmins = []int64{999}
		st.Shop.CampaignEnabled = true
		st.Shop.CampaignPercent = 10
	})
	h.cb(222, "buyer", "menu:buy")
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "متوقف") && !strings.Contains(text, "paused") {
		t.Fatalf("pause screen missing: %q", text)
	}
	// Extra admin is an admin; a stranger is not.
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	if !rt.isAdmin(999) || rt.isAdmin(555) {
		t.Fatal("extra admin gate wrong")
	}
	// Campaign discount: 10% of list, coupon first then remainder.
	d := rt.sessionDiscount(salesBotSession{UserID: 222}, 100000)
	if d != 10000 {
		t.Fatalf("campaign discount = %d, want 10000", d)
	}
}

func TestThemesImportActivate(t *testing.T) {
	h := newShopHarness(t)
	name, css, err := extractImportedCSS("", `<html><head><style>:root{--bg:#000}</style><script>alert(1)</script></head><body onload="x()"></body></html>`)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if strings.Contains(css, "script") || !strings.Contains(css, "--bg:#000") || name == "" {
		t.Fatalf("import sanitise wrong: %q %q", name, css)
	}
	if len(builtinThemes) != 12 {
		t.Fatalf("builtin themes = %d, want 12", len(builtinThemes))
	}
	if css := themeCSSFor(builtinThemes[3].Style); !strings.Contains(css, "--bg:#0b0618") {
		t.Fatalf("theme css wrong: %q", css)
	}
	_ = h
}
