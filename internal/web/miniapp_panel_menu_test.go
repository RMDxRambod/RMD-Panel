package web

import (
	"strings"
	"testing"
)

// Mini app panel section + sell_mode-aware main menu: the master
// mini app sells/charges the PAYG panel, sell_mode=panel drops the
// DNS entries from the bot menu, sell_mode=dns hides the panel.
func TestMiniAppPanelAndSellModeMenu(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer", Lang: "fa", WalletBalance: 50000}
	})
	init := h.initData(222, "buyer")
	res := h.miniAPI(t, map[string]any{"init_data": init, "action": "accept_rules"})
	if res["ok"] != true {
		t.Fatalf("accept_rules = %v", res)
	}
	state, _ := res["state"].(map[string]any)
	panel, _ := state["panel"].(map[string]any)
	if panel["enabled"] != true || panel["has_panel"] != false {
		t.Fatalf("panel state = %v", panel)
	}
	if state["dns_enabled"] != true {
		t.Fatalf("dns_enabled = %v", state["dns_enabled"])
	}

	// Buy the panel from the wallet through the mini app.
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "panel_buy", "pay_method": "wallet"})
	if res["ok"] != true {
		t.Fatalf("panel_buy = %v", res)
	}
	if h.ws.resellerByTelegramID(222) == nil {
		t.Fatal("panel_buy did not provision a panel")
	}
	res = h.miniAPI(t, map[string]any{"init_data": init, "action": "me"})
	state, _ = res["state"].(map[string]any)
	panel, _ = state["panel"].(map[string]any)
	if panel["has_panel"] != true || panel["username"] == "" {
		t.Fatalf("panel state after buy = %v", panel)
	}

	// Charge the panel wallet from the bot wallet.
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "panel_charge",
		"amount": 10000, "pay_method": "wallet"})
	if res["ok"] != true {
		t.Fatalf("panel_charge = %v", res)
	}

	// sell_mode=panel: main menu has the panel entry, no DNS buy.
	settings := h.ws.loadPaygSettings()
	settings.SellMode = "panel"
	if err := h.ws.savePaygSettings(settings); err != nil {
		t.Fatal(err)
	}
	rt := h.ws.newSalesBotRuntime(t.Context(), h.ws.loadSalesBot())
	menu := rt.mainMenuKeyboard("fa", 222)
	raw := sprintKeyboard(menu)
	if !strings.Contains(raw, "menu:panel") {
		t.Errorf("sell_mode=panel menu missing panel entry: %s", raw)
	}
	if strings.Contains(raw, "menu:buy") || strings.Contains(raw, "menu:subs") {
		t.Errorf("sell_mode=panel menu still offers DNS: %s", raw)
	}
	res = h.miniAPI(t, map[string]any{"init_data": init, "action": "me"})
	state, _ = res["state"].(map[string]any)
	if state["dns_enabled"] != false {
		t.Errorf("sell_mode=panel dns_enabled = %v", state["dns_enabled"])
	}

	// sell_mode=dns: panel hidden in mini app and refused by API,
	// DNS entries back in the menu, no panel entry.
	settings.SellMode = "dns"
	if err := h.ws.savePaygSettings(settings); err != nil {
		t.Fatal(err)
	}
	res = h.miniAPI(t, map[string]any{"init_data": init, "action": "me"})
	state, _ = res["state"].(map[string]any)
	panel, _ = state["panel"].(map[string]any)
	if panel["enabled"] != false {
		t.Errorf("sell_mode=dns panel = %v", panel)
	}
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "panel_buy", "pay_method": "wallet"})
	if res["ok"] == true {
		t.Errorf("sell_mode=dns panel_buy accepted: %v", res)
	}
	raw = sprintKeyboard(rt.mainMenuKeyboard("fa", 222))
	if !strings.Contains(raw, "menu:buy") || strings.Contains(raw, "menu:panel") {
		t.Errorf("sell_mode=dns menu wrong: %s", raw)
	}
}

func sprintKeyboard(kb map[string]any) string {
	var b strings.Builder
	rows, _ := kb["inline_keyboard"].([][]map[string]any)
	for _, row := range rows {
		for _, btn := range row {
			if data, _ := btn["callback_data"].(string); data != "" {
				b.WriteString(data)
				b.WriteByte(' ')
			}
		}
	}
	return b.String()
}
