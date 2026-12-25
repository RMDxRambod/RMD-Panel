package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// Buy page copy (fa + en) and tariff-button removal regression:
// the buy screen carries a professional intro, the buying guide,
// the aggregate server-status line and a clear package pick — no
// «چه چیزی می‌خرید؟», no technical terms, no master brand — and
// the tariff button exists on no surface (bot menu/keyboard/
// callback, mini-app, bot web panel), while an old stored layout
// containing it is silently cleaned instead of breaking.
func TestBuyPageCopyAndNoTariffButton(t *testing.T) {
	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	secret := ws.loadSalesBot().WebhookSecret
	fake.reset()
	id := int64(7000)
	next := func() int64 { id++; return id }

	// --- Persian buy page ---
	buyer := int64(7701)
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), buyer, "buyerfa", "/start"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "lang:fa"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "rules:accept"))
	// Main menu: no tariff button in text or callback data.
	for _, btn := range fake.buttonsIn(float64(buyer)) {
		label, _ := btn["text"].(string)
		data, _ := btn["callback_data"].(string)
		if strings.Contains(label, "تعرفه") || strings.Contains(data, "tariff") {
			t.Errorf("main menu still carries tariff button %q %q", label, data)
		}
	}
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "menu:buy"))
	text := fake.lastTextTo(float64(buyer))
	for _, want := range []string{
		"🛒 <b>خرید اشتراک DNS گیمینگ</b>",
		"برای بازی آنلاین، یک اشتراک آماده و بی‌دردسر بگیرید",
		"📋 <b>ترتیب خرید</b>",
		"۱) بستهٔ مناسب‌تان را انتخاب کنید.",
		"۴) لینک را باز کنید و طبق راهنمای داخل آن، اشتراک را روی دستگاه‌تان فعال کنید.",
		"💎 <b>بسته‌های اشتراک</b>",
		"🎮 <b>گیمینگ</b>",
		"از 150,000 تومان",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("fa buy page missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(text, "سرورها: آنلاین") && !strings.Contains(text, "سرورها: آفلاین") {
		t.Errorf("fa buy page missing aggregate server status:\n%s", text)
	}
	for _, banned := range []string{
		"چه چیزی می‌خرید", "تعرفه", "پینگ", "نود", "دامنه", " IP", "Shop",
	} {
		if strings.Contains(text, banned) {
			t.Errorf("fa buy page contains banned %q:\n%s", banned, text)
		}
	}
	sbAssertBuyerClean(t, text)
	// Package pick button is labelled clearly, no tariff callback.
	foundPick := false
	for _, btn := range fake.buttonsIn(float64(buyer)) {
		label, _ := btn["text"].(string)
		data, _ := btn["callback_data"].(string)
		if strings.Contains(data, "tariff") || strings.Contains(label, "تعرفه") {
			t.Errorf("buy page still carries tariff button %q %q", label, data)
		}
		if data == "profile:gaming" && strings.Contains(label, "انتخاب بسته") {
			foundPick = true
		}
	}
	if !foundPick {
		t.Error("fa buy page package-pick button missing/unclear")
	}
	// Variant step: clear package choice, still no technical terms.
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "profile:gaming"))
	variant := fake.lastTextTo(float64(buyer))
	if !strings.Contains(variant, "📦 <b>بستهٔ اشتراک را انتخاب کنید</b>") ||
		!strings.Contains(variant, "30 روز") {
		t.Errorf("fa variant page incomplete:\n%s", variant)
	}
	for _, banned := range []string{"چه چیزی می‌خرید", "تعرفه", "پینگ", "نود", "دامنه"} {
		if strings.Contains(variant, banned) {
			t.Errorf("fa variant page contains banned %q:\n%s", banned, variant)
		}
	}
	// A stale tariff callback from an old message lands on the
	// main menu, never on a dead tariff screen.
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "menu:tariff"))
	if fake.lastCallbackDataIn(float64(buyer), "menu:buy") == "" {
		t.Error("stale menu:tariff callback did not land on main menu")
	}
	if strings.Contains(fake.lastTextTo(float64(buyer)), "تعرفه") {
		t.Errorf("stale menu:tariff showed tariff text: %q", fake.lastTextTo(float64(buyer)))
	}

	// --- English buy page ---
	buyerEN := int64(7702)
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), buyerEN, "buyeren", "/start"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyerEN, "buyeren", "rules:accept"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyerEN, "buyeren", "menu:buy"))
	textEN := fake.lastTextTo(float64(buyerEN))
	for _, want := range []string{
		"🛒 <b>Buy a gaming DNS subscription</b>",
		"📋 <b>How to buy</b>",
		"1) Pick the package that fits you.",
		"💎 <b>Subscription packages</b>",
	} {
		if !strings.Contains(textEN, want) {
			t.Errorf("en buy page missing %q:\n%s", want, textEN)
		}
	}
	if !strings.Contains(textEN, "Servers: Online") && !strings.Contains(textEN, "Servers: Offline") {
		t.Errorf("en buy page missing aggregate server status:\n%s", textEN)
	}
	for _, banned := range []string{"Tariff", "tariff", "ping", "node", "domain", "Shop"} {
		if strings.Contains(textEN, banned) {
			t.Errorf("en buy page contains banned %q:\n%s", banned, textEN)
		}
	}

	// --- Old stored layout/config with tariff remnants ---
	rt := ws.newSalesBotRuntime(context.Background(), ws.loadSalesBot())
	shop := rt.shop()
	shop.MenuLayout.Order = []string{"tariff", "buy", "mysubs", "support", "language"}
	shop.MenuLayout.Hidden = []string{"tariff"}
	shop.Texts["tariff_intro"] = "💎 تعرفه‌ها:"
	shop.SectionBanners["tariff"] = "data:image/png;base64,AAAA"
	shop.ButtonStyles["tariff"] = "primary"
	shop.ensure()
	for _, k := range append(append([]string{}, shop.MenuLayout.Order...), shop.MenuLayout.Hidden...) {
		if k == "tariff" {
			t.Errorf("old layout still carries tariff: order=%v hidden=%v",
				shop.MenuLayout.Order, shop.MenuLayout.Hidden)
		}
	}
	if _, ok := shop.Texts["tariff_intro"]; ok {
		t.Error("old tariff_intro text not dropped")
	}
	if _, ok := shop.SectionBanners["tariff"]; ok {
		t.Error("old tariff banner not dropped")
	}
	if _, ok := shop.ButtonStyles["tariff"]; ok {
		t.Error("old tariff button style not dropped")
	}
	kb, err := json.Marshal(rt.mainMenuKeyboard("fa", buyer))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(kb), "tariff") || strings.Contains(string(kb), "تعرفه") {
		t.Errorf("keyboard from old layout carries tariff: %s", kb)
	}
	if !strings.Contains(string(kb), "menu:buy") {
		t.Errorf("keyboard from old layout lost buy button: %s", kb)
	}
	if _, ok := shopTextDefaults["tariff_intro"]; ok {
		t.Error("tariff_intro still in text catalog defaults")
	}

	// --- Mini-app page: aligned fa/en buy copy, no tariff ---
	req := httptest.NewRequest(http.MethodGet, salesBotWebhookPath+"?app=miniapp", nil)
	req.Host = "panel.rmd.ir"
	w := httptest.NewRecorder()
	ws.BuildHandler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("miniapp page = %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{
		"🛒 خرید اشتراک DNS گیمینگ",
		"برای بازی آنلاین، یک اشتراک آماده و بی‌دردسر بگیرید",
		"بستهٔ مناسب‌تان را از فهرست زیر انتخاب کنید.",
		"🛒 Buy a gaming DNS subscription",
		"Pick the package that fits you from the list below.",
		"سرورها:",
		"Servers:",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("miniapp page missing %q", want)
		}
	}
	for _, banned := range []string{
		"چه چیزی می‌خرید", "تعرفه", "tariff", "Tariff",
		"روش پرداخت را انتخاب کنید", "Choose a payment method",
	} {
		if strings.Contains(body, banned) {
			t.Errorf("miniapp page contains banned %q", banned)
		}
	}

	// --- Bot web panel: no tariff text/banner/layout entry ---
	raw, err := os.ReadFile("../../frontend/src/pages/BotWebPanel.tsx")
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"tariff", "Tariff", "تعرفه"} {
		if strings.Contains(string(raw), banned) {
			t.Errorf("bot web panel still contains %q", banned)
		}
	}
}
