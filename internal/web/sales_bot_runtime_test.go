package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// fakeTelegram records every Bot API call (token, method, payload) and
// answers getMe/setWebhook/deleteWebhook/send* successfully.
type fakeTelegram struct {
	mu    sync.Mutex
	calls []fakeTGCall
	fail  map[string]bool
}

type fakeTGCall struct {
	token   string
	method  string
	payload map[string]any
}

func newFakeTelegram(t *testing.T, ws *WebServer) *fakeTelegram {
	t.Helper()
	f := &fakeTelegram{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// /bot<token>/<method>
		rest := strings.TrimPrefix(r.URL.Path, "/bot")
		i := strings.LastIndex(rest, "/")
		token, method := rest[:i], rest[i+1:]
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		f.mu.Lock()
		f.calls = append(f.calls, fakeTGCall{token: token, method: method, payload: payload})
		fail := f.fail[method]
		f.mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusBadRequest)
			desc := "Bad Request: simulated failure"
			if _, has := payload["message_effect_id"]; has {
				// Round 18: only an explicit effect refusal may
				// trigger the no-effect resend.
				desc = "Bad Request: message effect is not available"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "description": desc})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if method == "getMe" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "result": map[string]any{"id": 4242, "username": "rmd_sales_bot"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": true})
	}))
	t.Cleanup(srv.Close)
	ws.telegramAPIBase = srv.URL
	return f
}

func (f *fakeTelegram) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func (f *fakeTelegram) find(method, token string) []fakeTGCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeTGCall
	for _, c := range f.calls {
		if c.method == method && (token == "" || c.token == token) {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeTelegram) sentTo(chatID float64) []fakeTGCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeTGCall
	for _, c := range f.calls {
		if c.method != "sendMessage" && c.method != "editMessageText" {
			continue
		}
		if id, _ := c.payload["chat_id"].(float64); id == chatID {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeTelegram) lastTextTo(chatID float64) string {
	sent := f.sentTo(chatID)
	if len(sent) == 0 {
		return ""
	}
	text, _ := sent[len(sent)-1].payload["text"].(string)
	return text
}

// callbackDataIn returns the first inline-button callback_data with the
// given prefix among messages sent to chatID.
func (f *fakeTelegram) callbackDataIn(chatID float64, prefix string) string {
	for _, c := range f.sentTo(chatID) {
		markup, _ := c.payload["reply_markup"].(map[string]any)
		rows, _ := markup["inline_keyboard"].([]any)
		for _, rowAny := range rows {
			row, _ := rowAny.([]any)
			for _, btnAny := range row {
				btn, _ := btnAny.(map[string]any)
				if data, _ := btn["callback_data"].(string); strings.HasPrefix(data, prefix) {
					return data
				}
			}
		}
	}
	return ""
}

// lastCallbackDataIn is callbackDataIn over the most recent messages first.
func (f *fakeTelegram) lastCallbackDataIn(chatID float64, prefix string) string {
	sent := f.sentTo(chatID)
	for i := len(sent) - 1; i >= 0; i-- {
		markup, _ := sent[i].payload["reply_markup"].(map[string]any)
		rows, _ := markup["inline_keyboard"].([]any)
		for _, rowAny := range rows {
			row, _ := rowAny.([]any)
			for _, btnAny := range row {
				btn, _ := btnAny.(map[string]any)
				if data, _ := btn["callback_data"].(string); strings.HasPrefix(data, prefix) {
					return data
				}
			}
		}
	}
	return ""
}

// buttonsIn flattens every inline button sent/edited to chatID.
func (f *fakeTelegram) buttonsIn(chatID float64) []map[string]any {
	var out []map[string]any
	for _, c := range f.sentTo(chatID) {
		markup, _ := c.payload["reply_markup"].(map[string]any)
		rows, _ := markup["inline_keyboard"].([]any)
		for _, rowAny := range rows {
			row, _ := rowAny.([]any)
			for _, btnAny := range row {
				if btn, ok := btnAny.(map[string]any); ok {
					out = append(out, btn)
				}
			}
		}
	}
	return out
}

func (f *fakeTelegram) copyTextIn(chatID float64) string {
	buttons := f.buttonsIn(chatID)
	for i := len(buttons) - 1; i >= 0; i-- {
		btn := buttons[i]
		if ct, ok := btn["copy_text"].(map[string]any); ok {
			if text, _ := ct["text"].(string); text != "" {
				return text
			}
		}
	}
	return ""
}

func (f *fakeTelegram) allTextsTo(chatID float64) string {
	var parts []string
	for _, c := range f.sentTo(chatID) {
		if text, _ := c.payload["text"].(string); text != "" {
			parts = append(parts, text)
		}
		for _, btn := range f.buttonsIn(chatID) {
			if text, _ := btn["text"].(string); text != "" {
				parts = append(parts, text)
			}
		}
	}
	return strings.Join(parts, "\n")
}

// sbAssertBuyerClean fails if any buyer-bound text names the upstream
// arrangement, a payment method choice, or asks for personal info.
func sbAssertBuyerClean(t *testing.T, text string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, leak := range []string{
		"پنل مستر", "مستر", "master",
		"panel.example.com", "سرور مرکزی", "central server",
		"درگاه", "gateway", "روش پرداخت", "payment method", "payment provider",
		"تأیید دستی", "manual approval", "manual_approval", "receipt_review",
		"نام و شماره", "شماره تماس‌تان را", "name and phone", "your phone",
		"09123456789",
	} {
		if strings.Contains(lower, strings.ToLower(leak)) {
			t.Errorf("buyer text leaks %q:\n%s", leak, text)
		}
	}
}

const (
	sbTestToken1 = "123456789:AAEtesttokenvalue1234567890abcd"
	sbTestToken2 = "987654321:BBFtesttokenvalue0987654321wxyz"
)

func sbSaveBot(t *testing.T, h http.Handler, tok, body string) map[string]any {
	t.Helper()
	w := postJSON(t, h, "/api/settings/bot", body, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("save bot = %d %s", w.Code, w.Body.String())
	}
	return decodeBody(t, w)
}

func sbSetupBot(t *testing.T) (*WebServer, http.Handler, string, *fakeTelegram, func()) {
	t.Helper()
	ws, h, tok, cleanup := panelWeb(t)
	ws.tlsSettings.Domain = "panel.rmd.ir"
	ws.settings.WebPort = 443
	fake := newFakeTelegram(t, ws)
	body := fmt.Sprintf(`{"enabled":true,"token":%q,"admin_id":"111",
		"plans":[{"id":"gaming-30","name":"Gaming 30","profile_plan":"gaming","days":30,
			"traffic_gb":50,"price":150000,"currency":"تومان","enabled":true}],
		"config":{"brand_name":"Shop",
			"card_number":"6037-0000-0000-0000","card_holder":"Holder","alert_telegram_id":"999"}}`, sbTestToken1)
	sbSaveBot(t, h, tok, body)
	return ws, h, tok, fake, cleanup
}

func sbWebhook(t *testing.T, ws *WebServer, secret, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, salesBotWebhookPath, strings.NewReader(body))
	req.Host = "panel.rmd.ir"
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
	}
	w := httptest.NewRecorder()
	ws.BuildHandler().ServeHTTP(w, req)
	return w
}

func sbMsgUpdate(id, userID int64, username, text string) string {
	return fmt.Sprintf(`{"update_id":%d,"message":{"message_id":%d,"from":{"id":%d,"username":%q,"first_name":"Ali"},"chat":{"id":%d,"type":"private"},"text":%q}}`,
		id, id, userID, username, userID, text)
}

func sbCbUpdate(id, userID int64, username, data string) string {
	return fmt.Sprintf(`{"update_id":%d,"callback_query":{"id":"cb%d","from":{"id":%d,"username":%q,"first_name":"Ali"},"message":{"message_id":%d,"chat":{"id":%d,"type":"private"}},"data":%q}}`,
		id, id, userID, username, id, userID, data)
}

// Saving an enabled bot connects its webhook automatically; the test
// button repairs it; disabling, replacing and clearing the token delete
// the old webhook. Neither token nor secret ever appears in a response.
func TestSalesBotSaveConnectsWebhook(t *testing.T) {
	ws, h, tok, fake, cleanup := sbSetupBot(t)
	defer cleanup()

	if got := fake.find("getMe", sbTestToken1); len(got) != 1 {
		t.Fatalf("getMe calls = %d, want 1", len(got))
	}
	sets := fake.find("setWebhook", sbTestToken1)
	if len(sets) != 1 {
		t.Fatalf("setWebhook calls = %d, want 1", len(sets))
	}
	stored := ws.loadSalesBot()
	if stored.WebhookSecret == "" {
		t.Fatal("webhook secret not stored")
	}
	if url, _ := sets[0].payload["url"].(string); url != "https://panel.rmd.ir"+salesBotWebhookPath {
		t.Errorf("webhook url = %q", url)
	}
	if secret, _ := sets[0].payload["secret_token"].(string); secret != stored.WebhookSecret {
		t.Error("setWebhook secret_token does not match the stored secret")
	}
	allowed, _ := sets[0].payload["allowed_updates"].([]any)
	if len(allowed) != 2 || allowed[0] != "message" || allowed[1] != "callback_query" {
		t.Errorf("allowed_updates = %v", allowed)
	}
	view := ws.botView(stored)
	if !view.WebhookConnected || view.Status != salesBotStatusConnected || view.BotUsername != "rmd_sales_bot" || view.BotID != 4242 {
		t.Errorf("view after save = %+v", view)
	}

	// Test connection repairs getMe + setWebhook.
	fake.reset()
	w := postJSON(t, h, "/api/settings/bot/test", `{}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("bot test = %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), sbTestToken1) || strings.Contains(w.Body.String(), stored.WebhookSecret) {
		t.Fatal("bot test response leaks token or secret")
	}
	if len(fake.find("getMe", sbTestToken1)) != 1 || len(fake.find("setWebhook", sbTestToken1)) != 1 {
		t.Errorf("test repair calls = %+v", fake.calls)
	}

	// Disabling deletes the webhook.
	fake.reset()
	body := sbSaveBot(t, h, tok, `{"enabled":false,"token":"","admin_id":"111"}`)
	if len(fake.find("deleteWebhook", sbTestToken1)) != 1 {
		t.Errorf("disable did not deleteWebhook: %+v", fake.calls)
	}
	if body["webhook_connected"] != false || body["status"] != salesBotStatusDisabled {
		t.Errorf("disabled view = %v", body)
	}

	// Re-enable, then replace the token: old webhook deleted, new one set
	// with a rotated secret.
	sbSaveBot(t, h, tok, `{"enabled":true,"token":"","admin_id":"111"}`)
	oldSecret := ws.loadSalesBot().WebhookSecret
	fake.reset()
	sbSaveBot(t, h, tok, fmt.Sprintf(`{"enabled":true,"token":%q,"admin_id":"111"}`, sbTestToken2))
	if len(fake.find("deleteWebhook", sbTestToken1)) != 1 {
		t.Errorf("token change did not delete old webhook: %+v", fake.calls)
	}
	if len(fake.find("setWebhook", sbTestToken2)) != 1 {
		t.Errorf("token change did not set new webhook: %+v", fake.calls)
	}
	if ws.loadSalesBot().WebhookSecret == oldSecret {
		t.Error("webhook secret not rotated on token change")
	}

	// Clearing the token deletes its webhook too.
	fake.reset()
	body = sbSaveBot(t, h, tok, `{"enabled":false,"clear_token":true,"admin_id":"111"}`)
	if len(fake.find("deleteWebhook", sbTestToken2)) != 1 {
		t.Errorf("clear token did not deleteWebhook: %+v", fake.calls)
	}
	if body["has_token"] != false || body["status"] != salesBotStatusNotConfigured {
		t.Errorf("cleared view = %v", body)
	}
}

// The webhook is secret-gated, rules gate the menu, and a card-to-card
// order with a photo receipt creates the subscription only after admin
// approval — approving again never creates a second one.
func TestSalesBotWebhookRulesGateAndPurchase(t *testing.T) {
	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	secret := ws.loadSalesBot().WebhookSecret
	fake.reset()

	// Wrong secret: refused, nothing sent.
	if w := sbWebhook(t, ws, "wrong-secret", sbMsgUpdate(1, 222, "buyer", "/start")); w.Code != http.StatusForbidden {
		t.Fatalf("wrong secret = %d, want 403", w.Code)
	}
	if len(fake.sentTo(222)) != 0 {
		t.Fatal("wrong-secret update produced a reply")
	}

	// /start shows the rules card with the glass accept button, no menu.
	if w := sbWebhook(t, ws, secret, sbMsgUpdate(2, 222, "buyer", "/start")); w.Code != http.StatusOK {
		t.Fatalf("start webhook = %d", w.Code)
	}
	if text := fake.lastTextTo(222); !strings.Contains(text, "Terms of use") {
		t.Errorf("rules text missing: %q", text)
	}
	if fake.callbackDataIn(222, "rules:accept") == "" {
		t.Error("rules accept button missing")
	}
	if fake.callbackDataIn(222, "menu:buy") != "" {
		t.Error("menu reachable before rules acceptance")
	}

	// Menu callbacks stay gated until acceptance.
	sbWebhook(t, ws, secret, sbCbUpdate(3, 222, "buyer", "menu:buy"))
	if fake.callbackDataIn(222, "profile:") != "" {
		t.Error("plans shown before rules acceptance")
	}

	// Accept (edits the rules message into the clean main menu), then
	// profile card -> variant -> summary -> card payment -> receipt.
	// No name/phone is asked at any step.
	sbWebhook(t, ws, secret, sbCbUpdate(4, 222, "buyer", "rules:accept"))
	if fake.callbackDataIn(222, "menu:buy") == "" {
		t.Fatal("menu missing after rules acceptance")
	}
	if len(fake.find("editMessageText", "")) == 0 {
		t.Error("accept did not edit the same message")
	}
	sbWebhook(t, ws, secret, sbCbUpdate(5, 222, "buyer", "menu:buy"))
	if fake.lastCallbackDataIn(222, "profile:gaming") == "" {
		t.Fatalf("profile card missing; last %q", fake.lastTextTo(222))
	}
	if text := fake.lastTextTo(222); !strings.Contains(text, "Gaming") || !strings.Contains(text, "150,000") {
		t.Errorf("profile card missing name/starting price: %q", text)
	}
	sbWebhook(t, ws, secret, sbCbUpdate(6, 222, "buyer", "profile:gaming"))
	if fake.lastCallbackDataIn(222, "plan:gaming-30") == "" {
		t.Fatalf("variant missing; last %q", fake.lastTextTo(222))
	}
	sbWebhook(t, ws, secret, sbCbUpdate(7, 222, "buyer", "plan:gaming-30"))
	pay := fake.lastCallbackDataIn(222, "pay:")
	if pay == "" {
		t.Fatalf("summary confirm-and-pay missing; last %q", fake.lastTextTo(222))
	}
	if text := fake.lastTextTo(222); !strings.Contains(text, "Order summary") ||
		!strings.Contains(text, "30 days") || !strings.Contains(text, "50 GB") {
		t.Errorf("summary card incomplete: %q", text)
	}
	sbWebhook(t, ws, secret, sbCbUpdate(8, 222, "buyer", pay))
	if text := fake.lastTextTo(222); !strings.Contains(text, "150,000") ||
		!strings.Contains(text, "<code>6037-0000-0000-0000</code>") ||
		!strings.Contains(text, "Holder") {
		t.Errorf("payment card incomplete: %q", text)
	}
	if fake.copyTextIn(222) != "6037-0000-0000-0000" {
		t.Errorf("copy-card button missing/wrong: %q", fake.copyTextIn(222))
	}
	if fake.lastCallbackDataIn(222, "receipt:send") == "" {
		t.Error("send-receipt button missing")
	}
	photo := `{"update_id":9,"message":{"message_id":9,"from":{"id":222,"username":"buyer","first_name":"Ali"},"chat":{"id":222,"type":"private"},"caption":"paid","photo":[{"file_id":"small"},{"file_id":"receipt-photo"}]}}`
	sbWebhook(t, ws, secret, photo)
	if text := fake.lastTextTo(222); !strings.Contains(text, "Order registered") {
		t.Errorf("waiting card missing: %q", text)
	}
	sbAssertBuyerClean(t, fake.allTextsTo(222))

	// Order is pending: admin notified with approve button + receipt photo,
	// and no subscription exists yet.
	approve := fake.callbackDataIn(111, "order:approve:")
	if approve == "" {
		t.Fatal("admin approve button missing")
	}
	receiptBtn := fake.callbackDataIn(111, "order:receipt:")
	if receiptBtn == "" {
		t.Fatal("admin view-receipt button missing")
	}
	sbWebhook(t, ws, secret, sbCbUpdate(95, 111, "admin", receiptBtn))
	if len(fake.find("sendPhoto", "")) == 0 {
		t.Error("receipt photo not shown to admin")
	}
	sbAssertBuyerClean(t, fake.allTextsTo(111))
	if clients, _ := ws.clients.ListClients(); len(clients) != 0 {
		t.Fatalf("subscription created before approval: %d clients", len(clients))
	}

	// Admin approval creates exactly one subscription and sends the link.
	sbWebhook(t, ws, secret, sbCbUpdate(10, 111, "admin", approve))
	clients, _ := ws.clients.ListClients()
	if len(clients) != 1 {
		t.Fatalf("clients after approval = %d, want 1; admin last=%q state=%+v", len(clients), fake.lastTextTo(111), ws.loadSalesBotState().Orders)
	}
	if clients[0].ProfilePlan != "gaming" {
		t.Errorf("client profile = %q", clients[0].ProfilePlan)
	}
	if text := fake.lastTextTo(222); !strings.Contains(text, "/sub/") ||
		!strings.Contains(text, "<code>") || !strings.Contains(text, "DNS") {
		t.Errorf("buyer delivery card incomplete: %q", text)
	}
	if copyLink := fake.copyTextIn(222); !strings.Contains(copyLink, "/sub/") {
		t.Errorf("copy-link button missing/wrong: %q", copyLink)
	}
	sbAssertBuyerClean(t, fake.allTextsTo(222))
	expiry := clients[0].ExpiresAt

	// Approving again (and a redelivered update) creates/extends nothing.
	sbWebhook(t, ws, secret, sbCbUpdate(11, 111, "admin", approve))
	sbWebhook(t, ws, secret, sbCbUpdate(10, 111, "admin", approve))
	clients, _ = ws.clients.ListClients()
	if len(clients) != 1 || !clients[0].ExpiresAt.Equal(expiry) {
		t.Errorf("double approval changed clients: %d expiry %v -> %v", len(clients), expiry, clients[0].ExpiresAt)
	}
}

// The bot answers buyers immediately; there is no activation gate in
// front of it, and its copy never mentions one.
func TestSalesBotAnswersWithoutActivation(t *testing.T) {
	ws, _, _, cleanup := panelWeb(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.rmd.ir"
	fake := newFakeTelegram(t, ws)
	ws.saveSalesBot(salesBotSettings{
		Enabled: true, Token: sbTestToken1, AdminID: "111",
		WebhookSecret: "test-secret", WebhookConnected: true,
	})
	if w := sbWebhook(t, ws, "test-secret", sbMsgUpdate(1, 222, "buyer", "/start")); w.Code != http.StatusOK {
		t.Fatalf("webhook = %d", w.Code)
	}
	text := fake.lastTextTo(222)
	if text == "" || text == salesBotUnavailable {
		t.Errorf("buyer reply = %q, want the rules/menu flow", text)
	}
	for _, leak := range []string{"retired-model"} {
		if strings.Contains(strings.ToLower(text), leak) {
			t.Errorf("buyer reply leaks %q", leak)
		}
	}
}

// Expiry reminders go out once per 7/3/1-day bucket from the internal
// scheduler pass, with a copy to the alert chat.
func TestSalesBotExpiryReminders(t *testing.T) {
	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	fake.reset()
	st := ws.loadSalesBotState()
	st.Users["222"] = &salesBotUser{ID: 222, Lang: "fa", RulesAcceptedAt: 1, RulesVersion: "x"}
	st.Subscriptions["client-1"] = &salesBotSubscription{
		TelegramUserID: 222, PanelClientID: "client-1", Profile: "gaming",
		ExpiresAt: time.Now().Add(2 * 24 * time.Hour).Unix(), CreatedAt: time.Now().Unix(),
	}
	ws.saveSalesBotState(st)

	bot := ws.loadSalesBot()
	if sent := ws.sendSalesBotReminders(context.Background(), bot); sent != 1 {
		t.Fatalf("reminders sent = %d, want 1", sent)
	}
	if text := fake.lastTextTo(222); !strings.Contains(text, "منقضی") {
		t.Errorf("reminder text = %q", text)
	}
	// Renewal copy defaults to the manager (111), not the alert
	// override (999): destinations are separate advanced overrides.
	if len(fake.sentTo(111)) == 0 {
		t.Error("manager did not receive the reminder copy")
	}
	if sent := ws.sendSalesBotReminders(context.Background(), bot); sent != 0 {
		t.Errorf("reminder resent in same bucket: %d", sent)
	}
}

// A Telegram failure during save keeps the settings (plans/token) and
// reports a friendly last_error/status instead of failing the save.
func TestSalesBotTelegramFailureKeepsSettings(t *testing.T) {
	ws, h, tok, cleanup := panelWeb(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.rmd.ir"
	ws.settings.WebPort = 443
	fake := newFakeTelegram(t, ws)
	fake.fail = map[string]bool{"setWebhook": true}

	body := sbSaveBot(t, h, tok, fmt.Sprintf(`{"enabled":true,"token":%q,"admin_id":"111",
		"plans":[{"id":"gaming-30","name":"Gaming 30","profile_plan":"gaming","days":30,
			"traffic_gb":50,"price":150000,"enabled":true}]}`, sbTestToken1))
	if body["has_token"] != true || body["webhook_connected"] != false || body["status"] != salesBotStatusError {
		t.Errorf("failed-connect view = %v", body)
	}
	if lastErr, _ := body["last_error"].(string); !strings.Contains(lastErr, "webhook") {
		t.Errorf("last_error = %q", lastErr)
	}
	if plans, _ := body["plans"].([]any); len(plans) != 1 {
		t.Errorf("plans lost on telegram failure: %v", body["plans"])
	}
	// Once Telegram recovers, the connection test repairs the webhook.
	fake.fail = nil
	w := postJSON(t, h, "/api/settings/bot/test", `{}`, tok)
	if w.Code != http.StatusOK || ws.loadSalesBot().WebhookConnected != true {
		t.Errorf("repair test = %d %s", w.Code, w.Body.String())
	}
}

// Renewal through the bot extends once; a second approval does not extend
// again, and bot state (rules acceptance) survives a settings save.
func TestSalesBotRenewalAndStatePreservation(t *testing.T) {
	ws, h, tok, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	secret := ws.loadSalesBot().WebhookSecret

	// Seed an accepted buyer with a linked subscription expiring in 5 days.
	client, err := ws.clients.ProvisionClient(service.CreateClientRequest{
		Name: "Seed", Days: 5, ProfilePlan: "gaming",
	})
	if err != nil {
		t.Fatal(err)
	}
	st := ws.loadSalesBotState()
	st.Users["222"] = &salesBotUser{ID: 222, Lang: "en", RulesAcceptedAt: 1}
	rt := ws.newSalesBotRuntime(context.Background(), ws.loadSalesBot())
	st.Users["222"].RulesVersion = rt.rulesVersion()
	st.Subscriptions[client.ID] = &salesBotSubscription{
		TelegramUserID: 222, PanelClientID: client.ID, Profile: "combined",
		ExpiresAt: client.ExpiresAt.Unix(), CreatedAt: time.Now().Unix(),
	}
	ws.saveSalesBotState(st)
	fake.reset()

	// My subscriptions card carries status/expiry/days-left/usage and
	// the renew button; renewal is profile -> variant -> summary ->
	// card payment -> receipt, with no personal-info step.
	sbWebhook(t, ws, secret, sbCbUpdate(1, 222, "buyer", "menu:subs"))
	if text := fake.lastTextTo(222); !strings.Contains(text, "My subscriptions") ||
		!strings.Contains(text, "day(s) left") || !strings.Contains(text, "Used") {
		t.Errorf("subscription card incomplete: %q", text)
	}
	renewSub := fake.lastCallbackDataIn(222, "renewsub:")
	if renewSub == "" {
		t.Fatal("renew subscription button missing")
	}
	sbWebhook(t, ws, secret, sbCbUpdate(2, 222, "buyer", renewSub))
	sbWebhook(t, ws, secret, sbCbUpdate(3, 222, "buyer", "rprofile:gaming"))
	sbWebhook(t, ws, secret, sbCbUpdate(4, 222, "buyer", "renewplan:gaming-30"))
	pay := fake.lastCallbackDataIn(222, "pay:")
	if pay == "" {
		t.Fatalf("renewal summary missing; last %q", fake.lastTextTo(222))
	}
	sbWebhook(t, ws, secret, sbCbUpdate(5, 222, "buyer", pay))
	sbWebhook(t, ws, secret, sbMsgUpdate(6, 222, "buyer", "receipt text"))
	sbAssertBuyerClean(t, fake.allTextsTo(222))
	approve := fake.lastCallbackDataIn(111, "order:approve:")
	if approve == "" {
		t.Fatal("renewal approve button missing")
	}
	before := client.ExpiresAt
	sbWebhook(t, ws, secret, sbCbUpdate(7, 111, "admin", approve))
	after, err := ws.clients.GetClient(client.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := before.Add(30 * 24 * time.Hour)
	if after.ExpiresAt.Sub(want) > time.Minute || want.Sub(after.ExpiresAt) > time.Minute {
		t.Errorf("renewed expiry = %v, want ~%v", after.ExpiresAt, want)
	}
	sbWebhook(t, ws, secret, sbCbUpdate(8, 111, "admin", approve))
	again, _ := ws.clients.GetClient(client.ID)
	if !again.ExpiresAt.Equal(after.ExpiresAt) {
		t.Errorf("double renewal approval extended again: %v -> %v", after.ExpiresAt, again.ExpiresAt)
	}
	if clients, _ := ws.clients.ListClients(); len(clients) != 1 {
		t.Errorf("renewal created extra clients: %d", len(clients))
	}

	// A settings save must not wipe bot state: the buyer stays accepted.
	sbSaveBot(t, h, tok, `{"enabled":true,"token":"","admin_id":"111"}`)
	fake.reset()
	sbWebhook(t, ws, secret, sbMsgUpdate(9, 222, "buyer", "/start"))
	if fake.callbackDataIn(222, "menu:buy") == "" {
		t.Error("rules acceptance lost after settings save")
	}
}

// Admin commands, support + /reply, trial and linking an existing
// subscription all work through webhook updates.
func TestSalesBotAdminCommandsSupportTrialLink(t *testing.T) {
	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	bot := ws.loadSalesBot()
	bot.TrialEnabled = true
	bot.TrialDays = 1
	bot.TrialQuotaGB = 1
	bot.TrialProfile = "combined"
	ws.saveSalesBot(bot)
	secret := bot.WebhookSecret
	fake.reset()
	id := int64(0)
	next := func() int64 { id++; return id }

	// Admin accepts rules, then manages price/card/alert and broadcasts.
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), 111, "admin", "/start"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 111, "admin", "rules:accept"))
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), 222, "buyer", "/start"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 222, "buyer", "rules:accept"))

	sbWebhook(t, ws, secret, sbMsgUpdate(next(), 111, "admin", "/setprice gaming-30 200000"))
	if got := ws.loadSalesBot().Plans[0].Price; got != 200000 {
		t.Errorf("setprice not synced to panel settings: %d", got)
	}
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), 111, "admin", "/setcard 6037-1111-1111-1111 New Holder"))
	if got := ws.loadSalesBot(); got.CardNumber != "6037-1111-1111-1111" || got.CardHolder != "New Holder" {
		t.Errorf("setcard not synced: %+v", got)
	}
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), 111, "admin", "/setalert"))
	if got := ws.loadSalesBot().AdminID; got != "111" {
		t.Errorf("setalert did not register manager chat: %q", got)
	}
	fake.reset()
	// Even the hidden /broadcast shortcut previews and asks first.
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), 111, "admin", "/broadcast hello buyers"))
	if strings.Contains(fake.lastTextTo(222), "hello buyers") {
		t.Error("broadcast sent before confirmation")
	}
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 111, "admin", "adm:broadcast:send"))
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(fake.allTextsTo(222), "hello buyers"); {
		if time.Now().After(deadline) {
			t.Error("broadcast did not reach accepted buyer")
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Support request + admin /reply shortcut; the notice itself
	// carries a reply button, not a command to memorize.
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 222, "buyer", "menu:support"))
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), 222, "buyer", "my link does not open"))
	if fake.callbackDataIn(111, "adm:reply:") == "" ||
		strings.Contains(fake.lastTextTo(111), "/reply") {
		t.Errorf("admin support notice missing reply button: %q", fake.lastTextTo(111))
	}
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), 111, "admin", "/reply 1 try again please"))
	if !strings.Contains(fake.lastTextTo(222), "try again please") {
		t.Error("support reply not delivered")
	}

	// Free trial once, then refused. No name/phone is asked.
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 222, "buyer", "menu:trial"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 222, "buyer", fake.lastCallbackDataIn(222, "trial:start:")))
	clients, _ := ws.clients.ListClients()
	if len(clients) != 1 {
		t.Fatalf("trial clients = %d, want 1", len(clients))
	}
	trial := clients[0]
	// Legacy combined trial_profile delivers a gaming subscriber.
	if trial.ProfilePlan != "gaming" {
		t.Errorf("trial profile = %q, want gaming", trial.ProfilePlan)
	}
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 222, "buyer", "menu:trial"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 222, "buyer", fake.lastCallbackDataIn(222, "trial:start:")))
	if clients, _ := ws.clients.ListClients(); len(clients) != 1 {
		t.Errorf("second trial created a client: %d", len(clients))
	}

	// Another user cannot steal a subscription already linked to buyer.
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), 333, "other", "/start"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 333, "other", "rules:accept"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 333, "other", "menu:link"))
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), 333, "other", trial.ID+" "+trial.Token))
	if !strings.Contains(fake.lastTextTo(333), "already linked") {
		t.Errorf("link ownership not enforced: %q", fake.lastTextTo(333))
	}
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), 222, "buyer", "/mysubs"))
	if !strings.Contains(fake.lastTextTo(222), "/sub/") {
		t.Errorf("owner subscription status missing link: %q", fake.lastTextTo(222))
	}
}

// A distinct subscription domain on its own port carries the webhook URL,
// and the subscriber listener surface answers it secret-gated.
func TestSalesBotWebhookOnSubscriptionDomain(t *testing.T) {
	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	ws.SetSubscriptionSettings(&database.SubscriptionSettings{
		Enabled: true, Domain: "sub.rmd.ir", Port: 8443, URIPath: "/sub",
	})
	url, err := ws.salesBotWebhookURL()
	if err != nil {
		t.Fatal(err)
	}
	if url != "https://sub.rmd.ir:8443"+salesBotWebhookPath {
		t.Errorf("webhook url = %q", url)
	}
	secret := ws.loadSalesBot().WebhookSecret
	fake.reset()
	req := httptest.NewRequest(http.MethodPost, salesBotWebhookPath, strings.NewReader(sbMsgUpdate(1, 222, "buyer", "/start")))
	req.Host = "sub.rmd.ir:8443"
	req.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
	w := httptest.NewRecorder()
	ws.subscriberSurface().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("subscriber-surface webhook = %d", w.Code)
	}
	if len(fake.sentTo(222)) == 0 {
		t.Error("no reply via subscriber-surface webhook")
	}
}

// Persian flow: profile/variant cards, back, edit, cancel, stale
// callback, payment screen contents, admin reject. The whole flow
// asks for no name/phone and shows no payment-method choice.
func TestSalesBotModernPersianFlow(t *testing.T) {
	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	secret := ws.loadSalesBot().WebhookSecret
	fake.reset()
	id := int64(100)
	next := func() int64 { id++; return id }
	buyer := int64(555)

	sbWebhook(t, ws, secret, sbMsgUpdate(next(), buyer, "buyerfa", "/start"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "lang:fa"))
	if text := fake.lastTextTo(float64(buyer)); !strings.Contains(text, "قوانین استفاده") {
		t.Fatalf("fa rules missing: %q", text)
	}
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "rules:accept"))
	for _, want := range []string{"menu:buy", "menu:subs", "menu:support", "lang:en"} {
		if fake.callbackDataIn(float64(buyer), want) == "" {
			t.Errorf("main menu missing %s", want)
		}
	}
	// Trial is off in this setup: no trial button, no renew/orders/link
	// clutter on the main menu.
	for _, absent := range []string{"menu:trial", "menu:renew", "menu:orders", "menu:link"} {
		if fake.lastCallbackDataIn(float64(buyer), absent) != "" {
			t.Errorf("main menu should not carry %s", absent)
		}
	}

	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "menu:buy"))
	if text := fake.lastTextTo(float64(buyer)); !strings.Contains(text, "خرید اشتراک") ||
		!strings.Contains(text, "گیمینگ") || !strings.Contains(text, "از 150,000 تومان") {
		t.Errorf("fa profile card incomplete: %q", text)
	}
	// Gaming-only: only the gaming profile is sellable.
	if fake.lastCallbackDataIn(float64(buyer), "profile:gaming") == "" ||
		fake.lastCallbackDataIn(float64(buyer), "profile:social") != "" ||
		fake.lastCallbackDataIn(float64(buyer), "profile:combined") != "" {
		t.Error("profile cards are not gaming-only")
	}
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "profile:gaming"))
	if text := fake.lastTextTo(float64(buyer)); !strings.Contains(text, "انتخاب شما") ||
		!strings.Contains(text, "30 روز") || !strings.Contains(text, "50 GB") {
		t.Errorf("fa variant card incomplete: %q", text)
	}
	// Back to profiles, forward again, summary, edit back, summary,
	// payment, send-receipt prompt, cancel.
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "menu:buy"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "profile:gaming"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "plan:gaming-30"))
	if text := fake.lastTextTo(float64(buyer)); !strings.Contains(text, "خلاصه سفارش") {
		t.Fatalf("fa summary missing: %q", text)
	}
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "editorder"))
	if fake.lastCallbackDataIn(float64(buyer), "profile:gaming") == "" {
		t.Error("edit did not return to profile selection")
	}
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "profile:gaming"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "plan:gaming-30"))
	pay := fake.lastCallbackDataIn(float64(buyer), "pay:")
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", pay))
	payText := fake.lastTextTo(float64(buyer))
	for _, want := range []string{"پرداخت کارت‌به‌کارت", "مبلغ قابل پرداخت", "150,000 تومان",
		"<code>6037-0000-0000-0000</code>", "Holder"} {
		if !strings.Contains(payText, want) {
			t.Errorf("payment screen missing %q: %q", want, payText)
		}
	}
	if fake.copyTextIn(float64(buyer)) != "6037-0000-0000-0000" {
		t.Error("fa copy-card button missing")
	}
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "receipt:send"))
	if text := fake.lastTextTo(float64(buyer)); !strings.Contains(text, "رسید پرداخت را بفرستید") {
		t.Errorf("receipt prompt missing: %q", text)
	}
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "cancel"))
	if text := fake.lastTextTo(float64(buyer)); !strings.Contains(text, "لغو شد") {
		t.Errorf("cancel card missing: %q", text)
	}
	if clients, _ := ws.clients.ListClients(); len(clients) != 0 {
		t.Errorf("cancelled flow created clients: %d", len(clients))
	}

	// Stale/legacy callbacks never act; they land on the main menu.
	for _, stale := range []string{"info:skip", "receipt:skip", "bogus:1"} {
		sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", stale))
		if fake.lastCallbackDataIn(float64(buyer), "menu:buy") == "" {
			t.Errorf("stale callback %q did not show main menu", stale)
		}
	}
	sbAssertBuyerClean(t, fake.allTextsTo(float64(buyer)))

	// Full card-to-card purchase, then admin reject: buyer gets the
	// short rejected card with support/main buttons, nothing created.
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "menu:buy"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "profile:gaming"))
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", "plan:gaming-30"))
	pay = fake.lastCallbackDataIn(float64(buyer), "pay:")
	sbWebhook(t, ws, secret, sbCbUpdate(next(), buyer, "buyerfa", pay))
	sbWebhook(t, ws, secret, sbMsgUpdate(next(), buyer, "buyerfa", "رسید پرداخت"))
	reject := fake.lastCallbackDataIn(111, "order:reject:")
	if reject == "" {
		t.Fatal("admin reject button missing")
	}
	adminCard := fake.lastTextTo(111)
	for _, want := range []string{"سفارش جدید اشتراک", "@buyerfa", "گیمینگ", "150,000 تومان", "رسید"} {
		if !strings.Contains(adminCard, want) {
			t.Errorf("admin order card missing %q: %q", want, adminCard)
		}
	}
	sbAssertBuyerClean(t, adminCard)
	// Reject first opens the ready-made reason picker.
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 111, "admin", reject))
	pick := fake.lastCallbackDataIn(111, "ord:rj:")
	if pick == "" {
		t.Fatal("reject reason picker missing")
	}
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 111, "admin", pick))
	if text := fake.lastTextTo(float64(buyer)); !strings.Contains(text, "سفارش تأیید نشد") {
		t.Errorf("rejected card missing: %q", text)
	}
	if clients, _ := ws.clients.ListClients(); len(clients) != 0 {
		t.Errorf("rejected order created clients: %d", len(clients))
	}
	// Rejecting again is a no-op.
	sbWebhook(t, ws, secret, sbCbUpdate(next(), 111, "admin", reject))
	sbAssertBuyerClean(t, fake.allTextsTo(float64(buyer)))
}

// Card-to-card is the only payment method: legacy mode/provider/
// instruction settings and historical name/phone order data are
// ignored on load, never displayed, and dropped on the next save.
func TestSalesBotCardToCardOnlyAndMigration(t *testing.T) {
	ws, h, tok, fake, cleanup := sbSetupBot(t)
	defer cleanup()

	// A save carrying legacy payment keys succeeds but stores/returns
	// none of them.
	body := sbSaveBot(t, h, tok, `{"enabled":true,"token":"","admin_id":"111",
		"config":{"brand_name":"Shop","payment_mode":"manual_approval",
			"payment_provider":"some_gateway","payment_instructions_fa":"x",
			"card_number":"6037-0000-0000-0000","card_holder":"Holder"}}`)
	cfg, _ := body["config"].(map[string]any)
	for _, key := range []string{"payment_mode", "payment_provider",
		"payment_instructions_fa", "payment_instructions_en"} {
		if _, present := cfg[key]; present {
			t.Errorf("settings view still exposes %s: %v", key, cfg)
		}
	}
	raw, ok, err := ws.db.GetSettingRaw(salesBotSettingKey)
	if err != nil || !ok {
		t.Fatalf("raw settings: ok=%v err=%v", ok, err)
	}
	for _, key := range []string{"payment_mode", "payment_provider", "payment_instructions"} {
		if strings.Contains(string(raw), key) {
			t.Errorf("stored settings still carry %s", key)
		}
	}

	// Historical state with customer/phone/payment_mode loads, is
	// never displayed, and is dropped when the state is saved again.
	legacy := map[string]any{
		"users": map[string]any{"222": map[string]any{
			"id": 222, "lang": "fa",
			"session_state": "awaiting_receipt",
			"session": map[string]any{"kind": "new", "plan_id": "gaming-30",
				"customer": "Old Name", "phone": "09120000000"},
		}},
		"orders": map[string]any{"old1": map[string]any{
			"id": "old1", "kind": "new", "telegram_user_id": 222,
			"customer": "Old Name", "phone": "09120000000",
			"plan_id": "gaming-30", "profile": "combined", "price": 1,
			"days": 30, "quota_gb": 50, "payment_mode": "manual_approval",
			"status": "pending", "created_at": 1, "updated_at": 1,
		}},
		"trial_claims": map[string]any{"222": map[string]any{
			"telegram_user_id": 222, "phone": "09120000000", "created_at": 1,
		}},
	}
	if err := ws.db.SetSetting(salesBotStateSettingKey, legacy); err != nil {
		t.Fatal(err)
	}
	st := ws.loadSalesBotState()
	ws.saveSalesBotState(st)
	rawState, ok, err := ws.db.GetSettingRaw(salesBotStateSettingKey)
	if err != nil || !ok {
		t.Fatalf("raw state: ok=%v err=%v", ok, err)
	}
	for _, gone := range []string{"Old Name", "09120000000", "customer", "phone", "payment_mode"} {
		if strings.Contains(string(rawState), gone) {
			t.Errorf("migrated state still carries %q: %s", gone, rawState)
		}
	}
	// The historical pending order card shows no personal data.
	fake.reset()
	rt := ws.newSalesBotRuntime(context.Background(), ws.loadSalesBot())
	rt.notifyAdminOrder(st.Orders["old1"])
	sbAssertBuyerClean(t, fake.allTextsTo(111))
	if strings.Contains(fake.allTextsTo(111), "Old Name") {
		t.Error("admin card displays historical personal data")
	}
}

// Buyer-copy scrubber, fa/en key parity, and the gaming profile card
// + delivery card rendered directly (legacy plans render as gaming).
func TestSalesBotScrubParityAndCards(t *testing.T) {
	for key := range salesBotText["en"] {
		if _, ok := salesBotText["fa"][key]; !ok {
			t.Errorf("fa text missing key %q", key)
		}
	}
	for key := range salesBotText["fa"] {
		if _, ok := salesBotText["en"][key]; !ok {
			t.Errorf("en text missing key %q", key)
		}
	}
	dirty := "پنل مستر panel.example.com master panel سرور مرکزی central server"
	sbAssertBuyerClean(t, sbScrubBuyerText(dirty))

	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	// Legacy social/combined plans in-memory must render as gaming only.
	rt := ws.newSalesBotRuntime(context.Background(), ws.loadSalesBot())
	rt.cfg.Plans = []service.SalesPlan{
		{ID: "g30", Name: "G30", ProfilePlan: "gaming", Days: 30, TrafficGB: 50, Price: 100000, Enabled: true},
		{ID: "g90", Name: "G90", ProfilePlan: "gaming", Days: 90, TrafficGB: 0, Price: 250000, Enabled: true},
		{ID: "s30", Name: "S30", ProfilePlan: "social", Days: 30, TrafficGB: 30, Price: 80000, Enabled: true},
		{ID: "c30", Name: "C30", ProfilePlan: "combined", Days: 30, TrafficGB: 50, Price: 150000, Enabled: true},
		{ID: "off", Name: "Off", ProfilePlan: "gaming", Days: 1, Price: 1, Enabled: false},
	}
	fake.reset()
	rt.showProfiles(222, "fa", "buy")
	text := fake.lastTextTo(222)
	if !strings.Contains(text, "🎮") || strings.Contains(text, "✨") || strings.Contains(text, "💬") {
		t.Errorf("profile cards not gaming-only: %q", text)
	}
	if fake.lastCallbackDataIn(222, "profile:gaming") == "" ||
		fake.lastCallbackDataIn(222, "profile:social") != "" ||
		fake.lastCallbackDataIn(222, "profile:combined") != "" {
		t.Error("profile callbacks not gaming-only")
	}
	sbAssertBuyerClean(t, fake.allTextsTo(222))

	// Delivery card shape (fa): congrats, plan/duration/volume,
	// expiry, copyable link + DNS, copy/guide/support buttons.
	client, err := ws.clients.ProvisionClient(service.CreateClientRequest{
		Name: "Seed", Days: 30, TrafficLimitGB: 50, ProfilePlan: "gaming",
	})
	if err != nil {
		t.Fatal(err)
	}
	sub := &salesBotSubscription{TelegramUserID: 222, PanelClientID: client.ID,
		Profile: "combined", ExpiresAt: client.ExpiresAt.Unix()}
	fake.reset()
	if err := rt.sendDelivery(222, "fa", "sub_ready", "combined", 0, 30, 50, sub, client); err != nil {
		t.Fatal(err)
	}
	text = fake.lastTextTo(222)
	for _, want := range []string{"اشتراک شما آماده است", "گیمینگ", "30 روز", "50 GB",
		"انقضا", "لینک اشتراک", "<code>", "/sub/", "DNS", "ثبت کنید"} {
		if !strings.Contains(text, want) {
			t.Errorf("delivery card missing %q: %q", want, text)
		}
	}
	if !strings.Contains(fake.copyTextIn(222), "/sub/") {
		t.Error("delivery copy-link button missing")
	}
	guideURL := false
	for _, btn := range fake.buttonsIn(222) {
		if url, _ := btn["url"].(string); strings.Contains(url, "/sub/") {
			guideURL = true
		}
	}
	if !guideURL {
		t.Error("delivery guide/register-IP URL button missing")
	}
	sbAssertBuyerClean(t, fake.allTextsTo(222))
}
