package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Round 30 (1): the public portal/subscription JSON carries the
// explicit whitelist DTO (portal_dto.go), never the stored record.
// Internal fields planted as sentinels must not appear as keys or
// values in the read API or the register API; the authenticated
// owner fetch still gets the register secret (copy-card) and
// nothing else internal.
func TestRound30PortalDTOWhitelist(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()

	client, err := ws.clients.CreateClient("DTO Probe", 30, "10.0.0.7")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	stored, err := ws.db.GetClientRaw(client.ID)
	if err != nil || stored == nil {
		t.Fatalf("GetClientRaw: %v", err)
	}
	stored.UUID = "uuid-sentinel-r30"
	stored.Note = "note-sentinel-r30"
	stored.RegisterSecret = "secret-sentinel-r30"
	stored.OwnerResellerID = "owner-sentinel-r30"
	stored.NodeID = "node-sentinel-r30"
	stored.CustomPolicies = []string{"enable_sentinelgame-r30"}
	stored.LastBulkRenewKey = "bulk-sentinel-r30"
	stored.AllowedIPs = append(stored.AllowedIPs, "203.0.113.201")
	if err := ws.db.SaveClient(*stored); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	ws.clients.Reload()

	sentinels := []string{
		"uuid-sentinel-r30", "note-sentinel-r30", "secret-sentinel-r30",
		"owner-sentinel-r30", "node-sentinel-r30", "enable_sentinelgame-r30",
		"bulk-sentinel-r30", "203.0.113.201",
	}
	allowedKeys := map[string]bool{
		"id": true, "name": true, "enabled": true, "service_suspended": true,
		"expires_at": true, "traffic_limit_gb": true, "traffic_used_bytes": true,
		"traffic_reset_cycle": true, "next_traffic_reset": true,
		"quota_exceeded": true, "profile_plan": true, "max_clients": true,
		"register_secret": true, // owner fetch only; checked separately below
	}
	checkClient := func(label, body string, wantSecret bool) {
		t.Helper()
		var decoded map[string]any
		if err := json.Unmarshal([]byte(body), &decoded); err != nil {
			t.Fatalf("%s: decode: %v (%s)", label, err, body)
		}
		nested, _ := decoded["client"].(map[string]any)
		if nested == nil {
			t.Fatalf("%s: no client object in %s", label, body)
		}
		for k := range nested {
			if !allowedKeys[k] {
				t.Errorf("%s: client.%s is outside the DTO whitelist", label, k)
			}
		}
		for _, k := range []string{"id", "name", "enabled", "expires_at",
			"traffic_used_bytes", "traffic_limit_gb", "quota_exceeded"} {
			if _, ok := nested[k]; !ok {
				t.Errorf("%s: display field client.%s missing", label, k)
			}
		}
		if wantSecret {
			if nested["register_secret"] != "secret-sentinel-r30" {
				t.Errorf("%s: owner fetch lost client.register_secret: %v", label, nested["register_secret"])
			}
		} else if _, ok := nested["register_secret"]; ok {
			t.Errorf("%s: public response carries client.register_secret key", label)
		}
		for _, s := range sentinels {
			if s == "secret-sentinel-r30" && wantSecret {
				continue
			}
			if strings.Contains(body, s) {
				t.Errorf("%s: internal sentinel %q leaked in response", label, s)
			}
		}
	}

	// Public read: anyone holding the portal link.
	req := httptest.NewRequest(http.MethodGet, "/api/sub/"+client.Token, nil)
	req.RemoteAddr = "198.51.100.60:12345"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("public /api/sub = %d (%s)", w.Code, w.Body.String())
	}
	checkClient("public read", w.Body.String(), false)

	// Public register write: same DTO back.
	req = httptest.NewRequest(http.MethodPost, "/ip/"+client.Token,
		strings.NewReader(`{"secret":"secret-sentinel-r30","ip":"198.51.100.77"}`))
	req.RemoteAddr = "198.51.100.60:12345"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("public /ip register = %d (%s)", w.Code, w.Body.String())
	}
	checkClient("public register", w.Body.String(), false)

	// Authenticated owner fetch: secret yes, internals still no.
	req = httptest.NewRequest(http.MethodGet, "/api/sub/"+client.Token, nil)
	req.RemoteAddr = "198.51.100.60:12345"
	req.Header.Set("Authorization", "Bearer "+bearerFor(t, h))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("owner /api/sub = %d (%s)", w.Code, w.Body.String())
	}
	checkClient("owner read", w.Body.String(), true)
}

// r30ResellerBot stands up a reseller with a connected bot against a
// fake Telegram and an HTTPS origin, ready for token-rotation saves.
func r30ResellerBot(t *testing.T) (*WebServer, *fakeTelegram, string, func()) {
	t.Helper()
	ws, _, cleanup := setupTestWebServer(t)
	ws.tlsSettings.Domain = "panel.rmd.ir"
	ws.settings.WebPort = 443
	fake := newFakeTelegram(t, ws)
	r := mtCreateReseller(t, ws, "r30shop", "own", "manual", 10)
	r.BotToken = sbTestToken1
	r.BotEnabled = true
	r.BotUsername = "old_r30_bot"
	r.BotWebhookSecret = "old-webhook-secret-r30"
	r.BotWebhookConnected = true
	r.BotWebhookURL = "https://panel.rmd.ir" + salesBotWebhookPath + "/" + r.ID
	if err := ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	fake.reset()
	return ws, fake, r.ID, cleanup
}

func r30SettingsSave(t *testing.T, ws *WebServer, resellerID, body string) *httptest.ResponseRecorder {
	t.Helper()
	r, err := ws.db.GetReseller(resellerID)
	if err != nil || r == nil {
		t.Fatalf("GetReseller: %v", err)
	}
	req := httptest.NewRequest(http.MethodPut, "/reseller/settings", strings.NewReader(body))
	rec := httptest.NewRecorder()
	ws.handleResellerSettings(rec, req, r)
	return rec
}

func r30Webhook(t *testing.T, ws *WebServer, resellerID, secret string, updateID int) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, salesBotWebhookPath+"/"+resellerID,
		strings.NewReader(fmt.Sprintf(`{"update_id":%d}`, updateID)))
	req.RemoteAddr = "198.51.100.61:12345"
	if secret != "" {
		req.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
	}
	rec := httptest.NewRecorder()
	ws.handleResellerSalesBotWebhook(rec, req)
	return rec.Code
}

// Round 30 (2): rotating the reseller bot token reauths everything —
// the old bot's webhook is deleted at Telegram, the stored webhook
// secret rotates in the same save (old secret 403s at once), and the
// new bot is connected with a fresh secret.
func TestRound30ResellerBotTokenRotationReauth(t *testing.T) {
	ws, fake, resellerID, cleanup := r30ResellerBot(t)
	defer cleanup()

	rec := r30SettingsSave(t, ws, resellerID,
		fmt.Sprintf(`{"bot_token":%q,"bot_enabled":true}`, sbTestToken2))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotation save = %d (%s)", rec.Code, rec.Body.String())
	}
	if got := fake.find("deleteWebhook", sbTestToken1); len(got) != 1 {
		t.Errorf("deleteWebhook(old token) calls = %d, want 1", len(got))
	}
	setHooks := fake.find("setWebhook", sbTestToken2)
	if len(setHooks) != 1 {
		t.Fatalf("setWebhook(new token) calls = %d, want 1", len(setHooks))
	}
	newSecret, _ := setHooks[0].payload["secret_token"].(string)
	if newSecret == "" || newSecret == "old-webhook-secret-r30" {
		t.Fatalf("setWebhook secret = %q, want a fresh secret", newSecret)
	}
	fresh, err := ws.db.GetReseller(resellerID)
	if err != nil || fresh == nil {
		t.Fatalf("GetReseller: %v", err)
	}
	if fresh.BotToken != sbTestToken2 || fresh.BotWebhookSecret != newSecret ||
		!fresh.BotWebhookConnected {
		t.Fatalf("stored bot after rotation = token-set:%v secret-match:%v connected:%v",
			fresh.BotToken == sbTestToken2, fresh.BotWebhookSecret == newSecret,
			fresh.BotWebhookConnected)
	}
	if code := r30Webhook(t, ws, resellerID, "old-webhook-secret-r30", 9001); code != http.StatusForbidden {
		t.Errorf("old-secret webhook = %d, want 403", code)
	}
	if code := r30Webhook(t, ws, resellerID, newSecret, 9002); code != http.StatusOK {
		t.Errorf("new-secret webhook = %d, want 200", code)
	}
}

// Round 30 (2): a rotation whose Telegram reconnect FAILS still
// kills the old credentials — the secret rotated in the save itself,
// so the old bot cannot keep authenticating against the new scope.
func TestRound30ResellerBotTokenRotationFailedReconnect(t *testing.T) {
	ws, fake, resellerID, cleanup := r30ResellerBot(t)
	defer cleanup()
	fake.fail = map[string]bool{"getMe": true}

	rec := r30SettingsSave(t, ws, resellerID,
		fmt.Sprintf(`{"bot_token":%q,"bot_enabled":true}`, sbTestToken2))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotation save = %d (%s)", rec.Code, rec.Body.String())
	}
	fresh, err := ws.db.GetReseller(resellerID)
	if err != nil || fresh == nil {
		t.Fatalf("GetReseller: %v", err)
	}
	if fresh.BotToken != sbTestToken2 {
		t.Fatal("new token was not stored")
	}
	if fresh.BotWebhookSecret == "old-webhook-secret-r30" || fresh.BotWebhookSecret == "" {
		t.Fatal("webhook secret did not rotate on a failed reconnect; old bot stays authenticated")
	}
	if fresh.BotWebhookConnected {
		t.Error("webhook claims connected after a failed getMe")
	}
	if got := fake.find("deleteWebhook", sbTestToken1); len(got) != 1 {
		t.Errorf("deleteWebhook(old token) calls = %d, want 1", len(got))
	}
	if code := r30Webhook(t, ws, resellerID, "old-webhook-secret-r30", 9011); code != http.StatusForbidden {
		t.Errorf("old-secret webhook after failed rotation = %d, want 403", code)
	}
}

// Round 30 (2): clearing the token deletes the old webhook at
// Telegram and rotates the secret; disabling the bot does the same
// disconnect instead of leaving the webhook registered.
func TestRound30ResellerBotClearAndDisableDisconnect(t *testing.T) {
	ws, fake, resellerID, cleanup := r30ResellerBot(t)
	defer cleanup()

	rec := r30SettingsSave(t, ws, resellerID, `{"clear_bot_token":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear save = %d (%s)", rec.Code, rec.Body.String())
	}
	if got := fake.find("deleteWebhook", sbTestToken1); len(got) != 1 {
		t.Errorf("clear: deleteWebhook(old token) calls = %d, want 1", len(got))
	}
	fresh, _ := ws.db.GetReseller(resellerID)
	if fresh == nil || fresh.BotToken != "" || fresh.BotEnabled ||
		fresh.BotWebhookSecret == "old-webhook-secret-r30" {
		t.Fatalf("after clear: %+v", fresh)
	}
	if code := r30Webhook(t, ws, resellerID, "old-webhook-secret-r30", 9021); code != http.StatusNotFound {
		t.Errorf("webhook after clear = %d, want 404", code)
	}

	// Reconnect a bot, then disable it: the disable save itself
	// must disconnect (webhook deleted, secret rotated).
	fresh.BotToken = sbTestToken1
	fresh.BotEnabled = true
	fresh.BotWebhookSecret = "pre-disable-secret-r30"
	fresh.BotWebhookConnected = true
	if err := ws.db.SaveReseller(*fresh); err != nil {
		t.Fatal(err)
	}
	fake.reset()
	rec = r30SettingsSave(t, ws, resellerID, `{"bot_enabled":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable save = %d (%s)", rec.Code, rec.Body.String())
	}
	if got := fake.find("deleteWebhook", sbTestToken1); len(got) != 1 {
		t.Errorf("disable: deleteWebhook calls = %d, want 1", len(got))
	}
	fresh, _ = ws.db.GetReseller(resellerID)
	if fresh == nil || fresh.BotEnabled ||
		fresh.BotWebhookSecret == "pre-disable-secret-r30" || fresh.BotWebhookConnected {
		t.Fatalf("after disable: enabled=%v secret-rotated=%v connected=%v",
			fresh != nil && fresh.BotEnabled,
			fresh != nil && fresh.BotWebhookSecret != "pre-disable-secret-r30",
			fresh != nil && fresh.BotWebhookConnected)
	}
}

// Round 30 (2): mini-app sessions are bound to the bot token that
// minted them. After rotation the old session and old-bot initData
// are refused; fresh initData from the new bot re-authenticates and
// its session works.
func TestRound30MiniAppSessionReauthOnTokenRotation(t *testing.T) {
	ws, _, resellerID, cleanup := r30ResellerBot(t)
	defer cleanup()

	mini := func(payload map[string]any) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost,
			salesBotWebhookPath+"/"+resellerID+"?app=api", strings.NewReader(string(raw)))
		req.RemoteAddr = "198.51.100.62:12345"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		ws.handleResellerSalesBotWebhook(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	now := time.Now().Unix()
	code, out := mini(map[string]any{
		"action": "me", "init_data": signInitData(t, sbTestToken1, 777, "buyer30", now),
	})
	if code != http.StatusOK || out["ok"] != true {
		t.Fatalf("initial miniapp auth = %d %v", code, out)
	}
	oldSession, _ := out["session_token"].(string)
	if oldSession == "" {
		t.Fatal("no session token issued")
	}
	if code, out := mini(map[string]any{"action": "me", "session_token": oldSession}); code != http.StatusOK || out["ok"] != true {
		t.Fatalf("session reuse before rotation = %d %v", code, out)
	}

	rec := r30SettingsSave(t, ws, resellerID,
		fmt.Sprintf(`{"bot_token":%q,"bot_enabled":true}`, sbTestToken2))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotation save = %d (%s)", rec.Code, rec.Body.String())
	}

	if code, _ := mini(map[string]any{"action": "me", "session_token": oldSession}); code != http.StatusForbidden {
		t.Errorf("old session after rotation = %d, want 403", code)
	}
	// Fresh initData, but signed by the OLD bot token.
	if code, _ := mini(map[string]any{
		"action": "me", "init_data": signInitData(t, sbTestToken1, 777, "buyer30old", now),
	}); code != http.StatusForbidden {
		t.Errorf("old-bot initData after rotation = %d, want 403", code)
	}
	// Fresh initData from the NEW bot re-authenticates.
	code, out = mini(map[string]any{
		"action": "me", "init_data": signInitData(t, sbTestToken2, 777, "buyer30new", now),
	})
	if code != http.StatusOK || out["ok"] != true {
		t.Fatalf("new-bot initData = %d %v", code, out)
	}
	newSession, _ := out["session_token"].(string)
	if newSession == "" || newSession == oldSession {
		t.Fatal("new session not issued after reauth")
	}
	if code, out := mini(map[string]any{"action": "me", "session_token": newSession}); code != http.StatusOK || out["ok"] != true {
		t.Fatalf("new session reuse = %d %v", code, out)
	}
}

// Round 30 audit (3): the mini-app state scrubbed nothing --
// brand, plan labels, rules, card holder and ticket text went
// to the buyer raw while the bot send path scrubbed them.
// Every buyer-facing text in miniAppState is scrubbed now
// (identifiers, URLs and credentials are not).
func TestRound30MiniAppStateScrubsBuyerText(t *testing.T) {
	h := newShopHarness(t)
	const dirty = "panel.example.com"
	bot := h.ws.loadSalesBot()
	bot.BrandName = "Brand " + dirty
	bot.CardHolder = "Holder " + dirty
	bot.RulesFA = "Rules " + dirty
	bot.RulesEN = "Rules " + dirty
	if len(bot.Plans) > 0 {
		bot.Plans[0].Name = "Plan " + dirty
	}
	if err := h.ws.saveSalesBot(bot); err != nil {
		t.Fatalf("saveSalesBot: %v", err)
	}
	h.seed(func(st *salesBotState) {
		st.Users["222"] = &salesBotUser{
			ID: 222, Username: "buyer", Lang: "fa"}
		st.Tickets["1"] = &salesTicket{
			ID: 1, TelegramUserID: 222, Status: "open",
			Messages: []salesTicketMsg{
				{From: "buyer", Text: "Ticket " + dirty, At: 1},
				{From: "admin", Text: "Reply " + dirty, At: 2},
			},
			CreatedAt: 1, UpdatedAt: 2,
		}
	})
	init := h.initData(222, "buyer")
	res := h.miniAPI(t, map[string]any{
		"init_data": init, "action": "accept_rules"})
	if res["ok"] != true {
		t.Fatalf("accept_rules = %v", res)
	}
	state, _ := res["state"].(map[string]any)
	raw, _ := json.Marshal(state)
	// The whole state must be clean: no field here is an
	// identifier/URL that legitimately carries the marker.
	if strings.Contains(string(raw), dirty) {
		t.Fatalf("miniapp state leaks %q: %s", dirty, raw)
	}
	if brand, _ := state["brand"].(string); !strings.Contains(brand, "Brand") {
		t.Errorf("brand = %q", brand)
	}
}
