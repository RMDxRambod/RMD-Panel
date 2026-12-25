package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 11 bug 6: the anti-replay key was the hash of the raw
// initData string, so reordering parameters (Telegram's hash is
// over the sorted list and still verifies) exchanged the same
// payload for a second session.
func TestRound11MiniAppReplayReorderedParams(t *testing.T) {
	h := newShopHarness(t)
	init := h.initData(7101, "replaybuyer")
	first := h.miniAPI(t, map[string]any{"action": "me", "init_data": init})
	if first["ok"] != true || first["session_token"] == "" {
		t.Fatalf("first exchange = %v", first)
	}
	parts := strings.Split(init, "&")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	reordered := strings.Join(parts, "&")
	if reordered == init {
		t.Fatal("reorder produced the same string; test is vacuous")
	}
	// Bypass the harness session cache: send the raw payload.
	raw, _ := json.Marshal(map[string]any{"action": "me", "init_data": reordered})
	req := httptest.NewRequest(http.MethodPost, salesBotWebhookPath+"?app=api", strings.NewReader(string(raw)))
	req.Host = "panel.rmd.ir"
	req.RemoteAddr = "203.0.113.71:4000"
	w := httptest.NewRecorder()
	h.ws.BuildHandler().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "init_data_replayed") {
		t.Fatalf("reordered replay = %d %s, want 403 init_data_replayed", w.Code, w.Body.String())
	}
	// Upper-case hash is the same payload too.
	upper := strings.Replace(init, "hash=", "hash=", 1)
	if i := strings.Index(upper, "hash="); i >= 0 {
		upper = upper[:i+5] + strings.ToUpper(upper[i+5:])
	}
	if miniAppInitDataKey(upper) != miniAppInitDataKey(init) ||
		miniAppInitDataKey(reordered) != miniAppInitDataKey(init) {
		t.Error("canonical key differs across reorder/case variants")
	}
}

// Round 11 bug 7: invalid credentials and read-only actions must
// not rewrite the bot state, and repeated auth failures from one
// source+credential are rate-limited before any state work.
func TestRound11MiniAppFloodNoStateWriteAndRateLimit(t *testing.T) {
	h := newShopHarness(t)
	stateRaw := func() []byte {
		raw, found, err := h.ws.db.GetSettingRaw(salesBotStateKey(""))
		if err != nil || !found {
			t.Fatalf("state raw: found=%v err=%v", found, err)
		}
		return raw
	}
	post := func(payload map[string]any, remote string) (int, map[string]any) {
		raw, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, salesBotWebhookPath+"?app=api", strings.NewReader(string(raw)))
		req.Host = "panel.rmd.ir"
		req.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ws.BuildHandler().ServeHTTP(w, req)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	// Establish a session (this exchange legitimately saves).
	init := h.initData(7102, "floodbuyer")
	code, first := post(map[string]any{"action": "me", "init_data": init}, "203.0.113.72:4000")
	if code != http.StatusOK || first["ok"] != true {
		t.Fatalf("exchange = %d %v", code, first)
	}
	sess, _ := first["session_token"].(string)
	before := stateRaw()

	// Read-only session request: no state rewrite.
	if code, out := post(map[string]any{"action": "me", "session_token": sess}, "203.0.113.72:4000"); code != http.StatusOK || out["ok"] != true {
		t.Fatalf("session me = %d %v", code, out)
	}
	if after := stateRaw(); !bytes.Equal(before, after) {
		t.Error("read-only me rewrote bot state")
	}
	// Invalid initData and malformed session token: refused, no write.
	if code, _ := post(map[string]any{"action": "me", "init_data": "auth_date=1&hash=deadbeef"}, "203.0.113.73:4000"); code != http.StatusForbidden {
		t.Fatalf("invalid initData = %d, want 403", code)
	}
	if code, _ := post(map[string]any{"action": "me", "session_token": "not-a-session"}, "203.0.113.73:4000"); code != http.StatusForbidden {
		t.Fatalf("malformed session = %d, want 403", code)
	}
	if after := stateRaw(); !bytes.Equal(before, after) {
		t.Error("invalid credentials rewrote bot state")
	}

	// Same bad credential repeatedly: per-credential cap (10)
	// trips and the next attempt is 429, while a valid buyer from
	// the same source still gets in (different credential bucket).
	bad := map[string]any{"action": "me", "init_data": "auth_date=1&user=%7B%7D&hash=cafe"}
	for i := 0; i < 10; i++ {
		if code, _ := post(bad, "203.0.113.74:4000"); code != http.StatusForbidden {
			t.Fatalf("bad attempt %d = %d, want 403", i+1, code)
		}
	}
	if code, out := post(bad, "203.0.113.74:4000"); code != http.StatusTooManyRequests || out["error"] != "rate_limited" {
		t.Fatalf("11th bad attempt = %d %v, want 429 rate_limited", code, out)
	}
	good := h.initData(7103, "goodbuyer")
	if code, out := post(map[string]any{"action": "me", "init_data": good}, "203.0.113.74:4000"); code != http.StatusOK || out["ok"] != true {
		t.Fatalf("valid buyer behind flood source = %d %v", code, out)
	}
}

// Round 11 bug 2: the root of a reseller's dedicated domain must
// not leak the master brand; the master host keeps its page.
func TestRound11LandingResellerDomainNeutral(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	if err := ws.db.SaveReseller(database.Reseller{
		ID: "r11-owner", Username: "r11owner", Enabled: true,
		BrandName: "Shop <b>X</b>", SubDomain: "sub.reseller.ir",
	}); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveReseller(database.Reseller{
		ID: "r11-plain", Username: "r11plain", Enabled: true,
		SubDomain: "plain.reseller.ir",
	}); err != nil {
		t.Fatal(err)
	}
	get := func(host string) string {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = host
		w := httptest.NewRecorder()
		ws.BuildHandler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET / host %s = %d", host, w.Code)
		}
		return w.Body.String()
	}
	body := get("sub.reseller.ir:443")
	if strings.Contains(body, "RMD") {
		t.Errorf("reseller root leaks master brand: %.200s", body)
	}
	if !strings.Contains(body, "<h1>Shop &lt;b&gt;X&lt;/b&gt;</h1>") {
		t.Errorf("reseller root missing escaped brand: %.200s", body)
	}
	plain := get("PLAIN.reseller.ir.")
	if strings.Contains(plain, "RMD") || !strings.Contains(plain, "<h1>plain.reseller.ir</h1>") {
		t.Errorf("brandless reseller root not neutral: %.200s", plain)
	}
	master := get("panel.master.ir")
	if !strings.Contains(master, "<h1>RMD PANEL</h1>") {
		t.Errorf("master root lost its landing: %.200s", master)
	}
}
