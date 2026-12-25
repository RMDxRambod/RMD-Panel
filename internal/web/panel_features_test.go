package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/core/matcher"
)

// panelMulti stands up a panel with every plan allowed and logs in.
func panelMulti(t *testing.T) (*WebServer, http.Handler, string, func()) {
	t.Helper()
	ws, _, cleanup := setupTestWebServer(t)
	ws.matcher.SetAllowedPlans(matcher.AllPlans)
	ws.clients.SetPolicyFilter(ws.matcher.FilterClientPolicies)
	ws.clients.SetProfilePolicyFilter(ws.matcher.FilterClientPoliciesForPlan)
	h := ws.buildAdminHandler()
	w := login(t, h, "admin", testAdminPassword)
	tok, _ := decodeBody(t, w)["token"].(string)
	return ws, h, tok, cleanup
}

func TestPanelBrandNeonSloganLanguage(t *testing.T) {
	_, h, tok, cleanup := panelMulti(t)
	defer cleanup()

	// Product default neon, Persian default (host panel default), and the
	// square mark URL the favicon/logo slots use.
	w := authedGet(t, h, "/brand/panel.json", "")
	body := decodeBody(t, w)
	if body["brand"] != "RMD PANEL" || body["neon_color"] != "#22d3ee" || body["language"] != "fa" ||
		body["mark_url"] != "/brand/rmd-panel-mark.svg" || body["logo_url"] != "/brand/rmd-panel.svg" {
		t.Errorf("public brand = %v", body)
	}
	// Customer choice wins and persists.
	w = postJSON(t, h, "/api/settings/panel",
		`{"neon_color":"#0ff","slogan":"Fast DNS","language":"fa"}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("save brand = %d %s", w.Code, w.Body.String())
	}
	body = decodeBody(t, authedGet(t, h, "/brand/panel.json", ""))
	if body["neon_color"] != "#00ffff" || body["slogan"] != "Fast DNS" || body["language"] != "fa" {
		t.Errorf("saved brand = %v", body)
	}
	if w := postJSON(t, h, "/api/settings/panel", `{"neon_color":"red"}`, tok); w.Code != http.StatusBadRequest {
		t.Errorf("bad neon = %d, want 400", w.Code)
	}
}

func TestProfilePerSubscriber(t *testing.T) {
	_, h, tok, cleanup := panelMulti(t)
	defer cleanup()

	// Gaming-only: gaming is sellable, social/combined are rejected.
	w := postJSON(t, h, "/api/clients/add",
		`{"name":"p-gaming","days":30,"profile_plan":"gaming"}`, tok)
	if w.Code != http.StatusOK || decodeBody(t, w)["profile_plan"] != "gaming" {
		t.Fatalf("create gaming = %d %s", w.Code, w.Body.String())
	}
	for _, profile := range []string{"social", "combined"} {
		w := postJSON(t, h, "/api/clients/add",
			fmt.Sprintf(`{"name":"p-%s","days":30,"profile_plan":%q}`, profile, profile), tok)
		if w.Code != http.StatusForbidden {
			t.Fatalf("create %s = %d %s, want 403 gaming-only", profile, w.Code, w.Body.String())
		}
	}
	w = postJSON(t, h, "/api/clients/add", `{"name":"bad","days":30,"profile_plan":"pro"}`, tok)
	if w.Code != http.StatusForbidden {
		t.Errorf("create unknown profile = %d, want 403", w.Code)
	}
	list := decodeBody(t, authedGet(t, h, "/api/clients", tok))
	if plans, _ := list["allowed_plans"].([]any); len(plans) != 1 || plans[0] != "gaming" {
		t.Errorf("allowed_plans = %v, want [gaming]", list["allowed_plans"])
	}
}

func TestMultiAdminRoles(t *testing.T) {
	_, h, tok, cleanup := panelMulti(t)
	defer cleanup()

	w := postJSON(t, h, "/api/admins",
		`{"username":"op1","password":"Zx7-quiet-lantern-op","role":"operator","current_password":"`+testAdminPassword+`"}`, tok)
	if w.Code != http.StatusCreated {
		t.Fatalf("create operator = %d %s", w.Code, w.Body.String())
	}
	w = postJSON(t, h, "/api/admins",
		`{"username":"view1","password":"Zx7-quiet-lantern-view","role":"viewer","current_password":"`+testAdminPassword+`"}`, tok)
	if w.Code != http.StatusCreated {
		t.Fatalf("create viewer = %d %s", w.Code, w.Body.String())
	}
	// Primary cannot be deleted.
	req := httptest.NewRequest(http.MethodDelete, "/api/admins/admin", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("delete primary = %d, want 403", rec.Code)
	}

	opTok, _ := decodeBody(t, login(t, h, "op1", "Zx7-quiet-lantern-op"))["token"].(string)
	if opTok == "" {
		t.Fatal("operator login failed")
	}
	me := decodeBody(t, authedGet(t, h, "/api/auth/me", opTok))
	if me["username"] != "op1" || me["role"] != "operator" {
		t.Errorf("operator me = %v", me)
	}
	// Operator may create subscribers but not touch settings/admins.
	if w := postJSON(t, h, "/api/clients/add", `{"name":"by-op","days":30,"profile_plan":"gaming"}`, opTok); w.Code != http.StatusOK {
		t.Errorf("operator create client = %d %s", w.Code, w.Body.String())
	}
	if w := postJSON(t, h, "/api/settings/panel", `{"slogan":"x"}`, opTok); w.Code != http.StatusForbidden {
		t.Errorf("operator brand save = %d, want 403", w.Code)
	}
	if w := authedGet(t, h, "/api/admins", opTok); w.Code != http.StatusForbidden {
		t.Errorf("operator list admins = %d, want 403", w.Code)
	}

	viewTok, _ := decodeBody(t, login(t, h, "view1", "Zx7-quiet-lantern-view"))["token"].(string)
	if w := authedGet(t, h, "/api/clients", viewTok); w.Code != http.StatusOK {
		t.Errorf("viewer list = %d, want 200", w.Code)
	}
	if w := postJSON(t, h, "/api/clients/add", `{"name":"by-view","days":30}`, viewTok); w.Code != http.StatusForbidden {
		t.Errorf("viewer create = %d, want 403", w.Code)
	}
	// Round 3: /api/config is readable by operator/viewer with
	// secrets redacted (the frontend needs the shape); the other
	// secret-bearing reads stay admin-only.
	for _, tok := range []string{viewTok, opTok} {
		w := authedGet(t, h, "/api/config", tok)
		if w.Code != http.StatusOK {
			t.Errorf("non-admin GET /api/config = %d, want 200 redacted", w.Code)
		}
		if strings.Contains(w.Body.String(), "wpdns_live_testkey123") {
			t.Errorf("non-admin /api/config leaks master api key")
		}
	}
	for _, path := range []string{"/api/settings",
		"/api/settings/regenerate-api-key", "/api/config/access",
		"/api/v1/api-key", "/api/v2/sales-bot/config"} {
		if w := authedGet(t, h, path, viewTok); w.Code != http.StatusForbidden {
			t.Errorf("viewer GET %s = %d, want 403", path, w.Code)
		}
		if w := authedGet(t, h, path, opTok); w.Code != http.StatusForbidden {
			t.Errorf("operator GET %s = %d, want 403", path, w.Code)
		}
	}
	// The REST surface enforces the same roles for session callers.
	if w := postJSON(t, h, "/api/v1/clients", `{"name":"rest-view","days":30}`, viewTok); w.Code != http.StatusForbidden {
		t.Errorf("viewer REST create = %d, want 403", w.Code)
	}
	if w := postJSON(t, h, "/api/v2/backup", `{"passphrase":"long-enough-pass"}`, viewTok); w.Code != http.StatusForbidden {
		t.Errorf("viewer REST backup = %d, want 403", w.Code)
	}
	if w := postJSON(t, h, "/api/v1/sales-bot/plans", `{"plans":[]}`, opTok); w.Code != http.StatusForbidden {
		t.Errorf("operator REST plans = %d, want 403", w.Code)
	}
}

func TestPortalShowsProfileOnAnyHost(t *testing.T) {
	ws, h, tok, cleanup := panelMulti(t)
	defer cleanup()

	w := postJSON(t, h, "/api/clients/add", `{"name":"soc","days":30,"profile_plan":"gaming"}`, tok)
	client := decodeBody(t, w)
	subToken, _ := client["token"].(string)
	// Simulate a legacy stored record: portal must show Gaming, never Social.
	if stored, err := ws.clients.GetClient(client["id"].(string)); err == nil {
		stored.ProfilePlan = "social"
		_ = ws.db.SaveClient(*stored)
		ws.clients.Reload()
	}

	// Portal shows the profile while active.
	req := httptest.NewRequest(http.MethodGet, "/sub/"+subToken+"?lang=en", nil)
	req.Host = "panel.rmd.ir"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Gaming") ||
		strings.Contains(rec.Body.String(), ">Social<") {
		t.Errorf("portal = %d, gaming profile missing or social shown", rec.Code)
	}
	// No domain lock: the token in the path is the credential, so the
	// portal answers on any host that routes to this panel.
	pub := ws.BuildHandler()
	req = httptest.NewRequest(http.MethodGet, "/sub/"+subToken, nil)
	req.Host = "other.example.net"
	rec = httptest.NewRecorder()
	pub.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("portal on other host = %d, want 200", rec.Code)
	}
}

func TestSalesBotContractEndpoints(t *testing.T) {
	ws, h, tok, cleanup := panelMulti(t)
	defer cleanup()
	// The in-binary bot reconciles its webhook on save; point Telegram at
	// a local fake so the test never calls the real Bot API.
	ws.tlsSettings.Domain = "panel.rmd.ir"
	ws.settings.WebPort = 443
	telegram := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"id":4242,"username":"rmd_sales_bot"}}`))
	}))
	defer telegram.Close()
	ws.telegramAPIBase = telegram.URL

	w := postJSON(t, h, "/api/settings/bot", `{
		"enabled":true,"token":"123456:abcdefghijklmnopqrstuvwxyz0123456789",
		"admin_id":"111","channel_id":"-222",
		"plans":[{"id":"gaming-30","name":"Gaming 30","profile_plan":"gaming","days":30,
			"traffic_gb":50,"price":80000,"currency":"تومان","enabled":true}],
		"config":{"brand_name":"Shop","payment_mode":"receipt_review",
			"card_number":"6037-0000-0000-0000","card_holder":"Holder","alert_telegram_id":"999",
			"rules_en":"Rules","welcome_en":"Hi"}}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("save bot = %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "abcdefghijklmnopqrstuvwxyz") {
		t.Error("bot settings response leaks the token")
	}
	// API key auth for the bot contract.
	apiKey := "wpdns_live_testkey123"
	for _, path := range []string{"/api/v2/sales-bot/config"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-API-Key", apiKey)
		req.RemoteAddr = "127.0.0.1:1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "abcdefghijklmnopqrstuvwxyz") {
			t.Errorf("GET %s leaks a token", path)
		}
		body := decodeBody(t, rec)
		if path == "/api/v2/sales-bot/config" {
			if body["brand_name"] != "Shop" || body["card_number"] != "6037-0000-0000-0000" {
				t.Errorf("config = %v", body)
			}
			// Card-to-card only: no payment mode/provider/instructions
			// are exposed, even though the save carried a legacy key.
			for _, key := range []string{"payment_mode", "payment_provider",
				"payment_instructions_fa", "payment_instructions_en"} {
				if _, present := body[key]; present {
					t.Errorf("config still exposes %s: %v", key, body)
				}
			}
			plans, _ := body["plans"].([]any)
			if len(plans) != 1 {
				t.Fatalf("plans = %v", body["plans"])
			}
			plan, _ := plans[0].(map[string]any)
			if plan["profile"] != "gaming" || plan["duration_days"] != float64(30) || plan["quota_gb"] != float64(50) {
				t.Errorf("plan wire = %v", plan)
			}
			if body["renewal_contact"] != "@YourSupport" {
				t.Errorf("renewal contact = %v", body["renewal_contact"])
			}
		}
	}
	// Encrypted backup endpoint for the backup bot.
	req := httptest.NewRequest(http.MethodPost, "/api/v2/backup",
		strings.NewReader(`{"passphrase":"correct horse battery"}`))
	req.Header.Set("X-API-Key", apiKey)
	req.RemoteAddr = "127.0.0.1:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "backup_base64") {
		t.Errorf("backup endpoint = %d %s", rec.Code, rec.Body.String())
	}
}
