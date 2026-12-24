package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/core/matcher"
)

// panelWeb stands up a gaming-only panel and logs the admin in.
func panelWeb(t *testing.T) (*WebServer, http.Handler, string, func()) {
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

// No activation gate: mutations work immediately after login, only
// the gaming profile can be created, and the old activation
// endpoints are gone.
func TestNoActivationGate(t *testing.T) {
	_, h, tok, cleanup := panelWeb(t)
	defer cleanup()

	w := postJSON(t, h, "/api/clients/add",
		`{"name":"c-gaming","days":30,"profile_plan":"gaming"}`, tok)
	if w.Code != http.StatusOK {
		t.Errorf("create gaming client = %d %s, want 200", w.Code, w.Body.String())
	}
	for _, profile := range []string{"social", "combined"} {
		w := postJSON(t, h, "/api/clients/add",
			fmt.Sprintf(`{"name":"c-%s","days":30,"profile_plan":%q}`, profile, profile), tok)
		if w.Code == http.StatusOK {
			t.Errorf("create %s client accepted, want gaming-only rejection", profile)
		}
	}
	if w := postJSON(t, h, "/api/config/rules", `{"enable_riot":true}`, tok); w.Code == http.StatusForbidden {
		t.Errorf("rules save forbidden: %s", w.Body.String())
	}
	for _, path := range []string{"/api/retired/status", "/api/retired/activate", "/api/retired/heartbeat", "/api/v2/retired"} {
		if w := authedGet(t, h, path, tok); w.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, w.Code)
		}
	}
	if w := authedGet(t, h, "/api/settings/bot", tok); w.Code != http.StatusOK {
		t.Errorf("bot settings read = %d, want 200", w.Code)
	}
}

func pngBase64(t *testing.T) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{R: 0, G: 255, B: 255, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// Subscription brand logo: PNG accepted, SVG and oversize rejected, delete
// works, and the public /sub-logo serves what was uploaded.
func TestSubscriptionLogoUpload(t *testing.T) {
	ws, h, tok, cleanup := panelWeb(t)
	defer cleanup()

	body := fmt.Sprintf(`{"data_base64":%q}`, pngBase64(t))
	if w := postJSON(t, h, "/api/settings/subscription/logo", body, tok); w.Code != http.StatusOK {
		t.Fatalf("png upload = %d %s", w.Code, w.Body.String())
	}
	if !ws.HasSubscriptionLogo() {
		t.Error("HasSubscriptionLogo false after upload")
	}
	req := httptest.NewRequest(http.MethodGet, "/sub-logo", nil)
	w := httptest.NewRecorder()
	ws.BuildHandler().ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "image/png") {
		t.Errorf("public /sub-logo = %d %q", w.Code, w.Header().Get("Content-Type"))
	}

	svg := base64.StdEncoding.EncodeToString([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))
	if w := postJSON(t, h, "/api/settings/subscription/logo", fmt.Sprintf(`{"data_base64":%q}`, svg), tok); w.Code == http.StatusOK {
		t.Error("SVG logo accepted, want rejection")
	}
	big := base64.StdEncoding.EncodeToString(make([]byte, 600*1024))
	if w := postJSON(t, h, "/api/settings/subscription/logo", fmt.Sprintf(`{"data_base64":%q}`, big), tok); w.Code == http.StatusOK {
		t.Error("oversize logo accepted, want rejection")
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/settings/subscription/logo", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || ws.HasSubscriptionLogo() {
		t.Errorf("delete logo = %d, has=%v", w.Code, ws.HasSubscriptionLogo())
	}
}

// Sales-bot settings: the token is stored encrypted, only ever returned
// masked, empty token on save keeps the old one, clear removes it, and
// getMe test works against a fake Telegram without leaking the token.
func TestSalesBotSettingsMasked(t *testing.T) {
	ws, h, tok, cleanup := panelWeb(t)
	defer cleanup()

	ws.tlsSettings.Domain = "panel.rmd.ir"
	ws.settings.WebPort = 443
	var gotPaths []string
	telegram := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "result": map[string]any{"id": 4242, "username": "rmd_sales_bot"},
		})
	}))
	defer telegram.Close()
	ws.telegramAPIBase = telegram.URL

	const botToken = "123456789:AAEtesttokenvalue1234567890abcd"
	save := fmt.Sprintf(`{"enabled":true,"token":%q,"admin_id":"111","channel_id":"-100222"}`, botToken)
	w := postJSON(t, h, "/api/settings/bot", save, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("bot save = %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), botToken) {
		t.Fatal("bot save response leaks the raw token")
	}
	body := decodeBody(t, w)
	if body["has_token"] != true || !strings.Contains(fmt.Sprint(body["token_masked"]), "abcd") {
		t.Errorf("masked view = %v", body)
	}
	if guide, _ := body["api_guide_fa"].(string); !strings.Contains(guide, "داخل خود پنل") || !strings.Contains(guide, salesBotWebhookPath) {
		t.Errorf("api_guide_fa missing in-panel bot guide: %q", guide)
	}
	if body["webhook_connected"] != true || body["status"] != salesBotStatusConnected {
		t.Errorf("save did not connect webhook: %v", body)
	}

	// Empty token keeps the saved one; invalid IDs are refused.
	w = postJSON(t, h, "/api/settings/bot", `{"enabled":true,"token":"","admin_id":"111","channel_id":"-100222"}`, tok)
	if w.Code != http.StatusOK || decodeBody(t, w)["has_token"] != true {
		t.Errorf("keep-token save = %d %s", w.Code, w.Body.String())
	}
	if w := postJSON(t, h, "/api/settings/bot", `{"enabled":true,"admin_id":"abc"}`, tok); w.Code == http.StatusOK {
		t.Error("non-numeric admin_id accepted")
	}

	// getMe test.
	w = postJSON(t, h, "/api/settings/bot/test", `{}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("bot test = %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), botToken) {
		t.Fatal("bot test response leaks the raw token")
	}
	if bot, _ := decodeBody(t, w)["bot"].(map[string]any); bot["bot_username"] != "rmd_sales_bot" {
		t.Errorf("bot test body = %s", w.Body.String())
	}
	joined := strings.Join(gotPaths, " ")
	if !strings.Contains(joined, "/getMe") || !strings.Contains(joined, "/setWebhook") {
		t.Errorf("telegram paths = %q, want getMe + setWebhook", joined)
	}

	// Clear token.
	w = postJSON(t, h, "/api/settings/bot", `{"enabled":false,"clear_token":true}`, tok)
	if w.Code != http.StatusOK || decodeBody(t, w)["has_token"] != false {
		t.Errorf("clear token = %d %s", w.Code, w.Body.String())
	}
}

// The classic dashboard assets carry the RMD PANEL brand, show only
// gaming policies (no locked non-gaming traces), and no activation UI.
func TestDashboardBrandAndPlanAssets(t *testing.T) {
	index := readAsset(t, "index.html")
	appJS := readAsset(t, "js/app.js")
	for _, want := range []string{"RMD PANEL", "/brand/rmd-panel-mark.svg", "bot-token-input", "sub-logo-input"} {
		if !strings.Contains(index, want) {
			t.Errorf("dashboard index missing %q", want)
		}
	}
	if strings.Contains(index, ">WhitePrivateDns<") {
		t.Error("dashboard still brands itself WhitePrivateDns")
	}
	for _, banned := range []string{"retired-model"} {
		if strings.Contains(index, banned) || strings.Contains(appJS, banned) {
			t.Errorf("dashboard assets still mention %q", banned)
		}
	}
	if strings.Contains(appJS, "applyPlanPolicyLocks") || strings.Contains(index, "data-plan-locked") {
		t.Error("dashboard still shows locked non-gaming policies")
	}
	login := readAsset(t, "login.html")
	if !strings.Contains(login, "RMD PANEL") || strings.Contains(login, ">WhitePrivateDns<") {
		t.Error("login page not rebranded to RMD PANEL")
	}
}

// The square mark is a public route (favicon + square logo slots) on the
// panel surface, with /favicon.svg as its alias; the wide wordmark route
// keeps working beside it.
func TestBrandMarkPublicRoute(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.BuildHandler()
	for _, path := range []string{"/brand/rmd-panel-mark.svg", "/favicon.svg", "/brand/rmd-panel.svg"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, w.Code)
			continue
		}
		if ct := w.Header().Get("Content-Type"); ct != "image/svg+xml" {
			t.Errorf("GET %s Content-Type = %q, want image/svg+xml", path, ct)
		}
		if !strings.Contains(w.Body.String(), "<svg") {
			t.Errorf("GET %s body is not an SVG", path)
		}
	}
}
