package web

// Round-80 regressions: viewer/operator self-TOTP, unlock
// with the caller's own factor, foreign token on a
// reseller's dedicated domain, idempotent reseller theme
// delete.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/auth"
	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

func TestRound80RoleAllowedSelfTOTP(t *testing.T) {
	for _, role := range []string{roleViewer, roleOperator} {
		for _, action := range []string{"setup", "enable", "disable"} {
			path := "/api/admins/someone/totp/" + action
			if !roleAllowed(role, http.MethodPost, path) {
				t.Errorf("%s POST %s refused, want allowed (handler checks ownership)", role, path)
			}
			if roleAllowed(role, http.MethodGet, path) {
				t.Errorf("%s GET %s allowed, want refused", role, path)
			}
		}
		for _, path := range []string{
			"/api/admins", "/api/admins/someone",
			"/api/admins/someone/totp/reset",
			"/api/admins/someone/totp/setup/extra",
			"/api/admins//totp/setup",
		} {
			if roleAllowed(role, http.MethodPost, path) {
				t.Errorf("%s POST %s allowed, want refused", role, path)
			}
		}
	}
}

func TestRound80ViewerOperatorEnrolOwnTOTP(t *testing.T) {
	_, h, tok, cleanup := panelMulti(t)
	defer cleanup()

	for _, tc := range []struct{ user, role, pass string }{
		{"view80", "viewer", "Zx7-quiet-lantern-view80"},
		{"op80", "operator", "Zx7-quiet-lantern-op80"},
	} {
		w := postJSON(t, h, "/api/admins",
			fmt.Sprintf(`{"username":%q,"password":%q,"role":%q,"current_password":%q}`,
				tc.user, tc.pass, tc.role, testAdminPassword), tok)
		if w.Code != http.StatusCreated {
			t.Fatalf("create %s = %d %s", tc.user, w.Code, w.Body.String())
		}
		subTok, _ := decodeBody(t, login(t, h, tc.user, tc.pass))["token"].(string)
		if subTok == "" {
			t.Fatalf("%s login failed", tc.user)
		}
		// Own setup with own password works.
		w = postJSON(t, h, "/api/admins/"+tc.user+"/totp/setup",
			fmt.Sprintf(`{"current_password":%q}`, tc.pass), subTok)
		if w.Code != http.StatusOK {
			t.Fatalf("%s own TOTP setup = %d %s", tc.user, w.Code, w.Body.String())
		}
		secret, _ := decodeBody(t, w)["secret"].(string)
		if secret == "" {
			t.Fatalf("%s setup returned no secret", tc.user)
		}
		// Another account's TOTP stays forbidden, and the
		// admins list stays admin-only.
		w = postJSON(t, h, "/api/admins/admin/totp/setup",
			fmt.Sprintf(`{"current_password":%q}`, tc.pass), subTok)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s setup for primary = %d, want 403", tc.user, w.Code)
		}
		if w := authedGet(t, h, "/api/admins", subTok); w.Code != http.StatusForbidden {
			t.Errorf("%s list admins = %d, want 403", tc.user, w.Code)
		}
		// Enable with a code from the pending secret.
		w = postJSON(t, h, "/api/admins/"+tc.user+"/totp/enable",
			fmt.Sprintf(`{"current_password":%q,"code":%q}`,
				tc.pass, r13TOTPCode(t, secret)), subTok)
		if w.Code != http.StatusOK {
			t.Fatalf("%s own TOTP enable = %d %s", tc.user, w.Code, w.Body.String())
		}
	}
}

func TestRound80UnlockUsesOwnFactor(t *testing.T) {
	ws, h, _, cleanup := panelMulti(t)
	defer cleanup()

	extraSecret := auth.GenerateTOTPSecret()
	hash, err := crypto.HashPasswordWithCost("extra-pass-123", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.savePanelAdmins([]panelAdmin{{
		Username: "extra80", PasswordHash: hash, Role: roleAdmin,
		Enabled: true, TOTPSecret: extraSecret, TOTPEnabled: true,
	}}); err != nil {
		t.Fatal(err)
	}
	extraTok := ws.sessions.CreateFor(service.SessionIdentity{
		Username: "extra80", Role: roleAdmin})
	anchor := totpStepStart()
	unlock := func(token, code string) int {
		body := `{}`
		if code != "" {
			body = fmt.Sprintf(`{"code":%q}`, code)
		}
		req := httptest.NewRequest(http.MethodPost,
			"/api/auth/unlock", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.RemoteAddr = "203.0.113.80:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}

	// Primary has no TOTP; the extra admin's own factor
	// still gates their unlock.
	if code := unlock(extraTok, ""); code != http.StatusUnauthorized {
		t.Fatalf("extra unlock without code = %d, want 401", code)
	}
	if code := unlock(extraTok, codeFor(t, extraSecret, anchor)); code != http.StatusOK {
		t.Fatalf("extra unlock with own code = %d, want 200", code)
	}

	// Primary TOTP on, different secret: the primary's code
	// does not open the extra admin's unlock; their own does.
	primarySecret := auth.GenerateTOTPSecret()
	if ws.authSettings == nil {
		ws.authSettings = &database.AuthSettings{}
	}
	if err := ws.authSettings.SetTOTPPending(primarySecret, nil); err != nil {
		t.Fatal(err)
	}
	if ok, err := ws.authSettings.ConfirmTOTP(
		r13TOTPCode(t, primarySecret), "2026-12-25T00:00:00Z",
		auth.ValidateTOTP, nil); err != nil || !ok {
		t.Fatalf("confirm primary TOTP: ok=%v err=%v", ok, err)
	}
	if code := unlock(extraTok, codeFor(t, primarySecret, anchor)); code != http.StatusUnauthorized {
		t.Fatalf("extra unlock with primary code = %d, want 401", code)
	}
	if code := unlock(extraTok, codeFor(t, extraSecret, anchor.Add(auth.TOTPStep))); code != http.StatusOK {
		t.Fatalf("extra unlock with own code (primary on) = %d, want 200", code)
	}
	// Primary session still uses the primary factor.
	primaryTok := ws.sessions.CreateFor(service.SessionIdentity{
		Username: ws.primaryUsername(), Role: roleAdmin, Primary: true})
	if code := unlock(primaryTok, codeFor(t, extraSecret, anchor)); code != http.StatusUnauthorized {
		t.Fatalf("primary unlock with extra code = %d, want 401", code)
	}
	if code := unlock(primaryTok, codeFor(t, primarySecret, anchor.Add(auth.TOTPStep))); code != http.StatusOK {
		t.Fatalf("primary unlock with own code = %d, want 200", code)
	}
}

func TestRound80ForeignTokenOnResellerDomain(t *testing.T) {
	ws, h, _, cleanup := panelMulti(t)
	defer cleanup()

	a := mtCreateReseller(t, ws, "shop80a", database.NodeModeOwn, database.BillingLegacy, 0)
	b := mtCreateReseller(t, ws, "shop80b", database.NodeModeOwn, database.BillingLegacy, 0)
	a.SubDomain = "shop80.reseller.ir"
	if err := ws.db.SaveReseller(*a); err != nil {
		t.Fatal(err)
	}
	ws.customDomainCache = nil
	own := mtClient(t, ws, a.ID, "", true)
	foreign := mtClient(t, ws, b.ID, "", true)
	master := mtClient(t, ws, "", "", true)
	ws.clients.Reload()

	get := func(path, host string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = host
		req.RemoteAddr = "203.0.113.81:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	for _, path := range []string{
		"/sub/" + master.Token, "/api/sub/" + master.Token,
		"/sub/" + foreign.Token, "/api/sub/" + foreign.Token,
	} {
		w := get(path, "shop80.reseller.ir")
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s on reseller domain = %d, want neutral 404: %s",
				path, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "subscription_link") &&
			strings.Contains(w.Body.String(), "panel") {
			t.Errorf("GET %s leaked a master link: %s", path, w.Body.String())
		}
	}
	for _, path := range []string{
		"/sub/" + own.Token, "/api/sub/" + own.Token,
	} {
		if w := get(path, "shop80.reseller.ir"); w.Code != http.StatusOK {
			t.Errorf("GET %s (own customer) = %d, want 200: %s",
				path, w.Code, w.Body.String())
		}
	}
	// The master customer's token still works off the
	// reseller domain.
	if w := get("/sub/"+master.Token, "panel.reseller.ir"); w.Code != http.StatusOK {
		t.Errorf("master token on panel host = %d, want 200", w.Code)
	}
}

func TestRound80ResellerThemeDeleteIdempotent(t *testing.T) {
	ws, h, _, cleanup := panelMulti(t)
	defer cleanup()

	a := mtCreateReseller(t, ws, "theme80", database.NodeModeOwn, database.BillingLegacy, 0)
	tokA := mtResellerToken(t, h, "theme80")
	w := mtReq(t, h, http.MethodPost, "/api/reseller/themes",
		`{"action":"import","name":"mine","content":":root{--bg:#111}"}`, tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("import = %d %s", w.Code, w.Body.String())
	}
	theme, _ := decodeBody(t, w)["theme"].(map[string]any)
	themeID, _ := theme["id"].(string)
	if themeID == "" {
		t.Fatalf("no theme id in %s", w.Body.String())
	}
	w = mtReq(t, h, http.MethodPost, "/api/reseller/themes",
		fmt.Sprintf(`{"action":"activate","id":%q}`, themeID), tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("activate = %d %s", w.Code, w.Body.String())
	}
	// Simulate the earlier partial delete: theme row gone,
	// reference left behind. The retry must clean it up.
	st := ws.loadThemes()
	st.Imported = nil
	if err := ws.saveThemes(st); err != nil {
		t.Fatal(err)
	}
	w = mtReq(t, h, http.MethodPost, "/api/reseller/themes",
		fmt.Sprintf(`{"action":"delete","id":%q}`, themeID), tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("idempotent delete retry = %d, want 200: %s",
			w.Code, w.Body.String())
	}
	fresh, err := ws.db.GetReseller(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.SubThemeID != "" {
		t.Fatalf("stale theme reference kept: %q", fresh.SubThemeID)
	}
	// No theme and no reference: still the neutral 404.
	w = mtReq(t, h, http.MethodPost, "/api/reseller/themes",
		fmt.Sprintf(`{"action":"delete","id":%q}`, themeID), tokA)
	if w.Code != http.StatusNotFound {
		t.Fatalf("delete with nothing left = %d, want 404", w.Code)
	}
}
