package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/core/matcher"
)

func round7Portal(t *testing.T, ws *WebServer, path string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "198.51.100.77:12345"
	w := httptest.NewRecorder()
	ws.buildAdminHandler().ServeHTTP(w, req)
	return w.Body.String()
}

// Bug 1: the portal error page (unknown/expired token — the owner is
// unknowable and the link may be a reseller buyer's) must default to
// the neutral brand, never the master's.
func TestRound7PortalErrorNeutralBrand(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	for lang, want := range map[string]string{"fa": "اشتراک", "en": "Subscription"} {
		body := round7Portal(t, ws, "/sub/no-such-token-"+lang+"?lang="+lang)
		if !strings.Contains(body, want) {
			t.Errorf("%s: neutral title %q missing", lang, want)
		}
		for _, leak := range []string{"RMD PANEL", "rmd-panel-mark", "WhitePrivateDns", "/sub-logo"} {
			if strings.Contains(body, leak) {
				t.Errorf("%s: master brand leak %q on error page", lang, leak)
			}
		}
	}
}

// Bug 2: NONE chip / false "all games". Only a real inheritance
// (no explicit selection, server has a game on) may claim all games.
func TestRound7PortalPolicyChips(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	mk := func(name string, policies []string) string {
		client, err := ws.clients.CreateClient(name, 30, "")
		if err != nil {
			t.Fatalf("CreateClient: %v", err)
		}
		if policies != nil {
			raw, err := db.GetClientRaw(client.ID)
			if err != nil {
				t.Fatal(err)
			}
			raw.CustomPolicies = policies
			if err := db.SaveClient(*raw); err != nil {
				t.Fatal(err)
			}
		}
		return round7Portal(t, ws, "/sub/"+client.Token+"?lang=fa")
	}
	none := "هیچ بازی‌ای فعال نیست"
	all := "همهٔ بازی‌های فعال سرور"

	if body := mk("None Holder", []string{"none"}); !strings.Contains(body, none) ||
		strings.Contains(body, ">NONE<") || strings.Contains(body, all) {
		t.Errorf("stored none: want no-game chip only")
	}
	locked := matcher.LockedPolicyKeys()
	if len(locked) == 0 {
		t.Fatal("no locked keys")
	}
	if body := mk("Locked Only", locked[:1]); !strings.Contains(body, none) || strings.Contains(body, all) {
		t.Errorf("locked-only: want no-game chip only")
	}
	if body := mk("Inherit", nil); !strings.Contains(body, all) || strings.Contains(body, none) {
		t.Errorf("empty selection: want real-inheritance all-games chip")
	}
	if body := mk("Riot Only", []string{"enable_riot"}); !strings.Contains(body, "RIOT") ||
		strings.Contains(body, all) || strings.Contains(body, none) {
		t.Errorf("explicit riot: want RIOT chip only")
	}
	// Inheritance over a server with every game off is not "all games".
	for _, key := range matcher.GamePolicyKeys() {
		ws.matcher.SetRuleEnabled(key, false)
	}
	if body := mk("Inherit Off", nil); !strings.Contains(body, none) || strings.Contains(body, all) {
		t.Errorf("inherit with all games off: want no-game chip")
	}
	if body := mk("Riot Off", []string{"enable_riot"}); !strings.Contains(body, none) {
		t.Errorf("explicit game switched off globally: want no-game chip")
	}
}

// Bug 5 pins: open tab flips to expired pill + disabled registration.
func TestRound7PortalExpiryPins(t *testing.T) {
	js := readAsset(t, "js/portal.js")
	for _, want := range []string{"applyExpiryState", "data-expired", "active-pill",
		"btn.disabled = true", "secret.disabled = true", "reason-expired", "expiryTimer"} {
		if !strings.Contains(js, want) {
			t.Errorf("portal.js missing %q", want)
		}
	}
	if !strings.Contains(portalPageHTML, `id="active-pill"`) ||
		!strings.Contains(portalPageHTML, `data-expired="{{.T.PillExpired}}"`) {
		t.Error("portal page missing expired-pill wiring")
	}
	if portalFa.PillExpired != "منقضی" || portalEn.PillExpired != "EXPIRED" {
		t.Error("PillExpired bundles wrong")
	}
}

// Bugs 3/4/7 pins: focus restore after render, renew disabled while
// DNS sales are off, disabled state restored (not blanket-enabled).
func TestRound7MiniAppPins(t *testing.T) {
	for _, want := range []string{
		"function focusIdentity", "function restoreFocus",
		"const focusSel = focusIdentity(document.activeElement);",
		"clearDrafts={};\n  syncTabsPad();\n  restoreFocus(focusSel);",
		"wasDisabled.forEach((d,b)=>{ b.disabled = d; });\n    validateTopup();\n    validatePanel();\n    restoreFocus(focusSel);",
		"renewOff", "disabled aria-disabled=\"true\" data-renew=",
		"if (S.dns_enabled === false){ msg(t(\"renewOff\")); return; }",
		"if (dnsOff && renewClient)",
	} {
		if !strings.Contains(miniAppHTML, want) {
			t.Errorf("miniapp missing %q", want)
		}
	}
	if strings.Contains(miniAppHTML, `document.querySelectorAll("button").forEach(b=>{ b.disabled = false; })`) {
		t.Error("api() still blanket-enables every button")
	}
}
