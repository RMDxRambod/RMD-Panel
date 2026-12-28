package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Reseller portal parity (host/server levelling): the neutral
// /reseller/login page is the whole reseller panel — dashboard,
// user CRUD, wallet, nodes, settings, sales — bilingual, with no
// master brand, no hidden admin path, and no false "online" when
// no node is registered. These pin the page contract; the API
// shapes themselves are covered by the reseller handler tests.
func TestResellerPortalParityPage(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.BuildHandler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/reseller/login", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /reseller/login = %d", w.Code)
	}
	page := w.Body.String()

	// No master brand / hidden admin path leak. (The node
	// installer URL is the one already handed to node owners and
	// must stay byte-identical; it is not panel branding.)
	for _, leak := range []string{"RMD PANEL", "WhitePrivateDns", ws.adminPath()} {
		if leak != "" && strings.Contains(page, leak) {
			t.Fatalf("portal page leaks %q", leak)
		}
	}
	if !strings.Contains(page, "curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- install") {
		t.Fatal("portal page lost the frozen node install command")
	}

	// Every parity section talks to the existing reseller API.
	for _, want := range []string{
		"api('me')", "api('wallet')", "api('clients')", "api('nodes')",
		"api('settings')", "api('sales')",
		// User CRUD: create/edit/delete/renew/toggle/reset/secret.
		"data-form=\"create-client\"", "data-form=\"edit-client\"",
		"'/renew'", "'/toggle'", "'/reset-traffic'",
		"'/regenerate-register-secret'", "method:'DELETE'",
		// Devices 1-5, default 1; gaming-only plan.
		"deviceOptions(1)", "Math.min(5,Math.max(1,",
		"profile_plan", "'gaming'",
		// Wallet: manual + PAYG + transaction paging.
		"manual_traffic_used_bytes", "fixed_hourly", "tx_has_older",
		// Nodes: gateway create/join/actions, logical nodes,
		// one-click update-latest, reinstall with either token.
		"nodes/gateways", "nodes/logical", "join_code",
		"action:'update-latest'", "action:'reinstall',new_token:v==='1'",
		"reinstall --name", "--new-token",
		// Settings: brand/theme/sub-domain + check, bot settings.
		"sub_domain", "sub_theme_id", "check-domain",
		"bot_token", "clear_bot_token",
		// Bilingual + a11y/mobile.
		"reseller_lang", "role=\"tablist\"", "aria-selected",
		"aria-live", ":focus-visible", "@media (max-width:560px)",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("portal page missing %q", want)
		}
	}

	// No false online: an empty node list reads "no server
	// registered", never online (the old page OR-ed !nodes.length
	// into the online branch).
	if strings.Contains(page, "online || !nodes.length") ||
		strings.Contains(page, "!ns.length)return {label:t('online')") {
		t.Fatal("portal page claims online with no node registered")
	}
	if !strings.Contains(page, "if(!ns.length)return {label:t('noServer')") {
		t.Fatal("portal page lost the honest no-server status")
	}

	// Allowlist exact (round 34 added the reseller's own
	// password/themes/wallet-charge/domain-check/bot-panel
	// suffixes; nothing admin-shaped is reachable).
	for _, suffix := range []string{"login", "me", "wallet", "clients", "nodes", "settings", "sales", "clients/x/renew", "nodes/gateways/x/action", "password", "themes", "wallet/charge", "domain/check", "sales-panel", "sales-panel/export.csv", "sales-panel/receipt"} {
		if !resellerPortalAPIAllowed(suffix) {
			t.Fatalf("allowlist lost %q", suffix)
		}
	}
	for _, suffix := range []string{"admin", "settings/bot", "resellers", "payg/settings", "nodes/../settings", "sales-panel/../settings", "themes/x"} {
		if resellerPortalAPIAllowed(suffix) {
			t.Fatalf("allowlist unexpectedly allows %q", suffix)
		}
	}
}
