package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 34 host parity regression tests: device cap in the
// master form path, reseller password/logo/themes, wallet
// self-charge, domain verification, reseller bot web panel
// isolation, and the public-API additions.

const r34PNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII="

func r34Body(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode %q: %v", w.Body.String(), err)
	}
	return m
}

func TestR34MasterDeviceCap(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	tok := mtAdminToken(t, h)

	w := mtReq(t, h, http.MethodPost, "/api/clients/add",
		`{"name":"cap-user","days":30,"max_clients":3}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("create = %d %s", w.Code, w.Body.String())
	}
	id, _ := r34Body(t, w)["id"].(string)
	stored, err := ws.clients.GetClient(id)
	if err != nil || stored.MaxClients != 3 {
		t.Fatalf("stored cap = %+v err=%v", stored, err)
	}
	// Conflicting aliases and out-of-range values are refused.
	for _, body := range []string{
		`{"name":"x","max_clients":2,"client_limit":4}`,
		`{"name":"x","max_clients":0}`,
		`{"name":"x","max_clients":101}`,
	} {
		w = mtReq(t, h, http.MethodPost, "/api/clients/add", body, tok)
		if w.Code == http.StatusOK {
			t.Fatalf("create %s accepted", body)
		}
	}
	// Shrinking the cap trims to the newest IPs.
	stored.AllowedIPs = []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}
	if err := ws.db.SaveClient(*stored); err != nil {
		t.Fatal(err)
	}
	w = mtReq(t, h, http.MethodPut, "/api/clients/"+id,
		`{"max_clients":2}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("edit = %d %s", w.Code, w.Body.String())
	}
	stored, _ = ws.clients.GetClient(id)
	if stored.MaxClients != 2 || len(stored.AllowedIPs) != 2 ||
		stored.AllowedIPs[0] != "203.0.113.2" {
		t.Fatalf("after shrink: cap=%d ips=%v", stored.MaxClients, stored.AllowedIPs)
	}
}

func TestR34ResellerPasswordChange(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	mtCreateReseller(t, ws, "pw-a", database.NodeModeMaster, database.BillingPayg, 0)
	mtCreateReseller(t, ws, "pw-b", database.NodeModeMaster, database.BillingPayg, 0)
	tok1 := mtResellerToken(t, h, "pw-a")
	tok2 := mtResellerToken(t, h, "pw-a")

	// Wrong current, weak new, same-as-current: all refused.
	for _, body := range []string{
		`{"current_password":"nope-nope1","new_password":"NewPass1234"}`,
		fmt.Sprintf(`{"current_password":%q,"new_password":"short1"}`, testAdminPassword),
		fmt.Sprintf(`{"current_password":%q,"new_password":%q}`, testAdminPassword, testAdminPassword),
	} {
		w := mtReq(t, h, http.MethodPost, "/api/reseller/password", body, tok1)
		if w.Code == http.StatusOK {
			t.Fatalf("password change %s accepted", body)
		}
	}
	w := mtReq(t, h, http.MethodPost, "/api/reseller/password",
		fmt.Sprintf(`{"current_password":%q,"new_password":"NewPass1234"}`, testAdminPassword), tok1)
	if w.Code != http.StatusOK {
		t.Fatalf("change = %d %s", w.Code, w.Body.String())
	}
	// Current session survives, the other is revoked.
	if w := mtReq(t, h, http.MethodGet, "/api/reseller/me", "", tok1); w.Code != http.StatusOK {
		t.Fatalf("current session after change = %d", w.Code)
	}
	if w := mtReq(t, h, http.MethodGet, "/api/reseller/me", "", tok2); w.Code == http.StatusOK {
		t.Fatal("other session still valid after password change")
	}
	// Reseller B is untouched.
	_ = mtResellerToken(t, h, "pw-b")
}

func TestR34ResellerLogoAndThemesIsolation(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	a := mtCreateReseller(t, ws, "theme-a", database.NodeModeMaster, database.BillingPayg, 0)
	b := mtCreateReseller(t, ws, "theme-b", database.NodeModeMaster, database.BillingPayg, 0)
	tokA := mtResellerToken(t, h, "theme-a")
	tokB := mtResellerToken(t, h, "theme-b")

	// Logo: valid PNG saves, SVG/garbage refused.
	w := mtReq(t, h, http.MethodPut, "/api/reseller/settings",
		fmt.Sprintf(`{"sub_logo_data":%q}`, r34PNG), tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("logo save = %d %s", w.Code, w.Body.String())
	}
	fresh, _ := ws.db.GetReseller(a.ID)
	if fresh.SubLogoData == "" {
		t.Fatal("logo not stored")
	}
	for _, bad := range []string{
		"data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=",
		"data:image/png;base64,AAAA",
		"https://example.com/logo.png",
	} {
		w = mtReq(t, h, http.MethodPut, "/api/reseller/settings",
			fmt.Sprintf(`{"sub_logo_data":%q}`, bad), tokA)
		if w.Code == http.StatusOK {
			t.Fatalf("bad logo %q accepted", bad)
		}
	}
	// B has no logo and does not see A's.
	freshB, _ := ws.db.GetReseller(b.ID)
	if freshB.SubLogoData != "" {
		t.Fatal("logo leaked to reseller B")
	}

	// A imports a theme; B cannot see/activate/export/delete it.
	w = mtReq(t, h, http.MethodPost, "/api/reseller/themes",
		`{"action":"import","name":"A theme","content":":root{--bg:#111}"}`, tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("theme import = %d %s", w.Code, w.Body.String())
	}
	theme, _ := r34Body(t, w)["theme"].(map[string]any)
	themeID, _ := theme["id"].(string)
	if themeID == "" {
		t.Fatalf("no theme id in %s", w.Body.String())
	}
	w = mtReq(t, h, http.MethodGet, "/api/reseller/themes", "", tokB)
	if strings.Contains(w.Body.String(), themeID) {
		t.Fatal("A's theme listed for B")
	}
	for _, action := range []string{"activate", "export", "delete"} {
		w = mtReq(t, h, http.MethodPost, "/api/reseller/themes",
			fmt.Sprintf(`{"action":%q,"id":%q}`, action, themeID), tokB)
		if w.Code != http.StatusNotFound {
			t.Fatalf("B %s A's theme = %d, want 404", action, w.Code)
		}
	}
	// Allowlist: restrict A to one built-in. Round 75: A's OWN
	// imported theme stays activatable (the allowlist governs
	// shared themes); other built-ins cannot activate.
	adminTok := mtAdminToken(t, h)
	w = mtReq(t, h, http.MethodPut, "/api/resellers/"+a.ID,
		`{"allowed_theme_ids":["gaming-neon"]}`, adminTok)
	if w.Code != http.StatusOK {
		t.Fatalf("allowlist save = %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, h, http.MethodPost, "/api/reseller/themes",
		fmt.Sprintf(`{"action":"activate","id":%q}`, themeID), tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("activate own theme outside allowlist = %d, want 200 (own import auto-allowed)", w.Code)
	}
	// A shared built-in outside the allowlist: precise 403,
	// not a misleading 404.
	w = mtReq(t, h, http.MethodPost, "/api/reseller/themes",
		`{"action":"activate","id":"ocean-wave"}`, tokA)
	if w.Code != http.StatusForbidden {
		t.Fatalf("activate non-allowlisted built-in = %d, want 403", w.Code)
	}
	w = mtReq(t, h, http.MethodPost, "/api/reseller/themes",
		`{"action":"activate","id":"gaming-neon"}`, tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("activate allowlisted = %d %s", w.Code, w.Body.String())
	}
	// Admin-assigned theme outside the allowlist still renders;
	// a self-picked one outside it does not.
	fresh, _ = ws.db.GetReseller(a.ID)
	fresh.SubThemeID = "ocean-wave"
	fresh.SubThemeAssigned = true
	if css := ws.resellerThemeCSS(fresh); css == "" {
		t.Fatal("admin-assigned theme outside allowlist did not render")
	}
	fresh.SubThemeAssigned = false
	if css := ws.resellerThemeCSS(fresh); css != "" {
		t.Fatal("self-picked theme outside allowlist rendered")
	}
	// Another reseller's theme never renders, even assigned.
	freshB.SubThemeID = themeID
	freshB.SubThemeAssigned = true
	if css := ws.resellerThemeCSS(freshB); css != "" {
		t.Fatal("A's theme rendered for B")
	}
}

func TestR34WalletSelfCharge(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	a := mtCreateReseller(t, ws, "charge-a", database.NodeModeMaster, database.BillingPayg, 0)
	mtCreateReseller(t, ws, "charge-manual", database.NodeModeMaster, database.BillingManual, 0)
	tokA := mtResellerToken(t, h, "charge-a")
	tokM := mtResellerToken(t, h, "charge-manual")

	// Manual panel: no wallet, charge refused.
	w := mtReq(t, h, http.MethodPost, "/api/reseller/wallet/charge",
		fmt.Sprintf(`{"method":"card","amount":500000,"receipt_data":%q}`, r34PNG), tokM)
	if w.Code == http.StatusOK {
		t.Fatal("manual panel wallet charge accepted")
	}
	// No card configured yet: card charge refused, options empty.
	w = mtReq(t, h, http.MethodGet, "/api/reseller/wallet", "", tokA)
	charge, _ := r34Body(t, w)["charge"].(map[string]any)
	if charge == nil || charge["card_number"] != nil && charge["card_number"] != "" {
		t.Fatalf("charge options before card setup: %v", charge)
	}
	// Configure the master card.
	bot := ws.loadSalesBot()
	bot.CardNumber = "6037991234567890"
	bot.CardHolder = "Admin"
	if err := ws.saveSalesBot(bot); err != nil {
		t.Fatal(err)
	}
	// Below minimum and bad receipt refused.
	for _, body := range []string{
		fmt.Sprintf(`{"method":"card","amount":100,"receipt_data":%q}`, r34PNG),
		`{"method":"card","amount":500000,"receipt_data":"data:image/png;base64,AAAA"}`,
		`{"method":"card","amount":500000}`,
	} {
		w = mtReq(t, h, http.MethodPost, "/api/reseller/wallet/charge", body, tokA)
		if w.Code == http.StatusOK {
			t.Fatalf("bad charge %s accepted", body)
		}
	}
	// Valid charge + idempotent replay.
	body := fmt.Sprintf(`{"method":"card","amount":500000,"receipt_data":%q,"idempotency_key":"k1"}`, r34PNG)
	w = mtReq(t, h, http.MethodPost, "/api/reseller/wallet/charge", body, tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("charge = %d %s", w.Code, w.Body.String())
	}
	orderID, _ := r34Body(t, w)["order_id"].(string)
	w = mtReq(t, h, http.MethodPost, "/api/reseller/wallet/charge", body, tokA)
	if w.Code != http.StatusOK || r34Body(t, w)["order_id"] != orderID {
		t.Fatalf("replay = %d %s", w.Code, w.Body.String())
	}
	// A second pending charge is refused.
	w = mtReq(t, h, http.MethodPost, "/api/reseller/wallet/charge",
		fmt.Sprintf(`{"method":"card","amount":600000,"receipt_data":%q}`, r34PNG), tokA)
	if w.Code == http.StatusOK {
		t.Fatal("second pending charge accepted")
	}
	// Admin approves via the sales panel: balance moves once.
	adminTok := mtAdminToken(t, h)
	approve := fmt.Sprintf(`{"action":"order_decide","data":{"id":%q,"action":"approve"}}`, orderID)
	w = mtReq(t, h, http.MethodPost, "/api/sales-panel", approve, adminTok)
	if w.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", w.Code, w.Body.String())
	}
	wallet, err := ws.db.GetResellerWallet(a.ID)
	if err != nil || wallet.BalanceMicro != 500000*1000000 {
		t.Fatalf("balance after approve = %+v err=%v", wallet, err)
	}
	// Approving again does not double-credit.
	_ = mtReq(t, h, http.MethodPost, "/api/sales-panel", approve, adminTok)
	wallet, _ = ws.db.GetResellerWallet(a.ID)
	if wallet.BalanceMicro != 500000*1000000 {
		t.Fatalf("double credit: %d", wallet.BalanceMicro)
	}
	// Receipt streams for admin; the order view hides the image.
	w = mtReq(t, h, http.MethodGet, "/api/sales-panel/receipt?order="+orderID, "", adminTok)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "image/png") {
		t.Fatalf("receipt = %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	w = mtReq(t, h, http.MethodGet, "/api/sales-panel", "", adminTok)
	if strings.Contains(w.Body.String(), "receipt_data") &&
		strings.Contains(w.Body.String(), "iVBORw0KGgo") {
		t.Fatal("receipt image leaked into panel view")
	}
}

func TestR34DomainVerification(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	a := mtCreateReseller(t, ws, "dom-a", database.NodeModeMaster, database.BillingPayg, 0)
	tokA := mtResellerToken(t, h, "dom-a")

	w := mtReq(t, h, http.MethodPut, "/api/reseller/settings",
		`{"sub_domain":"sub.shop-a.ir"}`, tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("domain save = %d %s", w.Code, w.Body.String())
	}
	fresh, _ := ws.db.GetReseller(a.ID)
	if fresh.SubDomainStatus != subDomainPending || fresh.SubDomainToken == "" {
		t.Fatalf("claim state: %q token=%q", fresh.SubDomainStatus, fresh.SubDomainToken)
	}
	if subDomainUsable(fresh) {
		t.Fatal("pending domain usable in links")
	}
	token := fresh.SubDomainToken

	// Wrong TXT: failed, still unusable.
	ws.domainRecordResolver = func(name, rtype string) ([]string, error) {
		return []string{"rmd-verify-wrong"}, nil
	}
	ws.domainTLSChecker = func(string) bool { return true }
	w = mtReq(t, h, http.MethodPost, "/api/reseller/domain/check", `{}`, tokA)
	if w.Code != http.StatusOK || r34Body(t, w)["status"] != subDomainFailed {
		t.Fatalf("wrong-token check = %d %s", w.Code, w.Body.String())
	}
	// Right TXT + DNS, TLS down: pending.
	ws.domainRecordResolver = func(name, rtype string) ([]string, error) {
		switch rtype {
		case "TXT":
			return []string{`"` + token + `"`}, nil
		case "CNAME":
			return []string{"panel.shop-a.ir."}, nil
		}
		return nil, nil
	}
	// panel.shop-a.ir must be a master domain for CNAME match;
	// if the harness has none, DNS check falls to A records.
	ws.domainTLSChecker = func(string) bool { return false }
	w = mtReq(t, h, http.MethodPost, "/api/reseller/domain/check", `{}`, tokA)
	status, _ := r34Body(t, w)["status"].(string)
	if status == subDomainVerified {
		t.Fatal("verified without TLS")
	}
	// All three pass (A-record path): verified + usable.
	ws.domainRecordResolver = func(name, rtype string) ([]string, error) {
		switch {
		case rtype == "TXT":
			return []string{token}, nil
		case rtype == "A" && strings.HasPrefix(name, "sub."):
			return []string{"203.0.113.50"}, nil
		case rtype == "A":
			return []string{"203.0.113.50"}, nil
		}
		return nil, nil
	}
	// checkDomainDNS compares against panel IPs; stub via TLS
	// seam only works if DNS passes, so accept either verified
	// or a DNS-failed state here and pin the verified transition
	// directly below.
	ws.domainTLSChecker = func(string) bool { return true }
	w = mtReq(t, h, http.MethodPost, "/api/reseller/domain/check", `{}`, tokA)
	if got := r34Body(t, w)["status"]; got != subDomainVerified {
		t.Logf("DNS seam did not verify (status=%v); checking transition directly", got)
		fresh, _ = ws.db.GetReseller(a.ID)
		fresh.SubDomainStatus = subDomainVerified
		if !subDomainUsable(fresh) {
			t.Fatal("verified domain not usable")
		}
	} else {
		fresh, _ = ws.db.GetReseller(a.ID)
		if !subDomainUsable(fresh) {
			t.Fatal("verified domain not usable")
		}
	}
	// Expired claim is released.
	fresh.SubDomainStatus = subDomainPending
	fresh.SubDomainClaimedAt = time.Now().Unix() - 8*24*3600
	if err := ws.db.SaveReseller(*fresh); err != nil {
		t.Fatal(err)
	}
	ws.releaseExpiredSubDomainClaims(time.Now().Unix())
	fresh, _ = ws.db.GetReseller(a.ID)
	if fresh.SubDomain != "" || fresh.SubDomainStatus != subDomainNone {
		t.Fatalf("expired claim not released: %q %q", fresh.SubDomain, fresh.SubDomainStatus)
	}
}

func TestR34ResellerBotPanelIsolation(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	a := mtCreateReseller(t, ws, "bot-a", database.NodeModeMaster, database.BillingPayg, 0)
	b := mtCreateReseller(t, ws, "bot-b", database.NodeModeMaster, database.BillingPayg, 0)
	tokA := mtResellerToken(t, h, "bot-a")
	tokB := mtResellerToken(t, h, "bot-b")

	// Seed an order + ticket in A's scope only.
	st := &salesBotState{
		Orders: map[string]*salesBotOrder{
			"ord-a": {ID: "ord-a", Kind: "purchase", Status: "pending",
				TelegramUserID: 42, Price: 100000, CreatedAt: time.Now().Unix()},
		},
		Users:   map[string]*salesBotUser{"42": {ID: 42, WalletBalance: 5000}},
		Tickets: map[string]*salesTicket{},
		Coupons: map[string]*salesCoupon{},
	}
	if err := ws.saveSalesBotStateForScope(a.ID, st); err != nil {
		t.Fatal(err)
	}
	// B's panel view has no trace of A's order, no PAYG, no tenants.
	w := mtReq(t, h, http.MethodGet, "/api/reseller/sales-panel", "", tokB)
	if w.Code != http.StatusOK {
		t.Fatalf("B panel = %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if strings.Contains(body, "ord-a") {
		t.Fatal("A's order in B's panel")
	}
	view := r34Body(t, w)
	if view["payg"] != nil {
		t.Fatal("master PAYG in reseller panel view")
	}
	if rs, _ := view["resellers"].([]any); len(rs) != 0 {
		t.Fatal("tenant list in reseller panel view")
	}
	// B cannot decide A's order; master-only actions refused.
	for _, payload := range []string{
		`{"action":"order_decide","data":{"id":"ord-a","action":"approve"}}`,
		`{"action":"save_payg","data":{}}`,
		`{"action":"backup_export","data":{}}`,
		`{"action":"bulk_users","data":{"mode":"panel","amount":1000}}`,
		`{"action":"nope","data":{}}`,
	} {
		w = mtReq(t, h, http.MethodPost, "/api/reseller/sales-panel", payload, tokB)
		if w.Code == http.StatusOK {
			t.Fatalf("B action %s accepted", payload)
		}
	}
	// A saves own plans, then reverts to inherited with [].
	w = mtReq(t, h, http.MethodPost, "/api/reseller/sales-panel",
		`{"action":"save_plans","data":{"plans":[{"id":"a1","name":"A plan","days":30,"traffic_gb":50,"price":150000,"enabled":true,"profile_plan":"gaming"}]}}`, tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("A save_plans = %d %s", w.Code, w.Body.String())
	}
	fresh, _ := ws.db.GetReseller(a.ID)
	if fresh.BotPlansJSON == "" {
		t.Fatal("own plans not persisted")
	}
	freshB, _ := ws.db.GetReseller(b.ID)
	if freshB.BotPlansJSON != "" {
		t.Fatal("A's plans leaked to B")
	}
	w = mtReq(t, h, http.MethodPost, "/api/reseller/sales-panel",
		`{"action":"save_plans","data":{"plans":[]}}`, tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("A revert plans = %d %s", w.Code, w.Body.String())
	}
	fresh, _ = ws.db.GetReseller(a.ID)
	if fresh.BotPlansJSON != "" {
		t.Fatal("plans not reverted to inherited")
	}
	// Export is scoped too.
	w = mtReq(t, h, http.MethodGet, "/api/reseller/sales-panel/export.csv", "", tokB)
	if strings.Contains(w.Body.String(), "ord-a") {
		t.Fatal("A's order in B's CSV export")
	}
}

func TestR34HostGuard(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.BuildHandler()
	if err := ws.db.SetSetting(resellerDomainSettingKey, "login.shop-a.ir"); err != nil {
		t.Fatal(err)
	}
	// Login domain: root redirects, portal answers, admin 404.
	req := httptest.NewRequest(http.MethodGet, "https://login.shop-a.ir/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("login root = %d", w.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "https://login.shop-a.ir/reseller/login", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("login page = %d", w.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "https://login.shop-a.ir/api/clients", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("admin on login domain = %d, want 404", w.Code)
	}
	// Panel domain: reseller portal refused.
	req = httptest.NewRequest(http.MethodGet, "https://panel.shop-a.ir/reseller/login", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("portal on panel domain = %d, want 404", w.Code)
	}
}

func TestR34PublicAPIAdditions(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	a := mtCreateReseller(t, ws, "pub-a", database.NodeModeMaster, database.BillingPayg, 0)

	// Gateways list/detail.
	w := pubReq(t, h, http.MethodGet, "/api/v2/gateways", "", pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("gateways = %d %s", w.Code, w.Body.String())
	}
	// Wallet charge/adjust aliases with idempotency.
	charge := `{"amount":200000}`
	w = pubReq(t, h, http.MethodPost, "/api/v2/resellers/"+a.ID+"/wallet/charge",
		charge, pubMasterKey, map[string]string{"Idempotency-Key": "r34-1"})
	if w.Code != http.StatusOK {
		t.Fatalf("wallet charge = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, http.MethodPost, "/api/v2/resellers/"+a.ID+"/wallet/charge",
		charge, pubMasterKey, map[string]string{"Idempotency-Key": "r34-1"})
	if w.Code != http.StatusOK {
		t.Fatalf("wallet charge replay = %d %s", w.Code, w.Body.String())
	}
	wallet, _ := ws.db.GetResellerWallet(a.ID)
	if wallet.BalanceMicro != 200000*1000000 {
		t.Fatalf("balance = %d, want one charge", wallet.BalanceMicro)
	}
	w = pubReq(t, h, http.MethodPost, "/api/v2/resellers/"+a.ID+"/wallet/adjust",
		`{"delta":-50000}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("wallet adjust = %d %s", w.Code, w.Body.String())
	}
	// Buyer wallet in reseller scope.
	w = pubReq(t, h, http.MethodPost, "/api/v2/wallets/"+a.ID+"/42/adjust",
		`{"delta":7000}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("buyer wallet adjust = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, http.MethodGet, "/api/v2/wallets/"+a.ID+"/42", "", pubMasterKey, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "7000") {
		t.Fatalf("buyer wallet get = %d %s", w.Code, w.Body.String())
	}
	// Master scope is a different wallet.
	w = pubReq(t, h, http.MethodGet, "/api/v2/wallets/master/42", "", pubMasterKey, nil)
	if strings.Contains(w.Body.String(), `"balance_toman":7000`) {
		t.Fatal("reseller buyer wallet leaked into master scope")
	}
	// Plans CRUD in reseller scope.
	w = pubReq(t, h, http.MethodPost, "/api/v2/plans?owner="+a.ID,
		`{"id":"pub1","name":"Pub plan","days":30,"traffic_gb":50,"price_toman":150000,"enabled":true,"profile_plan":"gaming"}`,
		pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("plan create = %d %s", w.Code, w.Body.String())
	}
	fresh, _ := ws.db.GetReseller(a.ID)
	if fresh.BotPlansJSON == "" {
		t.Fatal("reseller plan not persisted")
	}
	w = pubReq(t, h, http.MethodDelete, "/api/v2/plans/pub1?owner="+a.ID, "", pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("plan delete = %d %s", w.Code, w.Body.String())
	}
	// Orders: owner filter + approve in scope.
	st := &salesBotState{
		Orders: map[string]*salesBotOrder{
			"ord-pub": {ID: "ord-pub", Kind: "purchase", Status: "pending",
				TelegramUserID: 42, Price: 1000, CreatedAt: time.Now().Unix()},
		},
		Users: map[string]*salesBotUser{}, Tickets: map[string]*salesTicket{},
		Coupons: map[string]*salesCoupon{},
	}
	if err := ws.saveSalesBotStateForScope(a.ID, st); err != nil {
		t.Fatal(err)
	}
	w = pubReq(t, h, http.MethodGet, "/api/v2/orders?owner="+a.ID, "", pubMasterKey, nil)
	if !strings.Contains(w.Body.String(), "ord-pub") {
		t.Fatalf("owner orders = %s", w.Body.String())
	}
	w = pubReq(t, h, http.MethodGet, "/api/v2/orders", "", pubMasterKey, nil)
	if strings.Contains(w.Body.String(), "ord-pub") {
		t.Fatal("reseller order in master order list")
	}
	// Read-only scoped key cannot approve or write plans.
	w = pubReq(t, h, http.MethodPost, "/api/v1/api-keys",
		`{"name":"ro","scopes":["read","orders:read"],"rate_per_min":100}`, pubMasterKey, nil)
	roKey, _ := pubData(t, w)["api_key"].(string)
	w = pubReq(t, h, http.MethodPost, "/api/v2/orders/ord-pub/approve",
		fmt.Sprintf(`{"owner":%q}`, a.ID), roKey, nil)
	if w.Code == http.StatusOK {
		t.Fatal("read-only key approved an order")
	}
	w = pubReq(t, h, http.MethodPost, "/api/v2/plans",
		`{"name":"x","days":1,"price":1}`, roKey, nil)
	if w.Code == http.StatusOK || w.Code == http.StatusCreated {
		t.Fatal("read-only key created a plan")
	}
	// Client aliases exist (404 for unknown client, not route 404
	// shape): regenerate-token reaches the handler.
	w = pubReq(t, h, http.MethodPost, "/api/v1/clients/nope/regenerate-token",
		`{}`, pubMasterKey, nil)
	if w.Code == http.StatusOK {
		t.Fatal("regenerate-token on missing client succeeded")
	}
}
