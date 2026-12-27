package web

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Regression tests for the 1.0.43 backend audit fixes: gateway
// bumps on every mutation surface, live DoH tokens, reseller
// client edit/toggle validation, wallet action arity, TOTP spend,
// reseller logout, cascade cleanup, default-node save errors,
// heartbeat logging surface and reseller settings errors.

func seedGatewayNode(t *testing.T, ws *WebServer, gwID, nodeID string) {
	t.Helper()
	now := time.Now().Unix()
	if err := ws.db.SaveGateway(database.Gateway{
		ID: gwID, Name: gwID, Enabled: true, ConfigVersion: 1,
		ApprovalStatus: database.GatewayApproved, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveLogicalNode(database.LogicalNode{
		ID: nodeID, GatewayID: gwID, TenantID: "tenant-" + nodeID,
		Name: nodeID, Enabled: true, Plan: "gaming", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
}

func gatewayVersion(t *testing.T, ws *WebServer, gwID string) int64 {
	t.Helper()
	g, err := ws.db.GetGateway(gwID)
	if err != nil || g == nil {
		t.Fatalf("gateway %s: %v", gwID, err)
	}
	return g.ConfigVersion
}

type fakeDoHTokens struct{ tokens []string }

func (f *fakeDoHTokens) SetDoHTokens(tokens []string) { f.tokens = tokens }

func TestDoHTokensLiveApplyAndValidation(t *testing.T) {
	ws, h, tok, cleanup := authedServer(t)
	defer cleanup()
	fake := &fakeDoHTokens{}
	ws.SetDoHTokenSetter(fake)

	w := postJSON(t, h, "/api/config/access", `{"doh_tokens":["  alpha  ","beta"]}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("save tokens = %d %s", w.Code, w.Body.String())
	}
	if len(fake.tokens) != 2 || fake.tokens[0] != "alpha" || fake.tokens[1] != "beta" {
		t.Fatalf("live tokens = %v, want trimmed [alpha beta]", fake.tokens)
	}
	// Removed token dies immediately.
	w = postJSON(t, h, "/api/config/access", `{"doh_tokens":["beta"]}`, tok)
	if w.Code != http.StatusOK || len(fake.tokens) != 1 || fake.tokens[0] != "beta" {
		t.Fatalf("remove token = %d live=%v", w.Code, fake.tokens)
	}
	for name, body := range map[string]string{
		"empty":     `{"doh_tokens":[""]}`,
		"blank":     `{"doh_tokens":["   "]}`,
		"duplicate": `{"doh_tokens":["x"," x "]}`,
		"too long":  `{"doh_tokens":["` + strings.Repeat("a", maxDoHTokenSize+1) + `"]}`,
	} {
		if w := postJSON(t, h, "/api/config/access", body, tok); w.Code != http.StatusBadRequest {
			t.Errorf("%s token = %d, want 400 — %s", name, w.Code, w.Body.String())
		}
	}
	many := make([]string, maxDoHTokens+1)
	for i := range many {
		many[i] = fmt.Sprintf("tok-%d", i)
	}
	body := `{"doh_tokens":["` + strings.Join(many, `","`) + `"]}`
	if w := postJSON(t, h, "/api/config/access", body, tok); w.Code != http.StatusBadRequest {
		t.Errorf("too many tokens = %d, want 400", w.Code)
	}
	if got := ws.loadAccessConfig().DoHTokens; len(got) != 1 || got[0] != "beta" {
		t.Errorf("stored tokens after refusals = %v, want [beta]", got)
	}
}

func TestDoHTokenSaveFailureIs500(t *testing.T) {
	ws, h, tok, cleanup := authedServer(t)
	defer cleanup()
	fake := &fakeDoHTokens{tokens: []string{"old"}}
	ws.SetDoHTokenSetter(fake)
	_ = ws.db.Close() // every save now fails
	w := postJSON(t, h, "/api/config/access", `{"doh_tokens":["new"]}`, tok)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("save failure = %d, want 500 — %s", w.Code, w.Body.String())
	}
	if len(fake.tokens) != 1 || fake.tokens[0] != "old" {
		t.Errorf("live tokens changed on failed save: %v", fake.tokens)
	}
}

func TestDashboardDeleteBumpsAfterDeleteAndClosesBilling(t *testing.T) {
	ws, h, tok, cleanup := authedServer(t)
	defer cleanup()
	seedGatewayNode(t, ws, "gw-del", "node-del")
	reseller := mtCreateReseller(t, ws, "del-owner", database.NodeModeMaster, database.BillingPayg, 0)
	client := mtClient(t, ws, reseller.ID, "node-del", true)
	now := time.Now().Unix()
	if err := ws.db.SaveResellerUserBilling(database.ResellerUserBilling{
		UserID: client.ID, ResellerID: reseller.ID, StartedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	// Fund the wallet so billing settlement does not also flip
	// suspension (which bumps every gateway on its own).
	if wallet, err := ws.db.GetResellerWallet(reseller.ID); err == nil && wallet != nil {
		wallet.BalanceMicro = 1 << 40
		_ = ws.db.SaveResellerWallet(*wallet)
	}
	ws.clients.Reload()
	before := gatewayVersion(t, ws, "gw-del")
	w := mtReq(t, h, http.MethodDelete, "/api/clients/"+client.ID, "", tok)
	if w.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", w.Code, w.Body.String())
	}
	if _, err := ws.db.GetClientRaw(client.ID); err == nil {
		t.Error("client still stored after delete")
	}
	// Round 11: the segment is ended and KEPT (unbilled debt),
	// not deleted with the client.
	seg, err := ws.db.GetResellerUserBilling(client.ID)
	if err != nil || seg == nil || seg.EndedAt == 0 {
		t.Errorf("reseller billing after admin delete = %+v, %v; want ended segment kept", seg, err)
	}
	if got := gatewayVersion(t, ws, "gw-del"); got != before+1 {
		t.Errorf("gateway version = %d, want %d (bump after delete)", got, before+1)
	}
}

func TestDashboardBumpFailureIs500(t *testing.T) {
	ws, h, tok, cleanup := authedServer(t)
	defer cleanup()
	// Node exists, its gateway does not: the bump must fail loudly.
	now := time.Now().Unix()
	if err := ws.db.SaveLogicalNode(database.LogicalNode{
		ID: "node-orphan", GatewayID: "gw-missing", TenantID: "tenant-orphan",
		Name: "orphan", Enabled: true, Plan: "gaming", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	client := mtClient(t, ws, "", "node-orphan", true)
	ws.clients.Reload()
	w := postJSON(t, h, "/api/clients/toggle",
		fmt.Sprintf(`{"id":%q,"enabled":false}`, client.ID), tok)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("toggle with failing bump = %d, want 500 — %s", w.Code, w.Body.String())
	}
}

func TestLogicalNodeValidation(t *testing.T) {
	ws, h, tok, cleanup := authedServer(t)
	defer cleanup()
	seedGatewayNode(t, ws, "gw-val", "node-val")
	create := func(body string) int {
		return postJSON(t, h, "/api/nodes/logical", body, tok).Code
	}
	if code := create(`{"gateway_id":"gw-val","name":"bad-sni","sni_domains":["not a domain!"]}`); code != http.StatusBadRequest {
		t.Errorf("invalid sni create = %d, want 400", code)
	}
	if code := create(`{"gateway_id":"gw-val","name":"bad-ip","registered_user_ips":["999.1.1.1"]}`); code != http.StatusBadRequest {
		t.Errorf("invalid ip create = %d, want 400", code)
	}
	w := postJSON(t, h, "/api/nodes/logical",
		`{"gateway_id":"gw-val","name":"good","sni_domains":["Example.COM.","example.com"],"registered_user_ips":["198.51.100.10/24","203.0.113.10"]}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("valid create = %d %s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	if sni, _ := body["sni_domains"].([]any); len(sni) != 1 || sni[0] != "example.com" {
		t.Errorf("normalised sni = %v", body["sni_domains"])
	}
	if ips, _ := body["registered_user_ips"].([]any); len(ips) != 2 || ips[0] != "198.51.100.0/24" {
		t.Errorf("normalised ips = %v", body["registered_user_ips"])
	}
	// Edit with invalid values is refused and keeps the old ones.
	w = mtReq(t, h, http.MethodPut, "/api/nodes/logical/node-val",
		`{"sni_domains":["bad_domain"]}`, tok)
	if w.Code != http.StatusBadRequest {
		t.Errorf("invalid sni edit = %d, want 400 — %s", w.Code, w.Body.String())
	}
	w = mtReq(t, h, http.MethodPut, "/api/nodes/logical/node-val",
		`{"registered_user_ips":["10.0.0.0/33"]}`, tok)
	if w.Code != http.StatusBadRequest {
		t.Errorf("invalid cidr edit = %d, want 400 — %s", w.Code, w.Body.String())
	}
}

func TestPublicWalletActionAndAdjustArity(t *testing.T) {
	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	reseller := mtCreateReseller(t, ws, "wallet-owner", database.NodeModeMaster, database.BillingPayg, 0)
	for _, body := range []string{
		`{"action":"foo","amount":1000}`,
		`{"amount":1000}`,
		`{"action":"","amount":1000}`,
	} {
		w := pubReq(t, h, "POST", "/api/v1/resellers/"+reseller.ID+"/wallet", body, pubMasterKey, nil)
		if w.Code != http.StatusBadRequest {
			t.Errorf("reseller wallet %s = %d, want 400 — %s", body, w.Code, w.Body.String())
		}
	}
	w := pubReq(t, h, "POST", "/api/v1/resellers/"+reseller.ID+"/wallet",
		`{"action":"credit","amount":1000,"order_id":"w1"}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("credit = %d %s", w.Code, w.Body.String())
	}
	// /wallet/adjust/adjust is not the adjust route.
	w = pubReq(t, h, "POST", "/api/v2/wallet/adjust/adjust",
		`{"user_id":424242,"delta":5000}`, pubMasterKey, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("/wallet/adjust/adjust = %d, want 404 — %s", w.Code, w.Body.String())
	}
	// Invalid bot-wallet action is refused, not treated as credit.
	w = pubReq(t, h, "POST", "/api/v2/wallet/adjust",
		`{"user_id":424242,"amount":5000,"action":"foo"}`, pubMasterKey, nil)
	if w.Code != http.StatusBadRequest {
		t.Errorf("bot wallet bad action = %d, want 400 — %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v2/wallet/424242", "", pubMasterKey, nil)
	if got := pubData(t, w)["balance_toman"]; got != float64(0) {
		t.Errorf("balance after refused adjusts = %v, want 0", got)
	}
}

func TestResellerClientToggleRenewEditValidation(t *testing.T) {
	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	seedGatewayNode(t, ws, "gw-a", "node-a")
	seedGatewayNode(t, ws, "gw-b", "node-b")
	reseller := mtCreateReseller(t, ws, "edit-owner", database.NodeModeMaster, database.BillingLegacy, 0)
	reseller.AllowedNodeIDs = []string{"node-a", "node-b"}
	reseller.TrafficCapBytes = 10 * 1024 * 1024 * 1024
	if err := ws.db.SaveReseller(*reseller); err != nil {
		t.Fatal(err)
	}
	client := mtClient(t, ws, reseller.ID, "node-a", true)
	client.TrafficLimitGB = 5
	client.Note = "keep-me"
	if err := ws.db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	ws.clients.Reload()
	rtok := mtResellerToken(t, h, "edit-owner")
	base := "/api/reseller/clients/" + client.ID

	// Toggle: malformed body and missing enabled are 400, no change.
	if w := postJSON(t, h, base+"/toggle", `{bad`, rtok); w.Code != http.StatusBadRequest {
		t.Errorf("toggle bad json = %d, want 400", w.Code)
	}
	if w := postJSON(t, h, base+"/toggle", `{}`, rtok); w.Code != http.StatusBadRequest {
		t.Errorf("toggle without enabled = %d, want 400", w.Code)
	}
	if raw, _ := ws.db.GetClientRaw(client.ID); raw == nil || !raw.Enabled {
		t.Error("refused toggle changed the client")
	}
	// Renew: malformed body is 400.
	if w := postJSON(t, h, base+"/renew", `{bad`, rtok); w.Code != http.StatusBadRequest {
		t.Errorf("renew bad json = %d, want 400", w.Code)
	}
	// Edit omitting traffic/note keeps them; moving nodes bumps both.
	verA, verB := gatewayVersion(t, ws, "gw-a"), gatewayVersion(t, ws, "gw-b")
	w := mtReq(t, h, http.MethodPut, base, `{"node_id":"node-b"}`, rtok)
	if w.Code != http.StatusOK {
		t.Fatalf("edit move = %d %s", w.Code, w.Body.String())
	}
	raw, _ := ws.db.GetClientRaw(client.ID)
	if raw.TrafficLimitGB != 5 || raw.Note != "keep-me" {
		t.Errorf("omitted fields cleared: traffic=%v note=%q", raw.TrafficLimitGB, raw.Note)
	}
	if gatewayVersion(t, ws, "gw-a") != verA+1 || gatewayVersion(t, ws, "gw-b") != verB+1 {
		t.Errorf("move bumps: gw-a %d->%d gw-b %d->%d, want both +1",
			verA, gatewayVersion(t, ws, "gw-a"), verB, gatewayVersion(t, ws, "gw-b"))
	}
	// Edit beyond the traffic cap is refused like create.
	w = mtReq(t, h, http.MethodPut, base, `{"traffic_limit_gb":50}`, rtok)
	if w.Code != http.StatusBadRequest {
		t.Errorf("edit over cap = %d, want 400 — %s", w.Code, w.Body.String())
	}
	// Negative traffic is refused too.
	w = mtReq(t, h, http.MethodPut, base, `{"traffic_limit_gb":-1}`, rtok)
	if w.Code != http.StatusBadRequest {
		t.Errorf("edit negative traffic = %d, want 400", w.Code)
	}
}

func TestResellerSettingsThemeAndLockErrors(t *testing.T) {
	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	reseller := mtCreateReseller(t, ws, "brand-owner", database.NodeModeMaster, database.BillingLegacy, 0)
	reseller.BrandName = "LockedBrand"
	reseller.SubLocked = true
	if err := ws.db.SaveReseller(*reseller); err != nil {
		t.Fatal(err)
	}
	rtok := mtResellerToken(t, h, "brand-owner")
	// Unknown theme: explicit 400.
	w := mtReq(t, h, http.MethodPut, "/api/reseller/settings",
		`{"sub_theme_id":"no-such-theme"}`, rtok)
	if w.Code != http.StatusBadRequest {
		t.Errorf("bad theme = %d, want 400 — %s", w.Code, w.Body.String())
	}
	// Brand change under lock: explicit error, value unchanged.
	w = mtReq(t, h, http.MethodPut, "/api/reseller/settings",
		`{"brand_name":"NewBrand"}`, rtok)
	if w.Code != http.StatusForbidden {
		t.Errorf("locked brand change = %d, want 403 — %s", w.Code, w.Body.String())
	}
	if stored, _ := ws.db.GetReseller(reseller.ID); stored.BrandName != "LockedBrand" {
		t.Errorf("locked brand changed to %q", stored.BrandName)
	}
	// Bot-only save under lock still works.
	w = mtReq(t, h, http.MethodPut, "/api/reseller/settings",
		`{"bot_support":"@help"}`, rtok)
	if w.Code != http.StatusOK {
		t.Errorf("bot-only save under lock = %d — %s", w.Code, w.Body.String())
	}
}

func TestResellerLogoutAllowed(t *testing.T) {
	if !roleAllowed(roleReseller, http.MethodPost, "/api/auth/logout") {
		t.Fatal("reseller role cannot logout")
	}
	if roleAllowed(roleReseller, http.MethodGet, "/api/clients") {
		t.Fatal("reseller role reached a dashboard route")
	}
	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	mtCreateReseller(t, ws, "logout-owner", database.NodeModeMaster, database.BillingLegacy, 0)
	rtok := mtResellerToken(t, h, "logout-owner")
	w := postJSON(t, h, "/api/auth/logout", `{}`, rtok)
	if w.Code != http.StatusOK {
		t.Fatalf("reseller logout = %d — %s", w.Code, w.Body.String())
	}
	if ws.sessions.Validate(rtok) {
		t.Error("reseller session survived logout")
	}
}

func TestDeleteResellerClearsSalesStateAndPrunesNodes(t *testing.T) {
	ws, h, tok, cleanup := authedServer(t)
	defer cleanup()
	seedGatewayNode(t, ws, "gw-own", "node-own")
	owner := mtCreateReseller(t, ws, "gone-owner", database.NodeModeOwn, database.BillingLegacy, 0)
	other := mtCreateReseller(t, ws, "stay-owner", database.NodeModeMaster, database.BillingLegacy, 0)
	// Owner's gateway + another reseller assigned its node.
	g, _ := ws.db.GetGateway("gw-own")
	g.OwnerResellerID = owner.ID
	if err := ws.db.SaveGateway(*g); err != nil {
		t.Fatal(err)
	}
	other.AllowedNodeIDs = []string{"node-own", "node-keep"}
	if err := ws.db.SaveReseller(*other); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SetSetting(salesBotStateKey(owner.ID), map[string]any{
		"users": map[string]any{"1": map[string]any{"telegram_user_id": 1}},
	}); err != nil {
		t.Fatal(err)
	}
	w := mtReq(t, h, http.MethodDelete, "/api/resellers/"+owner.ID, "", tok)
	if w.Code != http.StatusOK {
		t.Fatalf("delete reseller = %d %s", w.Code, w.Body.String())
	}
	st := ws.loadSalesBotStateForScope(owner.ID)
	if len(st.Users) != 0 || len(st.Orders) != 0 {
		t.Errorf("sales state survived reseller delete: users=%d orders=%d", len(st.Users), len(st.Orders))
	}
	stored, _ := ws.db.GetReseller(other.ID)
	if len(stored.AllowedNodeIDs) != 1 || stored.AllowedNodeIDs[0] != "node-keep" {
		t.Errorf("allowed nodes not pruned: %v", stored.AllowedNodeIDs)
	}
}

func TestDeleteGatewayAndLogicalPruneAllowedNodes(t *testing.T) {
	ws, h, tok, cleanup := authedServer(t)
	defer cleanup()
	seedGatewayNode(t, ws, "gw-p1", "node-p1")
	seedGatewayNode(t, ws, "gw-p2", "node-p2")
	reseller := mtCreateReseller(t, ws, "prune-owner", database.NodeModeMaster, database.BillingLegacy, 0)
	reseller.AllowedNodeIDs = []string{"node-p1", "node-p2", "node-keep"}
	if err := ws.db.SaveReseller(*reseller); err != nil {
		t.Fatal(err)
	}
	if w := mtReq(t, h, http.MethodDelete, "/api/nodes/logical/node-p1", "", tok); w.Code != http.StatusOK {
		t.Fatalf("delete logical = %d %s", w.Code, w.Body.String())
	}
	if w := mtReq(t, h, http.MethodDelete, "/api/nodes/gateways/gw-p2", "", tok); w.Code != http.StatusOK {
		t.Fatalf("delete gateway = %d %s", w.Code, w.Body.String())
	}
	stored, _ := ws.db.GetReseller(reseller.ID)
	if len(stored.AllowedNodeIDs) != 1 || stored.AllowedNodeIDs[0] != "node-keep" {
		t.Errorf("allowed nodes = %v, want [node-keep]", stored.AllowedNodeIDs)
	}
}

func TestDefaultNodeSaveFailureIsNotFalseSuccess(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	ws.dnsCfg = &database.DNSSettings{Enabled: true}
	ws.sniCfg = &database.SNIProxySettings{Enabled: true}
	if g := ws.ensureDefaultNode(now); g == nil {
		t.Fatal("default node not ensured")
	}
	_ = ws.db.Close() // every persist now fails
	if err := ws.setDefaultNodeEnabled(false, true, now); err == nil {
		t.Fatal("disable with failing saves reported success")
	}
	if !ws.dnsCfg.Enabled || !ws.sniCfg.Enabled {
		t.Error("in-memory settings flipped despite failed save")
	}
}

func TestTOTPEnableDisableSpendCode(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.SetAuthSettings(&database.AuthSettings{})
	h := ws.buildAdminHandler()
	tok := bearerFor(t, h)
	// Round 27: codes below are derived from successive
	// totpStepStart() calls; crossing a 30s boundary mid-test
	// (slow race-detector runs) made enable/login/disable codes
	// collide or age out. Start with most of a step left.
	if rem := time.Now().Unix() % 30; rem > 20 {
		time.Sleep(time.Duration(31-rem) * time.Second)
	}
	secret := enrollAndEnable(t, h, tok)
	enableCode := codeFor(t, secret, totpStepStart().Add(-30*time.Second))
	if ws.totpReplay.spendFor("admin", enableCode) {
		t.Fatal("enable code was not spent; it can be replayed at login")
	}
	if w := loginWithCode(t, h, "admin", testAdminPassword, enableCode); w.Code != http.StatusUnauthorized {
		t.Fatalf("login replaying enable code = %d, want 401 — %s", w.Code, w.Body.String())
	}
	// Fresh code (next step, inside the ±1 window) logs in, then a
	// different fresh code disables — and is spent by the disable.
	loginCode := codeFor(t, secret, totpStepStart().Add(30*time.Second))
	w := loginWithCode(t, h, "admin", testAdminPassword, loginCode)
	if w.Code != http.StatusOK {
		t.Fatalf("login with fresh code = %d — %s", w.Code, w.Body.String())
	}
	tok, _ = decodeBody(t, w)["token"].(string)
	disableCode := codeFor(t, secret, totpStepStart())
	w = postJSON(t, h, "/api/auth/2fa/disable",
		`{"username":"admin","current_password":"`+testAdminPassword+`","code":"`+disableCode+`"}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("disable = %d — %s", w.Code, w.Body.String())
	}
	if ws.totpReplay.spendFor("admin", disableCode) {
		t.Fatal("disable code was not spent")
	}
}
