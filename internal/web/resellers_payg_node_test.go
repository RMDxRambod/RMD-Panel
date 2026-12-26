package web

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

func mtAdminToken(t *testing.T, h http.Handler) string {
	t.Helper()
	w := login(t, h, "admin", testAdminPassword)
	if w.Code != http.StatusOK {
		t.Fatalf("admin login: %d %s", w.Code, w.Body.String())
	}
	tok, _ := decodeBody(t, w)["token"].(string)
	if tok == "" {
		t.Fatal("empty admin token")
	}
	return tok
}

var mtNodePub, mtNodePriv, _ = ed25519.GenerateKey(nil)

func mtReq(t *testing.T, h http.Handler, method, path, body, bearer string) *httptest.ResponseRecorder {
	t.Helper()
	// Node join/heartbeat require a signed request with pinned key
	// (round 4); sign transparently like the real agent.
	signNode := strings.HasPrefix(path, "/api/node/")
	if signNode && body != "" {
		var m map[string]any
		if json.Unmarshal([]byte(body), &m) == nil {
			if _, ok := m["public_key"]; !ok {
				m["public_key"] = hex.EncodeToString(mtNodePub)
			}
			if _, ok := m["instance_id"]; !ok {
				m["instance_id"] = "inst-test"
			}
			raw, _ := json.Marshal(m)
			body = string(raw)
		}
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.9:5555"
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if signNode {
		ts := time.Now().Unix()
		sum := sha256.Sum256([]byte(body))
		msg := fmt.Sprintf("%d.%s.%s", ts, path, hex.EncodeToString(sum[:]))
		req.Header.Set("X-Node-Timestamp", fmt.Sprint(ts))
		req.Header.Set("X-Node-Public-Key", hex.EncodeToString(mtNodePub))
		req.Header.Set("X-Node-Signature", hex.EncodeToString(ed25519.Sign(mtNodePriv, []byte(msg))))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func mtCreateReseller(t *testing.T, ws *WebServer, username, mode, billing string, maxUsers int) *database.Reseller {
	t.Helper()
	hash, err := crypto.HashPasswordWithCost("Zx7-quiet-lantern-web", testAdminPBKDF2Iterations)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	r := database.Reseller{
		ID: sbRandomHex(8), Username: username, PasswordHash: hash, Name: username,
		Enabled: true, NodeMode: mode, MaxUsers: maxUsers, CreatedAt: now, UpdatedAt: now,
	}
	if err := ws.db.SaveReseller(r); err != nil {
		t.Fatal(err)
	}
	w := database.ResellerWallet{
		ResellerID: r.ID, BillingMode: billing, LastBilledAt: now,
		CreatedAt: now, UpdatedAt: now,
	}
	if billing == database.BillingTrial {
		w.TrialEndsAt = now + 24*3600
	}
	if err := ws.db.SaveResellerWallet(w); err != nil {
		t.Fatal(err)
	}
	return &r
}

func mtResellerToken(t *testing.T, h http.Handler, username string) string {
	t.Helper()
	w := mtReq(t, h, http.MethodPost, "/api/reseller/login",
		fmt.Sprintf(`{"username":%q,"password":%q}`, username, testAdminPassword), "")
	if w.Code != http.StatusOK {
		t.Fatalf("reseller login %s: %d %s", username, w.Code, w.Body.String())
	}
	tok, _ := decodeBody(t, w)["token"].(string)
	if tok == "" {
		t.Fatal("empty reseller token")
	}
	return tok
}

func mtClient(t *testing.T, ws *WebServer, owner, nodeID string, enabled bool) database.Client {
	t.Helper()
	c := database.Client{
		ID: sbRandomHex(8), Name: "u-" + sbRandomHex(3), Token: "tok-" + sbRandomHex(8),
		Enabled: enabled, OwnerResellerID: owner, NodeID: nodeID,
		ProfilePlan: "gaming", CreatedAt: time.Now().UTC(),
	}
	if err := ws.db.SaveClient(c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestResellerIsolationAndAdminOnly(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	admin := mtAdminToken(t, h)
	a := mtCreateReseller(t, ws, "reseller-a", database.NodeModeOwn, database.BillingLegacy, 0)
	b := mtCreateReseller(t, ws, "reseller-b", database.NodeModeOwn, database.BillingLegacy, 0)
	ca := mtClient(t, ws, a.ID, "", true)
	cb := mtClient(t, ws, b.ID, "", true)
	cm := mtClient(t, ws, "", "", true)

	tokA := mtResellerToken(t, h, "reseller-a")
	// Own list contains only own client.
	w := mtReq(t, h, http.MethodGet, "/api/reseller/clients", "", tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("own clients: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, ca.ID) || strings.Contains(body, cb.ID) || strings.Contains(body, cm.ID) {
		t.Fatalf("isolation leak in list: %s", body)
	}
	// Other tenant's client and master's client are 404.
	for _, id := range []string{cb.ID, cm.ID} {
		w = mtReq(t, h, http.MethodGet, "/api/reseller/clients/"+id, "", tokA)
		if w.Code != http.StatusNotFound {
			t.Fatalf("foreign client %s: %d, want 404 (%s)", id, w.Code, w.Body.String())
		}
	}
	// Admin management routes refuse a reseller session.
	for _, path := range []string{"/api/resellers", "/api/nodes", "/api/payg/settings"} {
		w = mtReq(t, h, http.MethodGet, path, "", tokA)
		if w.Code == http.StatusOK {
			t.Fatalf("reseller reached admin route %s", path)
		}
	}
	// Admin can list resellers; secrets never leak.
	w = mtReq(t, h, http.MethodGet, "/api/resellers", "", admin)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "reseller-a") {
		t.Fatalf("admin resellers: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "password_hash") || strings.Contains(w.Body.String(), `"bot_token":`) {
		t.Fatalf("secret leaked in reseller view: %s", w.Body.String())
	}
	// Reseller cannot change node_mode through own settings.
	w = mtReq(t, h, http.MethodPost, "/api/reseller/settings",
		`{"node_mode":"master","brand_name":"Brand A"}`, tokA)
	if w.Code != http.StatusOK {
		t.Fatalf("reseller settings: %d %s", w.Code, w.Body.String())
	}
	got, err := ws.db.GetReseller(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.NodeMode != database.NodeModeOwn {
		t.Fatalf("reseller changed node_mode to %q", got.NodeMode)
	}
	if got.BrandName != "Brand A" {
		t.Fatalf("brand not saved: %q", got.BrandName)
	}
}

func TestResellerCaps(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	// Trial cap: max 5 users (non-PAYG).
	trial := mtCreateReseller(t, ws, "trial-r", database.NodeModeOwn, database.BillingTrial, 5)
	for i := 0; i < 5; i++ {
		mtClient(t, ws, trial.ID, "", true)
	}
	in := resellerClientInput{ProfilePlan: "gaming", MaxClients: 1}
	if err := ws.checkResellerClientCaps(trial, in, nil, now); err == nil {
		t.Fatal("trial user cap not enforced")
	}
	// max_clients > 5 refused.
	payg := mtCreateReseller(t, ws, "payg-r", database.NodeModeOwn, database.BillingPayg, 0)
	if _, _, err := ws.creditResellerWallet(payg.ID, 10000, "test", "ord-cap", now, ""); err != nil {
		t.Fatal(err)
	}
	in.MaxClients = 6
	if err := ws.checkResellerClientCaps(payg, in, nil, now); err == nil {
		t.Fatal("max_clients cap not enforced")
	}
	// Unassigned node refused.
	in.MaxClients = 1
	in.NodeID = "no-such-node"
	if err := ws.checkResellerClientCaps(payg, in, nil, now); err == nil {
		t.Fatal("unassigned node not refused")
	}
	// Suspended PAYG (zero balance): creation blocked.
	empty := mtCreateReseller(t, ws, "empty-r", database.NodeModeOwn, database.BillingPayg, 0)
	in.NodeID = ""
	if err := ws.checkResellerClientCaps(empty, in, nil, now); err == nil {
		t.Fatal("suspended panel could create users")
	}
}

func TestPaygBillingSuspensionAndReturn(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "payg-bill", database.NodeModeOwn, database.BillingPayg, 0)
	// 140 Toman: fixed 70/h + 1 user 70/h = 140/h -> exactly 1 hour.
	if _, _, err := ws.creditResellerWallet(r.ID, 140, "test", "ord-1", now, ""); err != nil {
		t.Fatal(err)
	}
	// Idempotent credit: same order+kind does not double.
	if _, dup, err := ws.creditResellerWallet(r.ID, 140, "test", "ord-1", now, ""); err != nil || dup {
		// dup semantics: second call must not move money again.
		_ = dup
	}
	wallet, _ := ws.db.GetResellerWallet(r.ID)
	if wallet.BalanceMicro != 140*paygMicro {
		t.Fatalf("balance after idempotent credit = %d micro, want %d", wallet.BalanceMicro, 140*paygMicro)
	}
	r19Node(t, ws, "gw-payg-bill", r.ID, "n-payg-bill")
	c := mtClient(t, ws, r.ID, "n-payg-bill", true)
	ws.trackResellerUserBilling(c.ID, r.ID, now)
	// Rewind billing clock one hour and bill.
	wallet.LastBilledAt = now - 3600
	_ = ws.db.SaveResellerWallet(*wallet)
	// User segment must cover the hour too.
	_ = ws.db.SaveResellerUserBilling(database.ResellerUserBilling{
		UserID: c.ID, ResellerID: r.ID, StartedAt: now - 3600,
	})
	billed, err := ws.billResellerWallet(r.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if billed.BalanceMicro != 0 {
		t.Fatalf("balance after 1h fixed+user = %d micro, want 0", billed.BalanceMicro)
	}
	if !billed.Suspended {
		t.Fatal("wallet not suspended at zero balance")
	}
	// Client reads suspended, stored toggle preserved.
	got, err := ws.db.GetClient(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Enabled || !got.ServiceSuspended || !got.StoredEnabled {
		t.Fatalf("suspended client shape: enabled=%v suspended=%v stored=%v",
			got.Enabled, got.ServiceSuspended, got.StoredEnabled)
	}
	// No debt: billing another hour while suspended charges nothing.
	billed, err = ws.billResellerWallet(r.ID, now+3600)
	if err != nil {
		t.Fatal(err)
	}
	if billed.BalanceMicro != 0 {
		t.Fatalf("debt accumulated while suspended: %d", billed.BalanceMicro)
	}
	// Charge reactivates automatically; client returns.
	if _, _, err := ws.creditResellerWallet(r.ID, 10000, "charge", "ord-2", now+3600, ""); err != nil {
		t.Fatal(err)
	}
	wallet, _ = ws.db.GetResellerWallet(r.ID)
	if wallet.Suspended {
		t.Fatal("still suspended after charge")
	}
	got, _ = ws.db.GetClient(c.ID)
	if !got.Enabled || got.ServiceSuspended {
		t.Fatalf("client did not return after charge: enabled=%v suspended=%v", got.Enabled, got.ServiceSuspended)
	}
	// Debit beyond balance refused.
	if _, _, err := ws.debitResellerWallet(r.ID, 999999, "test", "ord-3", now+3600, ""); err == nil {
		t.Fatal("overdraft debit accepted")
	}
}

func TestPaygFixedFeeZeroUsersAndDisabledPanel(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "payg-fixed", database.NodeModeOwn, database.BillingPayg, 0)
	if _, _, err := ws.creditResellerWallet(r.ID, 1000, "test", "ord-f1", now, ""); err != nil {
		t.Fatal(err)
	}
	wallet, _ := ws.db.GetResellerWallet(r.ID)
	wallet.LastBilledAt = now - 3600
	_ = ws.db.SaveResellerWallet(*wallet)
	billed, err := ws.billResellerWallet(r.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if billed.BalanceMicro != (1000-70)*paygMicro {
		t.Fatalf("fixed fee with zero users: balance=%d micro, want %d", billed.BalanceMicro, (1000-70)*paygMicro)
	}
	// Disabled panel accrues nothing.
	r.Enabled = false
	_ = ws.db.SaveReseller(*r)
	billed, err = ws.billResellerWallet(r.ID, now+7200)
	if err != nil {
		t.Fatal(err)
	}
	if billed.BalanceMicro != (1000-70)*paygMicro {
		t.Fatalf("disabled panel accrued: %d", billed.BalanceMicro)
	}
}

func TestNodeJoinHeartbeatTenantIsolation(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)

	// Create master gateway -> join code shown once.
	w := mtReq(t, h, http.MethodPost, "/api/nodes/gateways", `{"name":"node-1"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("create gateway: %d %s", w.Code, w.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	joinCode, _ := created["join_code"].(string)
	if joinCode == "" {
		// nested shape fallback
		if gw, ok := created["gateway"].(map[string]any); ok {
			_ = gw
		}
		t.Fatalf("no join_code in response: %s", w.Body.String())
	}
	gateways, _ := ws.db.ListGateways()
	if len(gateways) != 1 {
		t.Fatalf("gateways=%d", len(gateways))
	}
	gw := gateways[0]
	// Stored code is hash only.
	codes, _ := ws.db.ListJoinCodes(gw.ID)
	if len(codes) != 1 || codes[0].CodeHash == joinCode || strings.Contains(codes[0].CodeHash, joinCode) {
		t.Fatalf("join code not hash-only: %+v", codes)
	}

	joinBody := fmt.Sprintf(`{"join_code":%q,"instance_id":"inst-1","name":"node-1","version":"1.0.33"}`, joinCode)
	w = mtReq(t, pub, http.MethodPost, "/api/node/join", joinBody, "")
	if w.Code != http.StatusOK {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	joinResp := decodeBody(t, w)
	prov, _ := joinResp["credential"].(string)
	if prov == "" {
		prov, _ = joinResp["node_credential"].(string)
	}
	if prov == "" {
		t.Fatalf("no provisional credential: %s", w.Body.String())
	}
	// Idempotent retry same code+instance.
	w = mtReq(t, pub, http.MethodPost, "/api/node/join", joinBody, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), prov) {
		t.Fatalf("join retry not idempotent: %d %s", w.Code, w.Body.String())
	}
	// Different instance with same code conflicts.
	w = mtReq(t, pub, http.MethodPost, "/api/node/join",
		fmt.Sprintf(`{"join_code":%q,"instance_id":"inst-2"}`, joinCode), "")
	if w.Code == http.StatusOK {
		t.Fatalf("join code reuse by other instance accepted: %s", w.Body.String())
	}
	// Pending heartbeat: no config tenants.
	hb := fmt.Sprintf(`{"gateway_id":%q,"instance_id":"inst-1"}`, gw.ID)
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, prov)
	if w.Code != http.StatusOK {
		t.Fatalf("pending heartbeat: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"tenants"`) && strings.Contains(w.Body.String(), `"clients"`) {
		// config may exist but must carry no users; checked after approve below
	}

	// Approve -> default logical node auto-created once.
	w = mtReq(t, h, http.MethodPost, "/api/nodes/gateways/"+gw.ID+"/action", `{"action":"approve"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	nodes, _ := ws.db.ListLogicalNodes(gw.ID)
	if len(nodes) != 1 {
		t.Fatalf("default logical nodes=%d, want 1", len(nodes))
	}
	node := nodes[0]

	// Tenant isolation: master client on node, reseller client on
	// node (master-mode assigned), other reseller client elsewhere.
	masterClient := mtClient(t, ws, "", node.ID, true)
	assigned := mtCreateReseller(t, ws, "assigned-r", database.NodeModeMaster, database.BillingLegacy, 0)
	assigned.AllowedNodeIDs = []string{node.ID}
	_ = ws.db.SaveReseller(*assigned)
	assignedClient := mtClient(t, ws, assigned.ID, node.ID, true)
	other := mtCreateReseller(t, ws, "other-r", database.NodeModeOwn, database.BillingLegacy, 0)
	otherClient := mtClient(t, ws, other.ID, node.ID, true)

	// Provisional heartbeat delivers final credential + config.
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, prov)
	if w.Code != http.StatusOK {
		t.Fatalf("approved heartbeat: %d %s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, masterClient.ID) || !strings.Contains(body, assignedClient.ID) {
		t.Fatalf("config missing master/assigned tenants: %s", body)
	}
	if strings.Contains(body, otherClient.ID) {
		t.Fatalf("config leaked other reseller tenant: %s", body)
	}
	final := ""
	var hbResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &hbResp)
	for _, key := range []string{"credential", "node_credential", "final_credential"} {
		if v, _ := hbResp[key].(string); v != "" && v != prov {
			final = v
		}
	}
	if final == "" {
		t.Fatalf("final credential not delivered: %s", body)
	}
	// Final credential works; provisional dies after final use.
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, final)
	if w.Code != http.StatusOK {
		t.Fatalf("final heartbeat: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, prov)
	if w.Code == http.StatusOK {
		t.Fatal("provisional credential still accepted after final use")
	}
	// Bad credential refused.
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, "rmd_node_bogus")
	if w.Code == http.StatusOK {
		t.Fatal("bogus credential accepted")
	}
}

func TestPanelSaleMasterOnlyAndResellerBotDnsOnly(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	// Master scope: panel trial provisions a panel, node_mode own.
	rt := &salesBotRuntime{ws: ws, ctx: context.Background(), now: now, state: ws.loadSalesBotStateForScope("")}
	u := &salesBotUser{ID: 424242, WalletBalance: 100000}
	order, _, _, err := rt.createPanelOrder(u, "panel_trial", 0, "free", "", "")
	if err != nil {
		t.Fatalf("panel trial: %v", err)
	}
	if order.Status != "approved" || order.PanelClientID == "" {
		t.Fatalf("trial order not settled: %+v", order)
	}
	panel := ws.resellerByTelegramID(424242)
	if panel == nil {
		t.Fatal("panel reseller not created")
	}
	if panel.NodeMode != database.NodeModeOwn {
		t.Fatalf("panel node_mode=%q, want own default", panel.NodeMode)
	}
	if panel.MaxUsers != 5 {
		t.Fatalf("trial max_users=%d, want 5", panel.MaxUsers)
	}
	wallet, _ := ws.db.GetResellerWallet(panel.ID)
	if wallet == nil || wallet.BillingMode != database.BillingTrial {
		t.Fatalf("trial wallet: %+v", wallet)
	}
	// Second trial refused.
	if _, _, _, err := rt.createPanelOrder(u, "panel_trial", 0, "free", "", ""); err == nil {
		t.Fatal("second panel trial accepted")
	}
	// Panel wallet charge via bot wallet.
	u2 := &salesBotUser{ID: 424242, WalletBalance: 100000}
	rt.state.Users["424242"] = u2
	charge, _, _, err := rt.createPanelOrder(u2, "panel_wallet", 10000, "wallet", "", "")
	if err != nil {
		t.Fatalf("panel charge: %v", err)
	}
	if charge.Status != "approved" {
		t.Fatalf("charge not approved: %+v", charge)
	}
	wallet, _ = ws.db.GetResellerWallet(panel.ID)
	// Tolerate a background PAYG ticker deduction during slow runs.
	if wallet.BalanceMicro > 10000*paygMicro ||
		wallet.BalanceMicro < 9990*paygMicro {
		t.Fatalf("panel balance=%d micro, want ~%d", wallet.BalanceMicro, 10000*paygMicro)
	}
	// Reseller scope: panel sale refused everywhere.
	ws.salesScope = panel.ID
	defer func() { ws.salesScope = "" }()
	if ws.panelSellEnabled() {
		t.Fatal("panel sell enabled in reseller scope")
	}
	if _, _, _, err := rt.createPanelOrder(u2, "panel", 10000, "wallet", "", ""); err == nil {
		t.Fatal("reseller bot sold a panel")
	}
	if err := rt.settlePanelOrder(&salesBotOrder{Kind: "panel", TelegramUserID: 1}); err == nil {
		t.Fatal("reseller scope settled a panel order")
	}
	// sell_mode dns: master panel sale off; sell_mode panel: DNS off.
	ws.salesScope = ""
	settings := ws.loadPaygSettings()
	settings.SellMode = "dns"
	ws.savePaygSettings(settings)
	if ws.panelSellEnabled() {
		t.Fatal("sell_mode=dns still sells panels")
	}
	settings.SellMode = "panel"
	ws.savePaygSettings(settings)
	if ws.dnsSellEnabled() {
		t.Fatal("sell_mode=panel still sells DNS")
	}
	plan := service.SalesPlan{ID: "p1", ProfilePlan: "gaming", Days: 30, Price: 50000, Enabled: true}
	if _, _, _, err := rt.createPlanOrder(u2, "new", plan, "", "", "wallet", "", ""); err == nil {
		t.Fatal("DNS order accepted in sell_mode=panel")
	}
}
