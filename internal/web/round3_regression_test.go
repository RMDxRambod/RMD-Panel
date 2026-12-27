package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 3 (1): the public /sub-logo route is read-only; upload and
// delete require the authenticated settings route.
func TestPublicSubLogoReadOnly(t *testing.T) {
	_, h, _, cleanup := panelMulti(t)
	defer cleanup()
	for _, method := range []string{http.MethodPost, http.MethodDelete, http.MethodPut} {
		req := httptest.NewRequest(method, "/sub-logo", strings.NewReader("x"))
		req.RemoteAddr = "203.0.113.9:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("public %s /sub-logo = %d, want 405 (%s)", method, w.Code, w.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/sub-logo", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code == http.StatusMethodNotAllowed || w.Code == http.StatusUnauthorized {
		t.Fatalf("public GET /sub-logo = %d, want public read", w.Code)
	}
}

// Round 3 (8): /api/auth/me carries totp_enabled; operator reads a
// redacted /api/config and the node list, viewer gets neither
// secrets nor nodes, and operator cannot mutate nodes.
func TestAuthMeTotpAndOperatorConfigNodes(t *testing.T) {
	ws, h, tok, cleanup := panelMulti(t)
	defer cleanup()
	me := decodeBody(t, loopbackGet(t, h, "/api/auth/me", tok))
	if _, ok := me["totp_enabled"]; !ok {
		t.Fatalf("/api/auth/me missing totp_enabled: %v", me)
	}
	for _, acct := range []struct{ user, pass, role string }{
		{"op3", "Zx7-quiet-lantern-op3", "operator"},
		{"view3", "Zx7-quiet-lantern-view3", "viewer"},
	} {
		body := `{"username":"` + acct.user + `","password":"` + acct.pass + `","role":"` + acct.role + `","current_password":"` + testAdminPassword + `"}`
		if w := postJSON(t, h, "/api/admins", body, tok); w.Code != http.StatusCreated {
			t.Fatalf("create %s = %d %s", acct.role, w.Code, w.Body.String())
		}
	}
	opTok, _ := decodeBody(t, login(t, h, "op3", "Zx7-quiet-lantern-op3"))["token"].(string)
	viewTok, _ := decodeBody(t, login(t, h, "view3", "Zx7-quiet-lantern-view3"))["token"].(string)

	for name, token := range map[string]string{"operator": opTok, "viewer": viewTok} {
		w := loopbackGet(t, h, "/api/config", token)
		if w.Code != http.StatusOK {
			t.Fatalf("%s GET /api/config = %d %s", name, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), ws.settings.GetAPIKey()) {
			t.Fatalf("%s /api/config leaks master api key", name)
		}
	}
	if w := loopbackGet(t, h, "/api/nodes", opTok); w.Code != http.StatusOK {
		t.Fatalf("operator GET /api/nodes = %d %s", w.Code, w.Body.String())
	}
	if w := loopbackGet(t, h, "/api/nodes", viewTok); w.Code != http.StatusForbidden {
		t.Fatalf("viewer GET /api/nodes = %d, want 403", w.Code)
	}
	if w := postJSON(t, h, "/api/nodes/gateways", `{"name":"x"}`, opTok); w.Code != http.StatusForbidden {
		t.Fatalf("operator POST /api/nodes/gateways = %d, want 403 (%s)", w.Code, w.Body.String())
	}
}

// Round 3 (6): flush cache advances external gateways' flush
// sequence and config version.
func TestFlushCacheReachesExternalGateway(t *testing.T) {
	ws, h, tok, cleanup := panelMulti(t)
	defer cleanup()
	now := int64(1_700_000_000)
	if err := ws.db.SaveGateway(database.Gateway{
		ID: "gw-ext", Name: "ext", Enabled: true,
		ApprovalStatus: database.GatewayApproved,
		ConfigVersion:  5, CacheFlushSeq: 2, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if w := postJSON(t, h, "/api/cache/flush", `{}`, tok); w.Code != http.StatusOK {
		t.Fatalf("flush = %d %s", w.Code, w.Body.String())
	}
	g, err := ws.db.GetGateway("gw-ext")
	if err != nil || g == nil {
		t.Fatal(err)
	}
	if g.CacheFlushSeq != 3 || g.ConfigVersion != 6 {
		t.Fatalf("external gateway not flushed: seq=%d version=%d", g.CacheFlushSeq, g.ConfigVersion)
	}
}

// Round 3 (7): CSS escapes/comments cannot smuggle @import or an
// external url() past the sanitizer; relative/data URLs survive.
func TestSanitizeThemeCSSEscapes(t *testing.T) {
	cases := []string{
		`@import "https://evil.example/x.css"; body{color:red}`,
		`@import"https://evil.example/x.css"; body{color:red}`,
		"@\\69mport \"https://evil.example/x.css\"; body{color:red}",
		`body{background:\75rl(https://evil.example/x.png)}`,
		`body{background:url("https\3a//evil.example/x.png")}`,
		`body{background:url(//evil.example/x.png)}`,
		`body{background:url(javascript:alert(1))}`,
	}
	for _, in := range cases {
		out := SanitizeThemeCSS(in)
		if strings.Contains(out, "evil.example") || strings.Contains(out, "javascript:") {
			t.Errorf("SanitizeThemeCSS(%q) = %q, external reference survived", in, out)
		}
	}
	if out := SanitizeThemeCSS(`body{background:url(/local.png)}`); !strings.Contains(out, "/local.png") {
		t.Errorf("relative url stripped: %q", out)
	}
	if out := SanitizeThemeCSS(`body{background:url(data:image/png;base64,AAAA)}`); !strings.Contains(out, "data:image/png") {
		t.Errorf("data url stripped: %q", out)
	}
	if out := SanitizeThemeCSS(`@important { color: red }`); !strings.Contains(out, "@important") {
		t.Errorf("@important mangled: %q", out)
	}
}

// Round 3 (7): idempotency pins the payload (different payload =
// 409, no second charge), amount sign is enforced, and a read-only
// scoped key sees redacted reseller card / ticket text.
func TestPublicAPIIdempotencyAndReadRedaction(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	// Scoped keys: wallet writer + read-only.
	mkKey := func(scopes string) string {
		w := pubReq(t, h, "POST", "/api/v1/api-keys",
			`{"name":"k","scopes":`+scopes+`}`, pubMasterKey, nil)
		if w.Code != http.StatusCreated {
			t.Fatalf("create key = %d %s", w.Code, w.Body.String())
		}
		raw, _ := pubData(t, w)["api_key"].(string)
		return raw
	}
	walletKey := mkKey(`["wallet:write"]`)
	readKey := mkKey(`["read"]`)

	hdr := map[string]string{"Idempotency-Key": "round3-1"}
	w := pubReq(t, h, "POST", "/api/v2/wallet/adjust",
		`{"user_id":42,"amount":1000,"action":"credit"}`, walletKey, hdr)
	if w.Code != http.StatusOK {
		t.Fatalf("adjust = %d %s", w.Code, w.Body.String())
	}
	// Same key + same payload replays.
	w = pubReq(t, h, "POST", "/api/v2/wallet/adjust",
		`{"user_id":42,"amount":1000,"action":"credit"}`, walletKey, hdr)
	if w.Code != http.StatusOK || w.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("replay = %d %s", w.Code, w.Body.String())
	}
	// Same key + different payload: 409, and no second credit.
	w = pubReq(t, h, "POST", "/api/v2/wallet/adjust",
		`{"user_id":42,"amount":9999,"action":"credit"}`, walletKey, hdr)
	if w.Code != http.StatusConflict {
		t.Fatalf("payload mismatch = %d %s, want 409", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v2/wallet/42", "", walletKey, nil)
	if bal := pubData(t, w)["balance_toman"]; bal != float64(1000) {
		t.Fatalf("balance after idempotency checks = %v, want 1000", bal)
	}
	// Negative amount with credit must not debit.
	w = pubReq(t, h, "POST", "/api/v2/wallet/adjust",
		`{"user_id":42,"amount":-500,"action":"credit"}`, walletKey, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("negative amount = %d %s, want 400", w.Code, w.Body.String())
	}

	// Read-only key: reseller card + ticket text redacted.
	now := int64(1_700_000_000)
	if err := ws.db.SaveReseller(database.Reseller{
		ID: "r9", Username: "rs-nine", PasswordHash: "h", Enabled: true,
		NodeMode: database.NodeModeMaster, BotCardNumber: "6037991234567890",
		BotCardHolder: "Holder Name", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	w = pubReq(t, h, "GET", "/api/v2/resellers", "", readKey, nil)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "6037991234567890") {
		t.Fatalf("read key resellers = %d leaks card: %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v2/resellers", "", pubMasterKey, nil)
	if !strings.Contains(w.Body.String(), "6037991234567890") {
		t.Fatalf("master resellers lost card: %s", w.Body.String())
	}
	// Ticket text redaction for read-only.
	ws.salesBotMu.Lock()
	st := ws.loadSalesBotState()
	st.Tickets["7"] = &salesTicket{
		ID: 7, TelegramUserID: 42, Status: "open",
		Messages:  []salesTicketMsg{{From: "buyer", Text: "secret-ticket-text", At: now}},
		CreatedAt: now, UpdatedAt: now,
	}
	if err := ws.saveSalesBotState(st); err != nil {
		t.Fatal(err)
	}
	ws.salesBotMu.Unlock()
	w = pubReq(t, h, "GET", "/api/v2/tickets/7", "", readKey, nil)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "secret-ticket-text") {
		t.Fatalf("read key ticket = %d leaks text: %s", w.Code, w.Body.String())
	}
}

// Round 3 (7): session minting an admin-scope key needs reauth;
// rate_per_min is capped; loopback webhooks are admin-only and a
// disabled webhook test sends nothing.
func TestPublicAPIAdminKeyReauthAndWebhookGuards(t *testing.T) {
	ws, h, tok, cleanup := panelMulti(t)
	defer cleanup()
	// Session without current_password: refused.
	w := postJSON(t, h, "/api/public-api/api-keys",
		`{"name":"a","scopes":["admin"]}`, tok)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("session admin key without reauth = %d %s", w.Code, w.Body.String())
	}
	// With the current password: allowed.
	w = postJSON(t, h, "/api/public-api/api-keys",
		`{"name":"a","scopes":["admin"],"current_password":"`+testAdminPassword+`"}`, tok)
	if w.Code != http.StatusCreated {
		t.Fatalf("session admin key with reauth = %d %s", w.Code, w.Body.String())
	}
	// rate_per_min cap on create.
	w = pubReq(t, h, "POST", "/api/v1/api-keys",
		`{"name":"k","scopes":["read"],"rate_per_min":999999}`, pubMasterKey, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("rate_per_min over cap = %d %s", w.Code, w.Body.String())
	}
	// Scoped webhooks:write key cannot point at loopback.
	w = pubReq(t, h, "POST", "/api/v1/api-keys",
		`{"name":"wh","scopes":["webhooks:write"]}`, pubMasterKey, nil)
	whKey, _ := pubData(t, w)["api_key"].(string)
	w = pubReq(t, h, "POST", "/api/v2/webhooks",
		`{"name":"x","url":"http://127.0.0.1:9999/hook","events":["ping"]}`, whKey, nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("scoped loopback webhook = %d %s, want 403", w.Code, w.Body.String())
	}
	// Admin can; disabled webhook test refuses to send.
	w = pubReq(t, h, "POST", "/api/v2/webhooks",
		`{"name":"x","url":"http://127.0.0.1:9999/hook","events":["ping"],"enabled":false}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("admin loopback webhook = %d %s", w.Code, w.Body.String())
	}
	whID, _ := pubData(t, w)["webhook"].(map[string]any)["id"].(string)
	w = pubReq(t, h, "POST", "/api/v2/webhooks/"+whID+"/test", `{}`, pubMasterKey, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("disabled webhook test = %d %s, want 400", w.Code, w.Body.String())
	}
	// Deliveries method guard.
	w = pubReq(t, h, "POST", "/api/v2/webhooks/"+whID+"/deliveries", `{}`, pubMasterKey, nil)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST deliveries = %d, want 405", w.Code)
	}
	_ = ws
}

// Round 3 (4,5): join code is one-time under concurrency, a second
// credential rotation while one is in flight is refused, the
// update directive clears after success/failure reports, and a
// rejected provisional credential dies after delivering the
// decision.
func TestGatewayJoinRotateDirectiveRejectRound3(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)

	w := mtReq(t, h, http.MethodPost, "/api/nodes/gateways", `{"name":"node-r3"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("create gateway: %d %s", w.Code, w.Body.String())
	}
	joinCode, _ := decodeBody(t, w)["join_code"].(string)
	gateways, _ := ws.db.ListGateways()
	var gwID string
	for _, g := range gateways {
		if g.Name == "node-r3" {
			gwID = g.ID
		}
	}
	if joinCode == "" || gwID == "" {
		t.Fatalf("join code/gateway missing: %q %q", joinCode, gwID)
	}
	// Concurrent joins from different instances: exactly one wins.
	results := make(chan int, 2)
	for _, inst := range []string{"inst-a", "inst-b"} {
		go func(inst string) {
			body := `{"join_code":"` + joinCode + `","instance_id":"` + inst + `"}`
			results <- mtReq(t, pub, http.MethodPost, "/api/node/join", body, "").Code
		}(inst)
	}
	okCount := 0
	for i := 0; i < 2; i++ {
		if <-results == http.StatusOK {
			okCount++
		}
	}
	if okCount != 1 {
		t.Fatalf("concurrent joins succeeded %d times, want 1", okCount)
	}
	gw, _ := ws.db.GetGateway(gwID)
	prov := gw.ProvisionalCredential
	inst := gw.InstanceID
	if prov == "" || inst == "" {
		t.Fatalf("provisional not stored: %+v", gw)
	}
	// Approve, deliver final credential via heartbeat.
	w = mtReq(t, h, http.MethodPost, "/api/nodes/gateways/"+gwID+"/action", `{"action":"approve"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body.String())
	}
	hb := `{"gateway_id":"` + gwID + `","instance_id":"` + inst + `","version":"1.0.0"}`
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, prov)
	final, _ := decodeBody(t, w)["credential"].(string)
	if final == "" {
		t.Fatalf("final credential not delivered: %s", w.Body.String())
	}
	// Node confirms the final credential (clears the pending one).
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, final)
	if w.Code != http.StatusOK {
		t.Fatalf("final heartbeat: %d %s", w.Code, w.Body.String())
	}
	// Rotate twice: second refused while first undelivered.
	w = mtReq(t, h, http.MethodPost, "/api/nodes/gateways/"+gwID+"/action", `{"action":"rotate-credential"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("rotate: %d %s", w.Code, w.Body.String())
	}
	w = mtReq(t, h, http.MethodPost, "/api/nodes/gateways/"+gwID+"/action", `{"action":"rotate-credential"}`, admin)
	if w.Code == http.StatusOK {
		t.Fatalf("double rotate accepted: %s", w.Body.String())
	}
	// Deliver rotated credential with the old final (now previous).
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, final)
	rotated, _ := decodeBody(t, w)["credential"].(string)
	if rotated == "" || rotated == final {
		t.Fatalf("rotated credential not delivered: %s", w.Body.String())
	}
	// Update directive clears when the node reports the target
	// version, and when it reports the rolled-back failure.
	for _, tc := range []struct{ version, status string }{
		{"2.0.0", ""},
		// Round 22: node passed the target via another panel;
		// directive and its downgrade note both clear.
		{"2.0.1", "failed: update 2.0.0 is not newer than running 2.0.1; downgrade refused"},
		{"1.0.0", "failed-rolled-back:2.0.0"},
	} {
		gw, _ = ws.db.GetGateway(gwID)
		gw.UpdateVersion, gw.UpdateURL = "2.0.0", "https://example.invalid/x"
		gw.UpdateSHA256 = strings.Repeat("b", 64)
		gw.UpdateIssuedAt = 123
		if err := ws.db.SaveGateway(*gw); err != nil {
			t.Fatal(err)
		}
		body := `{"gateway_id":"` + gwID + `","instance_id":"` + inst +
			`","version":"` + tc.version + `","update_status":"` + tc.status + `"}`
		w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", body, rotated)
		if w.Code != http.StatusOK {
			t.Fatalf("heartbeat %v: %d %s", tc, w.Code, w.Body.String())
		}
		gw, _ = ws.db.GetGateway(gwID)
		if gw.UpdateVersion != "" {
			t.Fatalf("directive not cleared after %v: %+v", tc, gw)
		}
		if tc.version == "2.0.1" && gw.UpdateStatus != "" {
			t.Fatalf("stale downgrade status kept: %q", gw.UpdateStatus)
		}
	}
}

// Round 3 (5): reject kills final credentials immediately and the
// provisional one right after it delivers the rejection.
func TestGatewayRejectOneShotRound3(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)
	w := mtReq(t, h, http.MethodPost, "/api/nodes/gateways", `{"name":"node-rej"}`, admin)
	joinCode, _ := decodeBody(t, w)["join_code"].(string)
	var gwID string
	gateways, _ := ws.db.ListGateways()
	for _, g := range gateways {
		if g.Name == "node-rej" {
			gwID = g.ID
		}
	}
	w = mtReq(t, pub, http.MethodPost, "/api/node/join",
		`{"join_code":"`+joinCode+`","instance_id":"inst-r"}`, "")
	prov, _ := decodeBody(t, w)["credential"].(string)
	if prov == "" {
		t.Fatalf("join: %s", w.Body.String())
	}
	w = mtReq(t, h, http.MethodPost, "/api/nodes/gateways/"+gwID+"/action", `{"action":"reject"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("reject: %d %s", w.Code, w.Body.String())
	}
	hb := `{"gateway_id":"` + gwID + `","instance_id":"inst-r"}`
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, prov)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "rejected") {
		t.Fatalf("rejection delivery: %d %s", w.Code, w.Body.String())
	}
	// Second heartbeat with the same provisional: dead.
	w = mtReq(t, pub, http.MethodPost, "/api/node/heartbeat", hb, prov)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("provisional after rejection = %d, want 401 (%s)", w.Code, w.Body.String())
	}
}
