package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

const pubMasterKey = "wpdns_live_testkey123"

func pubReq(t *testing.T, h http.Handler, method, path, body, key string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = "127.0.0.1:4321"
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func pubData(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad JSON %q: %v", w.Body.String(), err)
	}
	if body["ok"] != true {
		t.Fatalf("envelope not ok: %s", w.Body.String())
	}
	data, _ := body["data"].(map[string]any)
	return data
}

func TestPublicAPIKeyLifecycleScopesAndRateLimit(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()

	// Unauthenticated and wrong-key calls are refused in envelope.
	w := pubReq(t, h, "GET", "/api/v2/orders", "", "", nil)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"code":"unauthorized"`) {
		t.Fatalf("no key = %d %s", w.Code, w.Body.String())
	}
	// Master key creates a scoped key; raw shown once, hash stored.
	w = pubReq(t, h, "POST", "/api/v1/api-keys",
		`{"name":"bot","scopes":["read","wallet:write"],"rate_per_min":2}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create key = %d %s", w.Code, w.Body.String())
	}
	data := pubData(t, w)
	rawKey, _ := data["api_key"].(string)
	if !strings.HasPrefix(rawKey, "rmd_live_") {
		t.Fatalf("raw key = %q", rawKey)
	}
	st := ws.db.LoadPublicAPIState()
	if len(st.Keys) != 1 || st.Keys[0].Hash == rawKey || strings.Contains(st.Keys[0].Hash, rawKey) {
		t.Fatalf("stored key must be hashed: %+v", st.Keys)
	}
	keyID := st.Keys[0].ID
	// List never shows the raw key.
	w = pubReq(t, h, "GET", "/api/v2/api-keys", "", pubMasterKey, nil)
	if strings.Contains(w.Body.String(), rawKey) {
		t.Fatal("key list leaked raw key")
	}
	// Scoped key: read OK with rate headers, clients:write refused.
	w = pubReq(t, h, "GET", "/api/v2/orders", "", rawKey, nil)
	if w.Code != http.StatusOK || w.Header().Get("X-RateLimit-Limit") != "2" {
		t.Fatalf("scoped read = %d headers=%v %s", w.Code, w.Header(), w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v2/clients", `{"display_name":"x","validity_days":30}`, rawKey, nil)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "insufficient_scope") {
		t.Fatalf("scoped write beyond scope = %d %s", w.Code, w.Body.String())
	}
	// Rate limit: budget was 2/min (read + refused-scope attempt is
	// not charged; one more read fits, the next is 429).
	w = pubReq(t, h, "GET", "/api/v2/orders", "", rawKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("second read = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v2/orders", "", rawKey, nil)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" ||
		!strings.Contains(w.Body.String(), `"code":"rate_limited"`) {
		t.Fatalf("rate limited = %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	// Rotate: old key dies, new key works. Revoke: both dead.
	w = pubReq(t, h, "POST", "/api/v1/api-keys/"+keyID+"/rotate", `{}`, pubMasterKey, nil)
	newKey, _ := pubData(t, w)["api_key"].(string)
	if newKey == "" || newKey == rawKey {
		t.Fatalf("rotate = %s", w.Body.String())
	}
	if w := pubReq(t, h, "GET", "/api/v2/orders", "", rawKey, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("old key after rotate = %d", w.Code)
	}
	if w := pubReq(t, h, "DELETE", "/api/v1/api-keys/"+keyID, "", pubMasterKey, nil); w.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", w.Code, w.Body.String())
	}
	if w := pubReq(t, h, "GET", "/api/v2/orders", "", newKey, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key = %d", w.Code)
	}
}

func TestPublicAPIResourcesAndIdempotentMoney(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()

	// Reseller create + PAYG charge, idempotent by header and order_id.
	w := pubReq(t, h, "POST", "/api/v2/resellers",
		`{"username":"shop1","password":"StrongPass1!","billing_mode":"payg"}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create reseller = %d %s", w.Code, w.Body.String())
	}
	resellerID, _ := pubData(t, w)["id"].(string)
	charge := `{"action":"credit","amount":500000,"order_id":"ext-1"}`
	hdr := map[string]string{"Idempotency-Key": "charge-1"}
	w = pubReq(t, h, "POST", "/api/v1/resellers/"+resellerID+"/wallet", charge, pubMasterKey, hdr)
	if w.Code != http.StatusOK {
		t.Fatalf("charge = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v1/resellers/"+resellerID+"/wallet", charge, pubMasterKey, hdr)
	if w.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("retry must replay, headers=%v body=%s", w.Header(), w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v2/resellers/"+resellerID+"/wallet", "", pubMasterKey, nil)
	wallet, _ := pubData(t, w)["wallet"].(map[string]any)
	// One charge only: the balance is 500,000 minus at most a few
	// seconds of prorated fixed PAYG accrued since creation (the
	// wallet read settles billing; under load that crosses a
	// second boundary). A double charge would read ~1,000,000.
	if micro, _ := wallet["balance_micro"].(float64); micro > float64(500000*paygMicro) || micro < float64(499990*paygMicro) {
		t.Fatalf("balance after one charge = %v", wallet)
	}
	// Partial PATCH does not wipe other fields.
	w = pubReq(t, h, "PATCH", "/api/v2/resellers/"+resellerID, `{"enabled":false}`, pubMasterKey, nil)
	if pubData(t, w)["username"] != "shop1" {
		t.Fatalf("patch wiped reseller: %s", w.Body.String())
	}
	pubReq(t, h, "PATCH", "/api/v2/resellers/"+resellerID, `{"enabled":true}`, pubMasterKey, nil)

	// Bot wallet adjust, idempotent.
	hdr = map[string]string{"Idempotency-Key": "topup-1"}
	for i := 0; i < 2; i++ {
		w = pubReq(t, h, "POST", "/api/v2/wallet/424242/adjust", `{"delta":100000}`, pubMasterKey, hdr)
		if w.Code != http.StatusOK {
			t.Fatalf("wallet adjust = %d %s", w.Code, w.Body.String())
		}
	}
	w = pubReq(t, h, "GET", "/api/v1/wallet/424242", "", pubMasterKey, nil)
	if got := pubData(t, w)["balance_toman"]; got != float64(100000) {
		t.Fatalf("bot wallet balance = %v, want 100000 (charged once)", got)
	}

	// Orders / tickets / plans / nodes envelopes.
	for _, path := range []string{"/api/v1/orders", "/api/v2/tickets", "/api/v1/plans", "/api/v2/nodes", "/api/v1/resellers"} {
		w = pubReq(t, h, "GET", path, "", pubMasterKey, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body.String())
		}
		_ = pubData(t, w)
	}
	// Ticket create + reply + close.
	w = pubReq(t, h, "POST", "/api/v2/tickets", `{"telegram_user_id":424242,"text":"help me"}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("ticket create = %d %s", w.Code, w.Body.String())
	}
	ticketID := fmt.Sprint(int64(pubData(t, w)["id"].(float64)))
	w = pubReq(t, h, "POST", "/api/v1/tickets/"+ticketID+"/reply", `{"text":"done"}`, pubMasterKey, nil)
	if pubData(t, w)["status"] != "answered" {
		t.Fatalf("ticket reply = %s", w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v1/tickets/"+ticketID+"/close", `{}`, pubMasterKey, nil)
	if pubData(t, w)["status"] != "closed" {
		t.Fatalf("ticket close = %s", w.Body.String())
	}
}

func TestPublicAPIClientActionsAndEnvelope(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()

	w := pubReq(t, h, "POST", "/api/v1/clients", `{"name":"gamer","days":10}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create client = %d %s", w.Code, w.Body.String())
	}
	var client map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &client)
	id, _ := client["id"].(string)

	// Legacy shape by default, envelope on opt-in.
	w = pubReq(t, h, "GET", "/api/v1/clients/"+id, "", pubMasterKey, nil)
	if strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatal("legacy shape must stay unenveloped by default")
	}
	w = pubReq(t, h, "GET", "/api/v1/clients/"+id, "", pubMasterKey,
		map[string]string{"X-RMD-Envelope": "1"})
	if pubData(t, w)["id"] != id {
		t.Fatalf("enveloped client = %s", w.Body.String())
	}
	// Actions: renew, toggle, ip bind/unbind, regenerate-secret.
	w = pubReq(t, h, "POST", "/api/v1/clients/"+id+"/renew", `{"days":5}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("renew = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v2/clients/"+id+"/actions/toggle", `{"enabled":false}`, pubMasterKey, nil)
	var dto map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &dto)
	if dto["enabled"] != false {
		t.Fatalf("toggle = %s", w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v1/clients/"+id+"/ips", `{"ip":"203.0.113.9"}`, pubMasterKey, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "203.0.113.9") {
		t.Fatalf("add ip = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "DELETE", "/api/v1/clients/"+id+"/ips", `{"ip":"203.0.113.9"}`, pubMasterKey, nil)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "203.0.113.9") {
		t.Fatalf("remove ip = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v2/clients/"+id+"/actions/renew", `{"days":1}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("v2 renew action = %d %s", w.Code, w.Body.String())
	}
}

func TestPublicWebhooksSignedRetryAndLog(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()

	var calls atomic.Int32
	var lastSig, lastEvent string
	var lastBody []byte
	oldDo, oldDelays := webhookHTTPDo, webhookRetryDelays
	webhookRetryDelays = []time.Duration{0, 0, 0}
	webhookHTTPDo = func(ctx context.Context, req *http.Request) (*http.Response, error) {
		n := calls.Add(1)
		lastSig = req.Header.Get("X-RMD-Signature")
		lastEvent = req.Header.Get("X-RMD-Event")
		lastBody, _ = io.ReadAll(req.Body)
		status := http.StatusInternalServerError
		if n >= 3 {
			status = http.StatusOK
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	}
	defer func() { webhookHTTPDo, webhookRetryDelays = oldDo, oldDelays }()

	w := pubReq(t, h, "POST", "/api/v2/webhooks",
		`{"name":"bot","url":"http://127.0.0.1:9999/hook","events":["order.paid","ping"]}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create webhook = %d %s", w.Code, w.Body.String())
	}
	data := pubData(t, w)
	secret, _ := data["secret"].(string)
	wh, _ := data["webhook"].(map[string]any)
	whID, _ := wh["id"].(string)
	if secret == "" || whID == "" {
		t.Fatalf("webhook create data = %v", data)
	}
	// SSRF: plain http to a public host is refused.
	w = pubReq(t, h, "POST", "/api/v2/webhooks",
		`{"url":"http://example.com/hook","events":["ping"]}`, pubMasterKey, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("http public webhook = %d %s", w.Code, w.Body.String())
	}
	// Round 19: the ping test is ONE attempt (the old inline
	// retry chain held the handler for 2h36m); it reports the
	// 500 honestly, and the signature still verifies. Retries
	// live in the async outbox, exercised by the emit below.
	w = pubReq(t, h, "POST", "/api/v1/webhooks/"+whID+"/test", `{}`, pubMasterKey, nil)
	delivery, _ := pubData(t, w)["delivery"].(map[string]any)
	if delivery["success"] != false || delivery["attempts"] != float64(1) || calls.Load() != 1 {
		t.Fatalf("ping delivery = %v calls=%d", delivery, calls.Load())
	}
	if lastEvent != "ping" {
		t.Fatalf("event header = %q", lastEvent)
	}
	parts := map[string]string{}
	for _, p := range strings.Split(lastSig, ",") {
		k, v, _ := strings.Cut(p, "=")
		parts[k] = v
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts["t"] + "."))
	mac.Write(lastBody)
	if hex.EncodeToString(mac.Sum(nil)) != parts["v1"] {
		t.Fatal("webhook signature does not verify")
	}
	if _, err := strconv.ParseInt(parts["t"], 10, 64); err != nil {
		t.Fatalf("signature timestamp = %q", parts["t"])
	}
	// Delivery log via API.
	w = pubReq(t, h, "GET", "/api/v2/webhooks/deliveries", "", pubMasterKey, nil)
	items, _ := pubData(t, w)["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("deliveries = %s", w.Body.String())
	}
	// Event emission is async; poll briefly for the log to grow.
	ws.emitPublicEvent("order.paid", map[string]any{"id": "o1"})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if len(ws.db.LoadPublicAPIState().Deliveries) >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := len(ws.db.LoadPublicAPIState().Deliveries); got < 2 {
		t.Fatalf("order.paid delivery missing, log=%d", got)
	}
}

func TestPublicDocsAndOpenAPI(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	w := pubReq(t, h, "GET", "/api/v1/openapi.json", "", pubMasterKey, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"/api/v2/webhooks"`) ||
		!strings.Contains(w.Body.String(), "BearerAuth") {
		t.Fatalf("openapi = %d %.200s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v2/docs?lang=fa", "", pubMasterKey, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "API عمومی") ||
		!strings.Contains(w.Body.String(), "YOUR_API_KEY") {
		t.Fatalf("fa docs = %d %.200s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v2/docs?lang=en", "", pubMasterKey, nil)
	if !strings.Contains(w.Body.String(), "Public API") {
		t.Fatalf("en docs = %.200s", w.Body.String())
	}
}

func TestGatewayWebPanelAll15AndThemeAssignment(t *testing.T) {
	h := newShopHarness(t)
	h.ws.salesBotMu.Lock()
	view := h.ws.salesPanelView()
	h.ws.salesBotMu.Unlock()
	gateways, _ := view["gateways"].([]salesGatewayView)
	if len(gateways) != 15 {
		t.Fatalf("web panel gateways = %d, want 15", len(gateways))
	}
	for _, gw := range gateways {
		if gw.WebhookURL == "" || len(gw.Fields) == 0 {
			t.Fatalf("gateway %s missing callback URL/fields: %+v", gw.ID, gw)
		}
	}
	// Theme assignment to a reseller applies on its users' portal.
	reseller, err := h.ws.createReseller(resellerInput{
		Username: "themed", Password: "StrongPass1!", BillingMode: database.BillingPayg,
	}, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	handler := h.ws.buildAdminHandler()
	w := pubReq(t, handler, "POST", "/api/v2/resellers/"+reseller.ID, "", pubMasterKey, nil)
	_ = w // (wrong method on purpose is not part of the contract)
	req := httptest.NewRequest("PATCH", "/api/v2/resellers/"+reseller.ID,
		strings.NewReader(`{"sub_theme_id":"gaming-neon"}`))
	req.RemoteAddr = "127.0.0.1:4321"
	req.Header.Set("Authorization", "Bearer "+pubMasterKey)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("assign theme via API = %d %s", rec.Code, rec.Body.String())
	}
	fresh, _ := h.ws.db.GetReseller(reseller.ID)
	if fresh.SubThemeID != "gaming-neon" {
		t.Fatalf("sub_theme_id = %q", fresh.SubThemeID)
	}
	css := h.ws.resellerThemeCSS(fresh)
	if !strings.Contains(css, "#0b0618") {
		t.Fatalf("reseller theme CSS = %q", css)
	}
	// Unknown theme is refused.
	req = httptest.NewRequest("PATCH", "/api/v2/resellers/"+reseller.ID,
		strings.NewReader(`{"sub_theme_id":"nope"}`))
	req.RemoteAddr = "127.0.0.1:4321"
	req.Header.Set("Authorization", "Bearer "+pubMasterKey)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown theme = %d %s", rec.Code, rec.Body.String())
	}
}
