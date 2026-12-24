package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// 1.0.37: the standard envelope opt-in covers EVERY /api/v1|v2 JSON
// endpoint (legacy + new, success + error + auth failures), while
// the default historical shapes stay byte-identical.

func envBody(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("bad JSON %q: %v", body, err)
	}
	return m
}

func assertEnvelopeOK(t *testing.T, path string, body []byte) map[string]any {
	t.Helper()
	m := envBody(t, body)
	if m["ok"] != true {
		t.Fatalf("%s: want ok:true envelope, got %s", path, body)
	}
	data, _ := m["data"].(map[string]any)
	if data == nil {
		t.Fatalf("%s: envelope data missing: %s", path, body)
	}
	return data
}

func assertEnvelopeErr(t *testing.T, path string, body []byte) string {
	t.Helper()
	m := envBody(t, body)
	if m["ok"] != false {
		t.Fatalf("%s: want ok:false envelope, got %s", path, body)
	}
	e, _ := m["error"].(map[string]any)
	code, _ := e["code"].(string)
	msg, _ := e["message"].(string)
	if code == "" || msg == "" {
		t.Fatalf("%s: error code/message missing: %s", path, body)
	}
	return code
}

func TestEnvelopeOptInEverywhere1037(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	env := map[string]string{"X-RMD-Envelope": "1"}

	// Legacy success endpoints (v1 + v2), header and query opt-in.
	for _, path := range []string{
		"/api/v1/status", "/api/v2/status", "/api/v1/stats",
		"/api/v2/stats", "/api/v1/clients", "/api/v2/clients",
		"/api/v1/policies", "/api/v2/policies",
		"/api/v1/version", "/api/v2/version",
		"/api/v1/sales-bot/status", "/api/v1/sales-bot/plans",
	} {
		w := pubReq(t, h, "GET", path, "", pubMasterKey, env)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body.String())
		}
		assertEnvelopeOK(t, path, w.Body.Bytes())
	}
	w := pubReq(t, h, "GET", "/api/v1/status?envelope=1", "", pubMasterKey, nil)
	assertEnvelopeOK(t, "query opt-in", w.Body.Bytes())
	w = pubReq(t, h, "GET", "/api/v2/status", "", pubMasterKey,
		map[string]string{"X-RMD-Envelope": "true"})
	assertEnvelopeOK(t, "true opt-in", w.Body.Bytes())

	// New resources stay enveloped (no double wrap).
	for _, path := range []string{
		"/api/v1/nodes", "/api/v2/resellers", "/api/v1/orders",
		"/api/v2/tickets", "/api/v1/plans", "/api/v2/api-keys",
		"/api/v1/webhooks", "/api/v2/webhooks/deliveries",
	} {
		w := pubReq(t, h, "GET", path, "", pubMasterKey, env)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body.String())
		}
		data := assertEnvelopeOK(t, path, w.Body.Bytes())
		if _, nested := data["ok"]; nested {
			t.Fatalf("%s double-enveloped: %s", path, w.Body.String())
		}
	}

	// OpenAPI: enveloped only on opt-in; spec shape by default.
	w = pubReq(t, h, "GET", "/api/v1/openapi.json", "", pubMasterKey, nil)
	if envBody(t, w.Body.Bytes())["openapi"] == nil {
		t.Fatalf("openapi default must stay a spec: %.200s", w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v2/openapi.json", "", pubMasterKey, env)
	spec := assertEnvelopeOK(t, "openapi enveloped", w.Body.Bytes())
	if spec["openapi"] == nil {
		t.Fatalf("enveloped openapi data = %.200s", w.Body.String())
	}
	raw := w.Body.String()
	for _, needle := range []string{"X-RMD-Envelope", "EnvelopeOk", "EnvelopeError",
		"/api/v2/webhooks/{id}/rotate-secret", "/api/v1/api-keys/{id}"} {
		if !strings.Contains(raw, needle) {
			t.Fatalf("openapi missing %q", needle)
		}
	}

	// Errors: legacy 404/405, auth 401, new-resource 404.
	w = pubReq(t, h, "GET", "/api/v1/clients/nope", "", pubMasterKey, env)
	if w.Code != http.StatusNotFound {
		t.Fatalf("legacy client 404 = %d %s", w.Code, w.Body.String())
	}
	assertEnvelopeErr(t, "legacy 404", w.Body.Bytes())
	w = pubReq(t, h, "DELETE", "/api/v1/status", "", pubMasterKey, env)
	if w.Code < 400 {
		t.Fatalf("legacy method = %d %s", w.Code, w.Body.String())
	}
	assertEnvelopeErr(t, "legacy method error", w.Body.Bytes())
	w = pubReq(t, h, "GET", "/api/v1/status", "", "", env)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("no key = %d %s", w.Code, w.Body.String())
	}
	if code := assertEnvelopeErr(t, "auth 401", w.Body.Bytes()); code != "unauthorized" &&
		code != "error" {
		t.Fatalf("auth error code = %q (%s)", code, w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v2/orders/nope", "", pubMasterKey, env)
	if w.Code != http.StatusNotFound {
		t.Fatalf("order 404 = %d %s", w.Code, w.Body.String())
	}
	assertEnvelopeErr(t, "new 404", w.Body.Bytes())

	// Unknown API routes envelop on opt-in too.
	for _, path := range []string{"/api/v1/nope-resource", "/api/v2/nope-resource"} {
		w = pubReq(t, h, "GET", path, "", pubMasterKey, env)
		if w.Code != http.StatusNotFound {
			t.Fatalf("unknown %s = %d %s", path, w.Code, w.Body.String())
		}
		assertEnvelopeErr(t, path, w.Body.Bytes())
	}

	// Default shapes unchanged (no envelope without opt-in).
	w = pubReq(t, h, "GET", "/api/v1/status", "", pubMasterKey, nil)
	if strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("legacy default changed: %s", w.Body.String())
	}
	w = pubReq(t, h, "GET", "/api/v1/clients/nope", "", pubMasterKey, nil)
	if strings.Contains(w.Body.String(), `"ok":false`) {
		t.Fatalf("legacy error default changed: %s", w.Body.String())
	}

	// Docs page documents the opt-in in both languages.
	for _, lang := range []string{"fa", "en"} {
		w = pubReq(t, h, "GET", "/api/v2/docs?lang="+lang, "", pubMasterKey, nil)
		if !strings.Contains(w.Body.String(), "X-RMD-Envelope") ||
			!strings.Contains(w.Body.String(), "envelope=1") {
			t.Fatalf("docs %s missing envelope opt-in", lang)
		}
	}
}

func TestKeyWebhookEditParity1037(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()

	// Key: create, GET one, PATCH name/scopes/rate, revoke alias.
	w := pubReq(t, h, "POST", "/api/v1/api-keys",
		`{"name":"bot","scopes":["read"],"rate_per_min":60}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create key = %d %s", w.Code, w.Body.String())
	}
	keyID, _ := pubData(t, w)["key"].(map[string]any)["id"].(string)
	w = pubReq(t, h, "GET", "/api/v2/api-keys/"+keyID, "", pubMasterKey, nil)
	if pubData(t, w)["key"].(map[string]any)["name"] != "bot" {
		t.Fatalf("get one key = %s", w.Body.String())
	}
	w = pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID,
		`{"name":"site","scopes":["read","orders:write"],"rate_per_min":30}`,
		pubMasterKey, nil)
	edited := pubData(t, w)
	if edited["name"] != "site" || edited["rate_per_min"] != float64(30) {
		t.Fatalf("edited key = %s", w.Body.String())
	}
	w = pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID,
		`{"scopes":["nope"]}`, pubMasterKey, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad scope edit = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v2/api-keys/"+keyID+"/revoke", `{}`, pubMasterKey, nil)
	if w.Code != http.StatusOK || pubData(t, w)["revoked"] != true {
		t.Fatalf("revoke alias = %d %s", w.Code, w.Body.String())
	}

	// Webhook: create, full PATCH, rotate-secret, short secret refused.
	w = pubReq(t, h, "POST", "/api/v1/webhooks",
		`{"name":"a","url":"http://127.0.0.1:9999/hook","events":["ping"]}`,
		pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create webhook = %d %s", w.Code, w.Body.String())
	}
	whID, _ := pubData(t, w)["webhook"].(map[string]any)["id"].(string)
	w = pubReq(t, h, "PATCH", "/api/v2/webhooks/"+whID,
		`{"name":"b","url":"http://127.0.0.1:8888/h2","events":["order.paid","node.online"],"enabled":false,"secret":"a-long-enough-secret-1"}`,
		pubMasterKey, nil)
	wh := pubData(t, w)
	if wh["name"] != "b" || wh["enabled"] != false ||
		wh["url"] != "http://127.0.0.1:8888/h2" {
		t.Fatalf("edited webhook = %s", w.Body.String())
	}
	w = pubReq(t, h, "PATCH", "/api/v2/webhooks/"+whID,
		`{"secret":"short"}`, pubMasterKey, nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("short secret = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "POST", "/api/v1/webhooks/"+whID+"/rotate-secret",
		`{}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("rotate-secret = %d %s", w.Code, w.Body.String())
	}
	secret, _ := pubData(t, w)["secret"].(string)
	if !strings.HasPrefix(secret, "whsec_") {
		t.Fatalf("rotated secret = %q", secret)
	}
	// Secret never listed again.
	w = pubReq(t, h, "GET", "/api/v1/webhooks", "", pubMasterKey, nil)
	if strings.Contains(w.Body.String(), secret) {
		t.Fatal("webhook list leaked secret")
	}
}
