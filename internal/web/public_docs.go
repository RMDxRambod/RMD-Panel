package web

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"

	"whiteprivatedns/internal/publicapi"
	"whiteprivatedns/internal/version"
)

// Public API documentation (1.0.36): /api/v1/docs (legacy page,
// extended with the bilingual guide), /api/v2/docs (same guide),
// and /api/v1|v2/openapi.json generated from the route table below
// so the spec cannot drift from the handlers it describes.

type pubRoute struct {
	Method  string
	Path    string // under /api/v1 and /api/v2
	Scope   string
	Summary string
	Body    string // example JSON body, "" = none
}

var pubRoutes = []pubRoute{
	{"GET", "/version", "public", "Build version (no key)", ""},
	{"GET", "/status", "read", "Service status + telemetry", ""},
	{"GET", "/stats", "read", "Full live telemetry snapshot", ""},
	{"GET", "/clients", "read", "List clients", ""},
	{"POST", "/clients", "clients:write", "Create client", `{"name":"gamer-01","customer":"","days":30,"months":0,"traffic_limit_gb":100,"max_clients":1,"allowed_ips":[],"download_enabled":true,"enabled":true,"traffic_reset_cycle":"","note":""}`},
	{"GET", "/clients/{id}", "read", "Get client", ""},
	{"PUT", "/clients/{id}", "clients:write", "Update client (v2: PATCH)", `{"days_to_add":30,"enabled":true}`},
	{"DELETE", "/clients/{id}", "clients:write", "Delete client", ""},
	{"POST", "/clients/{id}/renew", "clients:write", "Renew client", `{"days":30}`},
	{"POST", "/clients/{id}/toggle", "clients:write", "Enable/disable client", `{"enabled":false}`},
	{"POST", "/clients/{id}/regenerate-uuid", "clients:write", "Regenerate UUID", ""},
	{"POST", "/clients/{id}/regenerate-secret", "clients:write", "Regenerate register secret", ""},
	{"POST", "/clients/{id}/regenerate-token", "clients:write", "Regenerate register token (alias)", ""},
	{"POST", "/clients/{id}/ips/add", "clients:write", "Bind client IP (alias)", `{"ip":"203.0.113.9"}`},
	{"POST", "/clients/{id}/ips/remove", "clients:write", "Unbind client IP (alias)", `{"ip":"203.0.113.9"}`},
	{"POST", "/clients/{id}/reset-traffic", "clients:write", "Reset traffic counter", ""},
	{"POST", "/clients/{id}/ips", "clients:write", "Bind client IP", `{"ip":"203.0.113.9"}`},
	{"DELETE", "/clients/{id}/ips", "clients:write", "Unbind client IP", `{"ip":"203.0.113.9"}`},
	{"GET", "/policies", "read", "Policy catalogue + overrides", ""},
	{"POST", "/policies", "policies:write", "Toggle a policy", `{"key":"enable_riot","enabled":true}`},
	{"GET", "/plans", "read", "Sales plans + panel products kind=reseller (?owner=master|<reseller id|username>)", ""},
	{"POST", "/plans", "plans:write", "Create sales plan or panel product kind=reseller (owner=master default)", `{"kind":"reseller","billing_mode":"manual","duration_months":1,"max_users":50,"traffic_cap_gb":100,"price_per_user_month":2000}`},
	{"GET", "/plans/{id}", "read", "One sales plan", ""},
	{"PUT", "/plans/{id}", "plans:write", "Replace sales plan", `{"name":"1m","days":30,"traffic_gb":50,"price_toman":150000}`},
	{"PATCH", "/plans/{id}", "plans:write", "Update sales plan / panel product (partial: only sent fields change)", `{"price_toman":150000}`},
	{"DELETE", "/plans/{id}", "plans:write", "Delete sales plan", ""},
	{"GET", "/nodes", "read", "List nodes (online/offline)", ""},
	{"POST", "/nodes", "nodes:write", "Create logical node on a gateway", `{"gateway_id":"<id>","name":"eu-1","tenant_id":"eu1","sni_domains":[],"registered_user_ips":[],"enabled":true}`},
	{"GET", "/nodes/{id}", "read", "One node or gateway", ""},
	{"PATCH", "/nodes/{id}", "nodes:write", "Update logical node (partial)", `{"enabled":false}`},
	{"DELETE", "/nodes/{id}", "nodes:write", "Delete logical node and its clients", ""},
	{"POST", "/nodes/{id}/action", "nodes:write", "Node action: enable|disable", `{"action":"disable"}`},
	{"GET", "/gateways", "read", "List node gateways", ""},
	{"POST", "/gateways", "nodes:write", "Create gateway; join_code shown once", `{"name":"turkey-1","owner_reseller_id":"","domain":"","server_ip":""}`},
	{"GET", "/gateways/{id}", "read", "One node gateway", ""},
	{"PATCH", "/gateways/{id}", "nodes:write", "Update gateway (partial: name/enabled/domain/server_ip/guide_*)", `{"enabled":false}`},
	{"DELETE", "/gateways/{id}", "nodes:write", "Delete gateway with its nodes and clients", ""},
	{"POST", "/gateways/{id}/action", "nodes:write", "Gateway action: enable|disable|approve|reject|join-code|revoke-join-code|rotate-credential|revoke-credential|cache-flush|doh-enable|doh-disable|dot-enable|dot-disable|acme-set (reinstall/update stay panel-only)", `{"action":"join-code"}`},
	{"GET", "/resellers", "read", "List resellers", ""},
	{"POST", "/resellers", "resellers:write", "Create reseller (billing_mode is required: payg = Pay as you go, manual = fixed term/caps; Idempotency-Key)", `{"username":"shop1","password":"StrongPass1!","billing_mode":"manual","duration_days":30,"max_users":50,"traffic_cap_gb":100}`},
	{"GET", "/resellers/{id}", "read", "Get reseller", ""},
	{"PATCH", "/resellers/{id}", "resellers:write", "Update reseller (partial; manual renewal billing_mode=manual + duration_days honours Idempotency-Key)", `{"enabled":true,"sub_theme_id":"gaming-neon"}`},
	{"GET", "/resellers/{id}/wallet", "read", "PAYG panel wallet + ledger page (?limit=&offset=, default latest 200, transactions_total/has_more)", ""},
	{"POST", "/resellers/{id}/wallet", "wallet:write", "Charge/debit PAYG wallet (Idempotency-Key)", `{"action":"credit","amount":500000,"order_id":"ext-123"}`},
	{"GET", "/wallet/{telegram_user_id}", "read", "Bot user wallet", ""},
	{"POST", "/wallet/{telegram_user_id}/adjust", "wallet:write", "Adjust bot wallet (Idempotency-Key)", `{"delta":100000}`},
	{"POST", "/resellers/{id}/wallet/charge", "wallet:write", "Charge PAYG panel wallet (Idempotency-Key)", `{"amount":500000}`},
	{"POST", "/resellers/{id}/wallet/adjust", "wallet:write", "Adjust PAYG panel wallet, signed delta (Idempotency-Key)", `{"delta":-50000}`},
	{"GET", "/wallets/{scope}/{telegram_user_id}", "read", "Bot buyer wallet in master/reseller scope", ""},
	{"POST", "/wallets/{scope}/{telegram_user_id}/adjust", "wallet:write", "Adjust bot buyer wallet in scope (Idempotency-Key)", `{"delta":100000}`},
	{"GET", "/orders", "read", "List orders (?owner=master|<reseller>&status=&kind=&telegram_user_id=)", ""},
	{"GET", "/orders/{id}", "read", "One order (?owner=)", ""},
	{"POST", "/orders/{id}/approve", "orders:write", "Approve pending order", `{"owner":"master"}`},
	{"POST", "/orders/{id}/reject", "orders:write", "Reject pending order", `{"owner":"master","reason":""}`},
	{"GET", "/tickets", "read", "List tickets (?status=)", ""},
	{"POST", "/tickets", "tickets:write", "Create ticket", `{"telegram_user_id":123456,"text":"help"}`},
	{"GET", "/tickets/{id}", "read", "One ticket", ""},
	{"POST", "/tickets/{id}/reply", "tickets:write", "Reply to ticket", `{"text":"done"}`},
	{"POST", "/tickets/{id}/close", "tickets:write", "Close ticket", ""},
	{"GET", "/api-keys", "admin", "List scoped API keys", ""},
	{"POST", "/api-keys", "admin", "Create scoped key (shown once)", `{"name":"my bot","scopes":["read","clients:write"],"rate_per_min":300}`},
	{"GET", "/api-keys/{id}", "admin", "One scoped API key", ""},
	{"PATCH", "/api-keys/{id}", "admin", "Update key name/scopes/rate", `{"name":"my bot","scopes":["read"],"rate_per_min":300}`},
	{"POST", "/api-keys/{id}/rotate", "admin", "Rotate key (shown once)", ""},
	{"POST", "/api-keys/{id}/revoke", "admin", "Revoke key", ""},
	{"DELETE", "/api-keys/{id}", "admin", "Revoke key", ""},
	{"GET", "/webhooks", "webhooks:write", "List webhooks + events", ""},
	{"POST", "/webhooks", "webhooks:write", "Create webhook (secret shown once)", `{"url":"https://example.com/hook","events":["order.paid","client.created"]}`},
	{"GET", "/webhooks/{id}", "webhooks:write", "One webhook", ""},
	{"PATCH", "/webhooks/{id}", "webhooks:write", "Update webhook name/url/events/enabled/secret", `{"name":"shop","url":"https://example.com/hook","events":["order.paid"],"enabled":true}`},
	{"DELETE", "/webhooks/{id}", "webhooks:write", "Delete webhook", ""},
	{"POST", "/webhooks/{id}/test", "webhooks:write", "Send ping test event", ""},
	{"POST", "/webhooks/{id}/rotate-secret", "webhooks:write", "Rotate webhook secret (shown once)", ""},
	{"GET", "/webhooks/{id}/deliveries", "webhooks:write", "Delivery log of one webhook", ""},
	{"GET", "/webhooks/deliveries", "webhooks:write", "Delivery log", ""},
	{"POST", "/cache/flush", "cache:write", "Flush DNS cache (panel + nodes)", ""},
	{"GET", "/api-key", "admin", "Master key status (masked; v1 legacy)", ""},
	{"POST", "/api-key", "admin", "Rotate master key (shown once; v1 legacy)", ""},
	{"GET", "/sales-bot/status", "read", "Sales-bot availability + plans (v1)", ""},
	{"GET", "/sales-bot/plans", "read", "Sales plan catalogue (v1)", ""},
	{"PUT", "/sales-bot/plans", "admin", "Replace sales plan catalogue (v1)", `{"plans":[]}`},
	{"POST", "/sales-bot/clients", "clients:write", "Create subscriber from a sales plan (v1)", `{"plan_id":"m1","name":"gamer-01"}`},
	{"GET", "/sales-bot/config", "read", "Sales-bot texts/payment/plans (v2)", ""},
	{"POST", "/backup", "admin", "Encrypted panel backup archive (v2)", `{"passphrase":"change-me-long"}`},
	{"GET", "/stream/ws", "read", "WebSocket query stream (v1)", ""},
	{"POST", "/clients/{id}/actions/{action}", "clients:write", "Client action: renew|toggle|reset-traffic|regenerate-uuid|regenerate-secret|add-ip|remove-ip (v2)", `{"days":30}`},
	{"PATCH", "/clients/{id}", "clients:write", "Update client (v2)", `{"enabled":true}`},
	{"GET", "/openapi.json", "public", "OpenAPI 3 spec (bind-gated)", ""},
	{"GET", "/docs", "public", "This documentation (bind-gated; v2, ?lang=fa)", ""},
}

// v1OnlyPaths / v2OnlyPaths keep the spec honest: a path listed for
// a version where no handler is mounted is a dead endpoint.
var v1OnlyPaths = map[string]bool{
	"/api-key": true, "/sales-bot/status": true, "/sales-bot/plans": true,
	"/sales-bot/clients": true, "/stream/ws": true,
}
var v2OnlyPaths = map[string]bool{
	"/sales-bot/config": true, "/backup": true, "/docs": true,
	"/clients/{id}/actions/{action}": true,
}

func (ws *WebServer) handlePublicOpenAPI(w http.ResponseWriter, r *http.Request) {
	ws.servePublicOpenAPI(w, r, false)
}

// handlePanelPublicOpenAPI is the dashboard twin: admin session
// required, no API-bind gate (it is a dashboard route).
func (ws *WebServer) handlePanelPublicOpenAPI(w http.ResponseWriter, r *http.Request) {
	ws.servePublicOpenAPI(w, r, true)
}

func (ws *WebServer) servePublicOpenAPI(w http.ResponseWriter, r *http.Request, panel bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	if panel {
		if _, ok := ws.pubAuth(w, r, true); !ok {
			return
		}
	} else if ws.settings != nil && ws.settings.GetAPIBind() != "0.0.0.0" {
		// Same bind gate as docs: the endpoint map does not leak
		// past a localhost-bound API.
		if _, ok := ws.pubAuth(w, r, false); !ok {
			return
		}
	}
	paths := map[string]any{}
	for _, rt := range pubRoutes {
		for _, prefix := range []string{"/api/v1", "/api/v2"} {
			if prefix == "/api/v1" && v2OnlyPaths[rt.Path] {
				continue
			}
			if prefix == "/api/v2" && v1OnlyPaths[rt.Path] {
				continue
			}
			if rt.Path == "/clients/{id}" && rt.Method == "PATCH" && prefix == "/api/v1" {
				continue
			}
			if rt.Path == "/clients/{id}" && rt.Method == "PUT" && prefix == "/api/v2" {
				continue
			}
			full := prefix + rt.Path
			entry, _ := paths[full].(map[string]any)
			if entry == nil {
				entry = map[string]any{}
				paths[full] = entry
			}
			errResp := func(desc string) map[string]any {
				return map[string]any{"description": desc, "content": map[string]any{
					"application/json": map[string]any{
						"schema": map[string]any{"$ref": "#/components/schemas/EnvelopeError"}}}}
			}
			op := map[string]any{
				"summary": rt.Summary,
				"description": "Required scope: " + rt.Scope +
					". Standard envelope: send X-RMD-Envelope: 1 (or ?envelope=1) and EVERY endpoint answers {ok:true,data} / {ok:false,error:{code,message}}; without it, new resources already use the envelope and legacy routes keep their historical shape.",
				"parameters": []map[string]any{{
					"name": "X-RMD-Envelope", "in": "header", "required": false,
					"description": "Send 1 (or ?envelope=1) for the standard envelope on every endpoint, errors included.",
					"schema":      map[string]any{"type": "string", "enum": []string{"1"}},
				}},
				"responses": map[string]any{
					"200": map[string]any{"description": "OK (envelope with X-RMD-Envelope: 1)", "content": map[string]any{
						"application/json": map[string]any{
							"schema": map[string]any{"$ref": "#/components/schemas/EnvelopeOk"}}}},
					"201": map[string]any{"description": "Created (create endpoints)", "content": map[string]any{
						"application/json": map[string]any{
							"schema": map[string]any{"$ref": "#/components/schemas/EnvelopeOk"}}}},
					"400": errResp("Invalid request"),
					"401": errResp("Invalid or missing API key"),
					"403": errResp("Insufficient scope / localhost bind"),
					"404": errResp("Not found"),
					"405": errResp("Method not allowed"),
					"409": errResp("Conflict (duplicate / idempotency payload mismatch or pending)"),
					"429": errResp("Rate limited (X-RateLimit-* headers, Retry-After)"),
					"500": errResp("Internal error"),
					"503": errResp("Idempotency store full / temporarily unavailable"),
				},
			}
			if rt.Body != "" {
				op["requestBody"] = map[string]any{
					"required": true,
					"content": map[string]any{"application/json": map[string]any{
						"example": json.RawMessage(rt.Body),
					}},
				}
			}
			// Every {placeholder} in the path is a required param.
			rest := rt.Path
			for strings.Contains(rest, "{") {
				start := strings.Index(rest, "{")
				end := strings.Index(rest, "}")
				if end < 0 {
					break
				}
				op["parameters"] = append(op["parameters"].([]map[string]any), map[string]any{
					"name": rest[start+1 : end], "in": "path", "required": true,
					"schema": map[string]any{"type": "string"},
				})
				rest = rest[end+1:]
			}
			params := op["parameters"].([]map[string]any)
			if rt.Method == "GET" {
				// List pagination/filter query params.
				for _, q := range []struct{ name, desc string }{
					{"limit", "Page size (default 100, max 500; v2 clients: default 50, max 200)"},
					{"offset", "Page offset (list endpoints)"},
					{"cursor", "v2 clients cursor (next_cursor from previous page)"},
					{"status", "Filter by status (orders/tickets)"},
					{"telegram_user_id", "Filter by Telegram user id (orders)"},
					{"envelope", "1 = standard envelope"},
				} {
					params = append(params, map[string]any{
						"name": q.name, "in": "query", "required": false,
						"description": q.desc,
						"schema":      map[string]any{"type": "string"},
					})
				}
			}
			if strings.Contains(rt.Path, "/wallet") || strings.Contains(rt.Path, "/adjust") ||
				rt.Path == "/clients" && rt.Method == "POST" {
				params = append(params, map[string]any{
					"name": "Idempotency-Key", "in": "header", "required": false,
					"description": "Retry-safe key: same key+payload replays the first response; same key+different payload = 409 idempotency_conflict; records retained 30 days.",
					"schema":      map[string]any{"type": "string"},
				})
			}
			op["parameters"] = params
			if rt.Scope == "public" {
				op["security"] = []map[string]any{}
			}
			entry[strings.ToLower(rt.Method)] = op
		}
	}
	spec := map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title":   "RMD PANEL Public API",
			"version": version.Get().Version,
			"description": "Bearer API for a separate bot/website. Scopes: " +
				strings.Join(publicapi.AllScopes, ", ") +
				". Standard envelope: X-RMD-Envelope: 1 (or ?envelope=1) makes EVERY endpoint answer {ok:true,data} / {ok:false,error:{code,message}}; without it historical shapes stay. Money operations honour Idempotency-Key. Webhooks are HMAC-SHA256 signed (X-RMD-Signature: t=…,v1=…).",
		},
		"servers": []map[string]any{{
			"url":         "/{admin_path}",
			"description": "This panel: every API path lives under the hidden admin path, e.g. https://panel.example.com/ADMIN_PATH/api/v2/clients. Replace ADMIN_PATH with the path from your panel URL. The host panel serves the same /api/v1|v2 contract at the domain root (no admin path).",
			"variables": map[string]any{
				"admin_path": map[string]any{"default": "ADMIN_PATH", "description": "Hidden admin path segment of this install"},
			},
		}},
		"components": map[string]any{
			"schemas": map[string]any{
				"Client": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":                 map[string]any{"type": "string"},
						"name":               map[string]any{"type": "string"},
						"username":           map[string]any{"type": "string", "description": "Alias of name (host-panel name)"},
						"token":              map[string]any{"type": "string"},
						"subscription_url":   map[string]any{"type": "string", "description": "Subscriber portal link /sub/{token}"},
						"dns_primary":        map[string]any{"type": "string"},
						"dns_secondary":      map[string]any{"type": "string", "description": "Always empty: single-address delivery, the second field always stays blank on every device/network (never repeat the Primary)"},
						"dns_pair_status":    map[string]any{"type": "string", "enum": []string{"single", "none"}},
						"ip_password":        map[string]any{"type": "string", "description": "IP registration secret (redacted for read-only keys)"},
						"client_limit":       map[string]any{"type": "integer", "description": "IP-binding cap (0/1 = single IP)"},
						"enabled":            map[string]any{"type": "boolean"},
						"expires_at":         map[string]any{"type": "string", "format": "date-time"},
						"traffic_used_bytes": map[string]any{"type": "integer", "format": "int64"},
						"quota_exceeded":     map[string]any{"type": "boolean"},
					}},
				"Status": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"status":    map[string]any{"type": "string", "example": "healthy"},
						"healthy":   map[string]any{"type": "boolean"},
						"version":   map[string]any{"type": "string"},
						"clients":   map[string]any{"type": "integer"},
						"public_ip": map[string]any{"type": "string"},
						"api_bind":  map[string]any{"type": "string"},
						"telemetry": map[string]any{"type": "object"},
					}},
				"List": map[string]any{
					"type":        "object",
					"description": "List shape: new resources {items,total,limit,offset} inside the envelope; v2 clients {items,next_cursor}; v1 clients {clients,total[,limit,offset]}.",
					"properties": map[string]any{
						"items":       map[string]any{"type": "array", "items": map[string]any{}},
						"total":       map[string]any{"type": "integer"},
						"limit":       map[string]any{"type": "integer"},
						"offset":      map[string]any{"type": "integer"},
						"next_cursor": map[string]any{"type": "string"},
					}},
				"EnvelopeOk": map[string]any{
					"type": "object", "required": []string{"ok", "data"},
					"properties": map[string]any{
						"ok":   map[string]any{"type": "boolean", "enum": []bool{true}},
						"data": map[string]any{},
					}},
				"EnvelopeError": map[string]any{
					"type": "object", "required": []string{"ok", "error"},
					"properties": map[string]any{
						"ok": map[string]any{"type": "boolean", "enum": []bool{false}},
						"error": map[string]any{
							"type": "object", "required": []string{"code", "message"},
							"properties": map[string]any{
								"code":    map[string]any{"type": "string"},
								"message": map[string]any{"type": "string"},
							}},
					}},
			},
			"securitySchemes": map[string]any{
				"BearerAuth": map[string]any{"type": "http", "scheme": "bearer",
					"description": "Scoped API key (rmd_live_…) or the legacy master key (admin)"},
				"ApiKeyAuth": map[string]any{"type": "apiKey", "in": "header", "name": "X-API-Key"},
			},
		},
		"security": []map[string]any{{"BearerAuth": []string{}}, {"ApiKeyAuth": []string{}}},
		"paths":    paths,
	}
	w.Header().Set("Content-Type", "application/json")
	if publicapi.EnvelopeWanted(r) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": spec})
		return
	}
	_ = json.NewEncoder(w).Encode(spec)
}

const pubDocsExamples = `
<h2>Examples / مثال‌ها</h2>
<p>Replace <code>YOUR_API_KEY</code> and the host/admin-path with your own. / کلید و آدرس را با مال خودتان عوض کنید.</p>
<h3>cURL</h3><pre>curl -s "https://panel.example.com/ADMIN_PATH/api/v2/clients" \
  -H "Authorization: Bearer YOUR_API_KEY" -H "X-RMD-Envelope: 1"

curl -s -X POST "https://panel.example.com/ADMIN_PATH/api/v2/resellers/RESELLER_ID/wallet" \
  -H "Authorization: Bearer YOUR_API_KEY" -H "Content-Type: application/json" \
  -H "Idempotency-Key: charge-2026-0001" \
  -d '{"action":"credit","amount":500000}'</pre>
<h3>Python</h3><pre>import requests
BASE = "https://panel.example.com/ADMIN_PATH/api/v2"
H = {"Authorization": "Bearer YOUR_API_KEY"}
r = requests.post(f"{BASE}/clients", headers=H,
                  json={"display_name": "gamer-01", "validity_days": 30})
print(r.status_code, r.json())</pre>
<h3>Node.js</h3><pre>const BASE = "https://panel.example.com/ADMIN_PATH/api/v2";
const res = await fetch(BASE + "/orders?status=approved", {
  headers: { Authorization: "Bearer YOUR_API_KEY" },
});
const { ok, data } = await res.json();
console.log(ok, data.items.length);</pre>
<h3>PHP</h3><pre>&lt;?php
$ch = curl_init("https://panel.example.com/ADMIN_PATH/api/v2/wallet/123456/adjust");
curl_setopt_array($ch, [
  CURLOPT_RETURNTRANSFER =&gt; true,
  CURLOPT_POST =&gt; true,
  CURLOPT_HTTPHEADER =&gt; [
    "Authorization: Bearer YOUR_API_KEY",
    "Content-Type: application/json",
    "Idempotency-Key: topup-0001",
  ],
  CURLOPT_POSTFIELDS =&gt; json_encode(["delta" =&gt; 100000]),
]);
echo curl_exec($ch);</pre>
<h3>Webhook verification / بررسی امضای وبهوک (Python)</h3><pre>import hashlib, hmac
def verify(secret: str, header: str, body: bytes) -&gt; bool:
    parts = dict(p.split("=", 1) for p in header.split(","))
    expected = hmac.new(secret.encode(),
                        f"{parts['t']}.".encode() + body,
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts["v1"])</pre>`

func (ws *WebServer) handlePublicDocs(w http.ResponseWriter, r *http.Request) {
	ws.servePublicDocs(w, r, false)
}

// handlePanelPublicDocs is the dashboard twin: admin session
// required, no API-bind gate (it is a dashboard route).
func (ws *WebServer) handlePanelPublicDocs(w http.ResponseWriter, r *http.Request) {
	ws.servePublicDocs(w, r, true)
}

func (ws *WebServer) servePublicDocs(w http.ResponseWriter, r *http.Request, panel bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	if panel {
		if _, ok := ws.pubAuth(w, r, true); !ok {
			return
		}
	} else if ws.settings != nil && ws.settings.GetAPIBind() != "0.0.0.0" {
		if _, ok := ws.pubAuth(w, r, false); !ok {
			return
		}
	}
	lang := r.URL.Query().Get("lang")
	fa := lang == "fa"
	var rows strings.Builder
	for _, rt := range pubRoutes {
		fmt.Fprintf(&rows, "<li><b>%s</b> /api/v1%s · /api/v2%s — %s <code>[%s]</code></li>",
			rt.Method, html.EscapeString(rt.Path), html.EscapeString(rt.Path),
			html.EscapeString(rt.Summary), html.EscapeString(rt.Scope))
	}
	dir, title := "ltr", "RMD PANEL Public API"
	intro := `<p>Build your own bot or website on this panel. Authenticate with
<code>Authorization: Bearer YOUR_API_KEY</code> (a scoped key from the panel's API page,
or the legacy master key = admin). New resources answer <code>{ok:true,data:…}</code>;
errors <code>{ok:false,error:{code,message}}</code>. Send header
<code>X-RMD-Envelope: 1</code> (or <code>?envelope=1</code>) and EVERY endpoint — legacy
routes and errors included — answers in that standard envelope; without it, legacy
routes keep their historical shape. Every key has a
per-minute rate limit (<code>X-RateLimit-*</code> headers, 429 when exceeded). Money
operations accept <code>Idempotency-Key</code> so retries never double-charge.
Machine-readable spec: <a href="openapi.json">openapi.json</a> · <a href="?lang=fa">فارسی</a></p>`
	if fa {
		dir, title = "rtl", "API عمومی RMD PANEL"
		intro = `<p>ربات یا سایت جدا‌ی خودتان را روی این پنل بسازید. احراز هویت با
<code>Authorization: Bearer YOUR_API_KEY</code> است (کلید scoped از صفحهٔ API پنل، یا کلید
مستر قدیمی = ادمین). منابع تازه پاسخ <code>{ok:true,data:…}</code> و خطا
<code>{ok:false,error:{code,message}}</code> می‌دهند. هدر <code>X-RMD-Envelope: 1</code>
(یا <code>?envelope=1</code>) بفرستید تا همهٔ endpointها — مسیرهای قدیمی و خطاها هم —
با همین قالب استاندارد پاسخ دهند؛ بدون آن مسیرهای قدیمی شکل تاریخی‌شان را نگه
می‌دارند. هر کلید
محدودیت نرخ دقیقه‌ای دارد (هدرهای <code>X-RateLimit-*</code> و خطای 429). عملیات پولی
<code>Idempotency-Key</code> می‌گیرند تا تکرار درخواست دوباره شارژ نکند.
مشخصات ماشینی: <a href="openapi.json">openapi.json</a> · <a href="?lang=en">English</a></p>`
	}
	if panel {
		// The panel page opens this guide from an authenticated
		// fetch (blob tab): relative links would resolve against
		// the blob and die, and a plain navigation to the twin
		// carries no session token. Keep them as plain text; the
		// page's own buttons cover fa/en/openapi.
		intro = strings.NewReplacer(
			`<a href="openapi.json">openapi.json</a>`, `<code>openapi.json</code>`,
			`<a href="?lang=fa">فارسی</a>`, `فارسی`,
			`<a href="?lang=en">English</a>`, `English`,
		).Replace(intro)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="%s" dir="%s"><head><meta charset="utf-8">
<title>%s</title><style>
body{margin:0;background:#0b0f19;color:#e5e7eb;font-family:ui-sans-serif,system-ui,"Segoe UI",Tahoma,sans-serif;line-height:1.7}
main{max-width:56rem;margin:0 auto;padding:2.5rem 1.5rem}
h1{color:#00f0ff}h2{margin-top:2rem}code{color:#00f0ff}pre{background:#111827;padding:1rem;border-radius:8px;overflow-x:auto;direction:ltr;text-align:left}
ul{list-style:none;padding:0}li{border-inline-start:2px solid #1f2937;padding:.3rem .75rem;font-family:ui-monospace,Consolas,monospace;font-size:.9rem;direction:ltr;text-align:left}
b{color:#10b981}a{color:#38bdf8}</style></head><body><main>
<h1>%s</h1>%s
<h2>Scopes / دسترسی‌ها</h2><p><code>%s</code></p>
<h2>Webhooks / وبهوک‌ها</h2><p><code>%s</code><br>
Signature header: <code>X-RMD-Signature: t=&lt;unix&gt;,v1=HMAC-SHA256(secret, t + "." + body)</code>;
retries with backoff; delivery log at <code>GET /webhooks/deliveries</code>.
Managing webhooks (create/update/delete/rotate-secret), revoking an API key, or raising a key's
rate limit from a <b>dashboard session</b> requires re-authentication:
<code>{"current_password":"…","code":"…"}</code> in the body (code only when 2FA is on;
DELETE may use the <code>X-Current-Password</code>/<code>X-TOTP-Code</code> headers).
API-key callers are unchanged.</p>
<h2>Endpoints</h2><ul>%s</ul>%s
</main></body></html>`,
		map[bool]string{true: "fa", false: "en"}[fa], dir, title, title, intro,
		html.EscapeString(strings.Join(publicapi.AllScopes, ", ")),
		html.EscapeString(strings.Join(PublicWebhookEvents, ", ")),
		rows.String(), pubDocsExamples)
}
