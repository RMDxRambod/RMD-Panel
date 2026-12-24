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
	{"POST", "/clients", "clients:write", "Create client", `{"name":"gamer-01","days":30,"traffic_limit_gb":100}`},
	{"GET", "/clients/{id}", "read", "Get client", ""},
	{"PUT", "/clients/{id}", "clients:write", "Update client (v2: PATCH)", `{"days_to_add":30,"enabled":true}`},
	{"DELETE", "/clients/{id}", "clients:write", "Delete client", ""},
	{"POST", "/clients/{id}/renew", "clients:write", "Renew client", `{"days":30}`},
	{"POST", "/clients/{id}/toggle", "clients:write", "Enable/disable client", `{"enabled":false}`},
	{"POST", "/clients/{id}/regenerate-uuid", "clients:write", "Regenerate UUID", ""},
	{"POST", "/clients/{id}/regenerate-secret", "clients:write", "Regenerate register secret", ""},
	{"POST", "/clients/{id}/reset-traffic", "clients:write", "Reset traffic counter", ""},
	{"POST", "/clients/{id}/ips", "clients:write", "Bind client IP", `{"ip":"203.0.113.9"}`},
	{"DELETE", "/clients/{id}/ips", "clients:write", "Unbind client IP", `{"ip":"203.0.113.9"}`},
	{"GET", "/policies", "read", "Policy catalogue + overrides", ""},
	{"POST", "/policies", "admin", "Toggle a policy", `{"key":"enable_riot","enabled":true}`},
	{"GET", "/plans", "read", "Sales plans", ""},
	{"GET", "/plans/{id}", "read", "One sales plan", ""},
	{"GET", "/nodes", "read", "List nodes (online/offline)", ""},
	{"GET", "/nodes/{id}", "read", "One node or gateway", ""},
	{"GET", "/resellers", "read", "List resellers", ""},
	{"POST", "/resellers", "resellers:write", "Create reseller", `{"username":"shop1","password":"StrongPass1!","billing_mode":"payg"}`},
	{"GET", "/resellers/{id}", "read", "Get reseller", ""},
	{"PATCH", "/resellers/{id}", "resellers:write", "Update reseller (partial)", `{"enabled":true,"sub_theme_id":"gaming-neon"}`},
	{"GET", "/resellers/{id}/wallet", "read", "PAYG panel wallet + ledger", ""},
	{"POST", "/resellers/{id}/wallet", "wallet:write", "Charge/debit PAYG wallet (Idempotency-Key)", `{"action":"credit","amount":500000,"order_id":"ext-123"}`},
	{"GET", "/wallet/{telegram_user_id}", "read", "Bot user wallet", ""},
	{"POST", "/wallet/{telegram_user_id}/adjust", "wallet:write", "Adjust bot wallet (Idempotency-Key)", `{"delta":100000}`},
	{"GET", "/orders", "read", "List orders (?status=&telegram_user_id=)", ""},
	{"GET", "/orders/{id}", "read", "One order", ""},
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
	{"GET", "/openapi.json", "public", "OpenAPI 3 spec (bind-gated)", ""},
	{"GET", "/docs", "public", "This documentation (bind-gated)", ""},
}

func (ws *WebServer) handlePublicOpenAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	// Same bind gate as docs: the endpoint map does not leak past a
	// localhost-bound API.
	if ws.settings != nil && ws.settings.GetAPIBind() != "0.0.0.0" {
		if _, ok := ws.pubAuth(w, r, false); !ok {
			return
		}
	}
	paths := map[string]any{}
	for _, rt := range pubRoutes {
		for _, prefix := range []string{"/api/v1", "/api/v2"} {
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
					"400": errResp("Invalid request"),
					"401": errResp("Invalid or missing API key"),
					"403": errResp("Insufficient scope / localhost bind"),
					"404": errResp("Not found"),
					"429": errResp("Rate limited (X-RateLimit-* headers)"),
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
			if strings.Contains(rt.Path, "{") {
				name := rt.Path[strings.Index(rt.Path, "{")+1 : strings.Index(rt.Path, "}")]
				op["parameters"] = append(op["parameters"].([]map[string]any), map[string]any{
					"name": name, "in": "path", "required": true,
					"schema": map[string]any{"type": "string"},
				})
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
		"servers": []map[string]any{{"url": "/" + ws.settings.GetAdminPath(), "description": "This panel (hidden admin path)"}},
		"components": map[string]any{
			"schemas": map[string]any{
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
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	if ws.settings != nil && ws.settings.GetAPIBind() != "0.0.0.0" {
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
retries with backoff; delivery log at <code>GET /webhooks/deliveries</code>.</p>
<h2>Endpoints</h2><ul>%s</ul>%s
</main></body></html>`,
		map[bool]string{true: "fa", false: "en"}[fa], dir, title, title, intro,
		html.EscapeString(strings.Join(publicapi.AllScopes, ", ")),
		html.EscapeString(strings.Join(PublicWebhookEvents, ", ")),
		rows.String(), pubDocsExamples)
}
