# RMD PANEL API — Developer Guide

Connect your own Telegram bot, sales website, or any system to RMD PANEL.
The same API exists on **both panels** (host panel and server panel), with in-panel docs:

- `GET /api/v1/docs` — in-panel documentation (FA/EN)
- `GET /api/v1/openapi.json` — OpenAPI spec for Swagger/Postman/client generation

`/api/v2/*` mirrors the same routes.

## Quick start

1. Panel → **API & Developer** → create an API key with the scopes you need.
   The key is shown **once**; store it in an environment variable immediately.
2. Send it on every request:

```http
Authorization: Bearer rmd_xxxxxxxxxxxxxxxxxxxx
Content-Type: application/json
```

3. Check connectivity:

```bash
curl -H "Authorization: Bearer $RMD_API_KEY" https://panel.example.com/api/v1/status
```

Success: `{"ok": true, "data": {...}}` — Error: `{"ok": false, "error": {"code": "...", "message": "..."}}`.

## Key security

- Never put the key in code, git, or browser-side frontend; server-side only.
- One key per bot/site with the **least scopes** needed; revoke individually if leaked.
- Rotate: create a new key, swap it in your bot, then revoke the old one.
- The panel stores only a hash; a lost key cannot be recovered.

Scopes: `read`, `clients:write`, `resellers:write`, `wallet:write`, `orders:write`,
`tickets:write`, `nodes:write`, `webhooks:write`, `admin` (everything, incl. key management).
The legacy master key keeps working as `admin`.

## Rate limits

Per-key requests/minute with `X-RateLimit-Limit`, `X-RateLimit-Remaining`,
`X-RateLimit-Reset` headers. Over the limit: `429 rate_limited`; retry after Reset with backoff.

## Idempotency (money operations)

Send a unique `Idempotency-Key` header per money operation (e.g. wallet charge).
Retries return the first result; money never moves twice.

```bash
curl -X POST https://panel.example.com/api/v1/resellers/RESELLER_ID/wallet/charge \
  -H "Authorization: Bearer $RMD_API_KEY" -H "Idempotency-Key: charge-2026-0001" \
  -H "Content-Type: application/json" -d '{"amount": 100000}'
```

## Resources

- Status: `GET /status`, `GET /version`, `GET /stats`, `GET|POST /policies`, `POST /cache/flush`
- Clients: `GET|POST /clients`, `GET|PUT|DELETE /clients/{id}`,
  `POST /clients/{id}/renew|toggle|regenerate-token|reset-traffic`,
  `POST|DELETE /clients/{id}/ips`. Create returns subscription URL, primary/secondary DNS
  and the IP-registration password for delivery to your buyer.
- Nodes: `GET /nodes`, `GET /nodes/{id}` (online state, usage)
- Resellers: `GET|POST /resellers`, `GET|PUT /resellers/{id}` (incl. assigned theme),
  `GET /resellers/{id}/wallet`, charge via `POST /resellers/{id}/wallet/charge` `{"amount":100000}` (host) or `POST /resellers/{id}/wallet` `{"action":"credit","amount":100000}` (server)
- Orders: `GET /orders`, `GET /orders/{id}`
- Tickets: `GET /tickets`, `GET /tickets/{id}`, `POST /tickets/{id}/reply`, `POST /tickets/{id}/close`
- API keys: `GET|POST /api-keys`, `POST /api-keys/{id}/rotate`, `DELETE /api-keys/{id}`
- Webhooks: `GET|POST /webhooks`, `DELETE /webhooks/{id}`,
  `POST /webhooks/{id}/test`, `GET /webhooks/{id}/deliveries`

All paths are under `/api/v1` (or `/api/v2`).

## Webhooks

The panel POSTs events to your URL:

```json
{"event": "order.paid", "id": "evt_...", "created_at": 1735000000,
 "data": {"order_id": "...", "amount": 99000}}
```

Headers: `X-RMD-Event`, `X-RMD-Delivery`, `X-RMD-Signature: t=<unix>,v1=<hex>`
where `v1` is HMAC-SHA256 with your webhook secret over `t + "." + body`.
Verify the signature, reject timestamps older than 5 minutes, respond fast,
and dedupe by event `id`.
Non-2xx responses are retried with backoff; attempts appear in the delivery log.

Events: `client.created`, `client.renewed`, `client.deleted`, `order.paid`,
`wallet.charged`, `ticket.created`, `ticket.replied`, `reseller.created`,
`node.online`, `node.offline` (server panel).

```php
$body = file_get_contents('php://input');
parse_str(strtr($_SERVER['HTTP_X_RMD_SIGNATURE'] ?? '', ',', '&'), $parts);
$t = $parts['t'] ?? '0';
if (abs(time() - (int)$t) > 300) { http_response_code(401); exit; }
$expected = hash_hmac('sha256', $t . '.' . $body, getenv('RMD_WEBHOOK_SECRET'));
if (!hash_equals($expected, $parts['v1'] ?? '')) { http_response_code(401); exit; }
$event = json_decode($body, true);
```

## Examples

Runnable examples live in [`integrations/examples/`](../integrations/examples/):
a Python Telegram bot, a Node client, and a PHP website integration.
Keys come from environment variables; no real secrets are included.

```python
import os, requests
API = os.environ["RMD_PANEL_URL"] + "/api/v1"
H = {"Authorization": "Bearer " + os.environ["RMD_API_KEY"]}
r = requests.post(API + "/clients", headers=H, json={"username": "ali01", "days": 30})
print(r.json()["data"]["subscription_url"])
```

```js
const res = await fetch(process.env.RMD_PANEL_URL + "/api/v1/clients", {
  method: "POST",
  headers: { Authorization: "Bearer " + process.env.RMD_API_KEY, "Content-Type": "application/json" },
  body: JSON.stringify({ username: "ali01", days: 30 }),
});
console.log((await res.json()).data.subscription_url);
```

## Errors

| HTTP | code | meaning |
|---|---|---|
| 400 | `bad_request` | invalid input |
| 401 | `unauthorized` | missing/wrong key |
| 403 | `forbidden` | insufficient scope |
| 404 | `not_found` | resource not found |
| 409 | `conflict` | conflict (e.g. duplicate username) |
| 429 | `rate_limited` | retry after Reset |
| 500 | `internal` | panel error |
