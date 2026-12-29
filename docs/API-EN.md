# RMD PANEL API — Developer Guide

Connect your own Telegram bot, sales website, or any system to RMD PANEL.
The same API exists on **both panels** (host panel and server panel), with in-panel docs:

- `GET /api/v2/docs` (`?lang=fa` for Persian) — in-panel documentation;
  `GET /api/v1/docs` is the Swagger viewer over the same spec
- `GET /api/v1/openapi.json` and `GET /api/v2/openapi.json` — OpenAPI spec
  for Swagger/Postman/client generation (real mounted routes only)

`/api/v2/*` mirrors the same routes.

> **Base URL / admin path.** On the **server panel** every API path lives
> under the hidden admin path: `https://panel.example.com/ADMIN_PATH/api/v2/...`
> (replace `ADMIN_PATH` with the segment from your panel URL). On the
> **host panel** the same contract is at the domain root:
> `https://panel.example.com/api/v2/...`. Examples below show the host form;
> insert `/ADMIN_PATH` before `/api` on a server panel.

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

## Standard envelope

New resources always answer `{ok:true,data:...}` /
`{ok:false,error:{code,message}}`. Legacy routes
(status/version/stats/clients/policies/cache…) keep their
historical shapes for deployed bots — but send this header and
**every endpoint** (legacy and new, success and error, auth and
rate-limit failures included) answers in the standard envelope.
Identical on the host and server panels:

```http
X-RMD-Envelope: 1
```

Or add `?envelope=1` to the URL instead. New integrations should
always send it for one uniform shape. The HTML docs page and the
binary backup download are not JSON and stay as they are.

## Key security

- Never put the key in code, git, or browser-side frontend; server-side only.
- One key per bot/site with the **least scopes** needed; revoke individually if leaked.
- Rotate: create a new key, swap it in your bot, then revoke the old one.
- The panel stores only a hash; a lost key cannot be recovered.

Scopes: `read`, `clients:write`, `resellers:write`, `wallet:write`, `orders:write`,
`tickets:write`, `nodes:write`, `webhooks:write`, `cache:write` (cache flush),
`policies:write` (policy toggles), `plans:write` (sales plans), `admin` (everything, incl. key management;
`api-keys` reads/writes always need `admin`, webhook reads need `webhooks:write`).
The legacy master key keeps working as `admin`.

## Rate limits

Per-key requests/minute with `X-RateLimit-Limit`, `X-RateLimit-Remaining`,
`X-RateLimit-Reset` headers. Defaults: scoped key 300/min (configurable per
key, max 10000), master key/session 1200/min, failed-auth brake 60/min per IP.
Over the limit: `429 rate_limited` with `Retry-After`; retry after Reset with backoff.

## Idempotency (money operations)

Send a unique `Idempotency-Key` header per money operation (e.g. wallet charge).
Retries return the first result (`Idempotency-Replayed: true`); money never
moves twice. Same key with a **different payload** is `409 idempotency_conflict`;
a key whose first attempt crashed mid-operation is `409 idempotency_pending`
(reconcile, do not blindly retry). Records are retained **30 days**.

```bash
curl -X POST https://panel.example.com/ADMIN_PATH/api/v2/resellers/RESELLER_ID/wallet \
  -H "Authorization: Bearer $RMD_API_KEY" -H "Idempotency-Key: charge-2026-0001" \
  -H "Content-Type: application/json" -d '{"action":"credit","amount":100000}'
```

## Resources

- Status: `GET /status` → `{status:"healthy",healthy,version,clients,public_ip,api_bind,telemetry}`,
  `GET /version`, `GET /stats`, `GET|POST /policies` (`policies:write`), `POST /cache/flush` (`cache:write`)
- Clients: `GET|POST /clients`, `GET|PUT|DELETE /clients/{id}`,
  `POST /clients/{id}/renew|toggle|regenerate-uuid|regenerate-secret|reset-traffic`
  (v2: `POST /clients/{id}/actions/{action}`), list pagination `?limit=&offset=`
  (v2 clients: `?limit=&cursor=` → `{items,next_cursor}`),
  `POST|DELETE /clients/{id}/ips`. Create returns subscription URL, the
  single Primary DNS, `dns_secondary` (always empty) and
  `dns_pair_status` (`single`|`none`; the second field always
  stays blank on every device/network — never repeat the
  Primary) and the IP-registration password.
- Nodes: `GET /nodes`, `GET /nodes/{id}` (online state, usage)
- Gateways/nodes write (`nodes:write`): `POST /gateways` (returns the one-time `join_code`), `PATCH|DELETE /gateways/{id}`, `POST /gateways/{id}/action` (`enable|disable|approve|reject|join-code|revoke-join-code|rotate-credential|revoke-credential|cache-flush|doh-enable|doh-disable|dot-enable|dot-disable|acme-set`); `POST /nodes`, `PATCH|DELETE /nodes/{id}`, `POST /nodes/{id}/action` (`enable|disable`). Reinstall and node update directives stay panel-only and are refused through the API. Client create also accepts `customer`, `months`, `expires_at` (unix), `allowed_ips` (list), `enabled`, `download_enabled`, `traffic_reset_cycle`, `note` and `node_id`.
- Resellers: `GET|POST /resellers`, `GET|PUT /resellers/{id}` (incl. assigned theme
  and `max_users`, the per-panel user cap — a non-negative integer, **0 =
  unlimited**, enforced for Pay-as-you-go panels too; reseller sale offers
  carry their own `max_users` next to the offer duration, renewing updates
  the cap to the new offer, and deleting a user frees a slot; the free
  panel trial defaults to 1 day / 5 users). `billing_mode` is the panel
  type: `payg` = **Pay as you go** (panel wallet, fixed fee + per
  active user, minimum charge; active while balance remains) and
  `manual` = **Manual** (fixed duration `manual_duration_days`, user
  cap `max_users`, traffic cap `traffic_cap_gb` and fixed price
  `manual_price`; caps use 0 = unlimited). Creating a reseller panel
  in the panel and adding a panel product in the bot web panel both
  start with these two options and neither is pre-selected — the
  admin chooses, then sees that type's form. Bot panel products are
  stored as `panel_products` in the panel-sale settings and buyers
  see each product's type and caps before buying. On a Manual panel,
  when the duration or volume ends the panel and its users pause
  until renewal and no data is deleted. Existing resellers and
  Pay as you go panels keep their behaviour, and Edit reseller shows
  the model type and the user cap for both models,
  `GET /resellers/{id}/wallet`, charge via `POST /resellers/{id}/wallet/charge` `{"amount":100000}` (host) or `POST /resellers/{id}/wallet` `{"action":"credit","amount":100000}` (server)
- Plans: `GET /plans`, `GET /plans/{id}` (`read`, or `plans:write`);
  `POST /plans`, `PUT|PATCH|DELETE /plans/{id}` (`plans:write`)
- Orders: `GET /orders`, `GET /orders/{id}`
- Tickets: `GET /tickets`, `GET /tickets/{id}`, `POST /tickets/{id}/reply`, `POST /tickets/{id}/close`
- API keys: `GET|POST /api-keys`, `GET /api-keys/{id}`,
  `PUT|PATCH /api-keys/{id}` (edit name/scopes/rate; host also
  enabled/expires_at), `POST /api-keys/{id}/rotate`,
  `POST /api-keys/{id}/revoke` or `DELETE /api-keys/{id}`.
  The same full edit exists in both panels' UI.
- Webhooks: `GET|POST /webhooks`, `GET /webhooks/{id}`,
  `PUT|PATCH /webhooks/{id}` (edit name/url/events/enabled/secret),
  `DELETE /webhooks/{id}`, `POST /webhooks/{id}/test`,
  `POST /webhooks/{id}/rotate-secret`,
  `GET /webhooks/{id}/deliveries`. Same full edit in both UIs.

All paths are under `/api/v1` (or `/api/v2`).

## Webhooks

The panel POSTs events to your URL:

```json
{"event": "order.paid", "id": "<delivery-id>", "created_at": 1735000000,
 "data": {"order_id": "...", "amount": 99000}}
```

Headers: `X-RMD-Event`, `X-RMD-Delivery`, `X-RMD-Signature: t=<unix>,v1=<hex>`
where `v1` is HMAC-SHA256 with your webhook secret over `t + "." + body`.
Verify the signature, reject timestamps older than 5 minutes, respond fast,
and dedupe by event `id`.
Non-2xx responses are retried with backoff; attempts appear in the delivery log.

Events (both panels): `client.created`, `client.renewed`, `client.deleted`,
`order.paid`, `wallet.charged`, `ticket.created`, `ticket.replied`,
`reseller.created`, `node.online`, `node.offline`, `ping` (test).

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
| 400 | `invalid_request` | invalid input |
| 401 | `unauthorized` | missing/wrong key |
| 403 | `insufficient_scope` / `api_bound_localhost` | scope missing / API bound to localhost |
| 404 | `not_found` | resource not found |
| 405 | `method_not_allowed` | wrong verb |
| 409 | `idempotency_conflict` / `idempotency_pending` | key reuse rules (above) |
| 429 | `rate_limited` | retry after Reset / `Retry-After` |
| 500 | `internal` | panel error |
| 503 | `idempotency_store_full` | retry later |

List shapes: new resources `{items,total,limit,offset}` inside `data`;
v2 clients `{items,next_cursor}`; v1 clients `{clients,total}` (plus
`limit/offset` when paged). With `X-RMD-Envelope: 1` every shape above is
wrapped as `{ok:true,data:...}` and errors as `{ok:false,error:{code,message}}`
(v2 legacy routes otherwise answer RFC 9457 `application/problem+json`).

### Differences between the two panels

Same contract, a few honest differences: server panel paths carry the
`/ADMIN_PATH` prefix, host panel paths do not; reseller wallet charge is
`POST /resellers/{id}/wallet {"action":"credit","amount":N}` on the server
panel and `POST /resellers/{id}/wallet/charge {"amount":N}` on the host
panel; key create returns the secret once on both (`key` field; list/get
never echo it, only `prefix`/`has_secret`-style metadata); reseller theme
is set via `PATCH /resellers/{id} {"sub_theme_id":...}` and node assignment
via the reseller `node_mode`/`allowed_node_ids` fields on both; auth is
`Authorization: Bearer` or `X-API-Key` on both (scoped `rmd_live_…` keys or
the legacy master key as admin); `GET /version` is public on both, docs are
`/api/v2/docs` (+`/api/v1/docs` Swagger on the server panel).
