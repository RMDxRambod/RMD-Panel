# مستندات API پنل RMD — راهنمای توسعه‌دهنده

با این API می‌توانید ربات تلگرام جدا، سایت فروش، یا هر سیستم خودتان را به پنل RMD وصل کنید.
همین API در **هر دو پنل** هست: پنل هاست و پنل سرور. مستندات تعاملی و OpenAPI هم داخل خود پنل است:

- `GET /api/v2/docs?lang=fa` — مستندات داخل پنل (فارسی؛ `?lang=en` انگلیسی)؛
  `GET /api/v1/docs` نمایشگر Swagger روی همان مشخصات است
- `GET /api/v1/openapi.json` و `GET /api/v2/openapi.json` — مشخصات OpenAPI برای Swagger/Postman/تولید کلاینت

نسخهٔ دوم هم با همان مسیرها روی `/api/v2/*` در دسترس است.

> **آدرس پایه و مسیر ادمین:** در **پنل سرور** همهٔ مسیرهای API زیر مسیر مخفی
> ادمین‌اند: `https://panel.example.com/ADMIN_PATH/api/v2/...` (به‌جای
> `ADMIN_PATH` همان تکه‌ای را بگذارید که در آدرس پنل‌تان هست). در **پنل هاست**
> همان قرارداد روی ریشهٔ دامنه است: `https://panel.example.com/api/v2/...`.
> مثال‌های زیر فرم هاست‌اند؛ روی پنل سرور قبل از `/api` مقدار `/ADMIN_PATH` را اضافه کنید.

## شروع سریع

۱. وارد پنل شوید ← بخش **API و توسعه‌دهنده** ← «ساخت کلید API». scopeهای لازم را انتخاب کنید.
کلید فقط **یک بار** نمایش داده می‌شود؛ همان لحظه در جای امن (متغیر محیطی) ذخیره‌اش کنید.
۲. هر درخواست را با هدر زیر بفرستید:

```http
Authorization: Bearer rmd_xxxxxxxxxxxxxxxxxxxx
Content-Type: application/json
```

۳. تست اتصال:

```bash
curl -H "Authorization: Bearer $RMD_API_KEY" https://panel.example.com/api/v1/status
```

پاسخ موفق:

```json
{"ok": true, "data": {"status": "healthy", "healthy": true, "version": {"version": "1.0.37"}, "clients": 128, "public_ip": "203.0.113.5", "api_bind": "0.0.0.0", "telemetry": {}}}
```

پاسخ خطا همیشه همین قالب است:

```json
{"ok": false, "error": {"code": "unauthorized", "message": "Missing or invalid API key"}}
```

## قالب استاندارد پاسخ (Envelope)

منابع جدید همیشه با قالب `{ok:true,data:...}` و خطای
`{ok:false,error:{code,message}}` پاسخ می‌دهند. مسیرهای قدیمی
(status/version/stats/clients/policies/cache و…) برای سازگاری با
ربات‌های قبلی شکل تاریخی خودشان را حفظ کرده‌اند؛ اما اگر هدر زیر
را بفرستید، **همهٔ endpointها** — قدیمی و جدید، موفق و خطا، حتی
خطای احراز هویت و محدودیت نرخ — با همان قالب استاندارد پاسخ
می‌دهند. این رفتار در هر دو پنل هاست و سرور دقیقاً یکسان است:

```http
X-RMD-Envelope: 1
```

یا به‌جای هدر، پارامتر `?envelope=1` را به آدرس اضافه کنید.
پیشنهاد ما برای اتصال‌های تازه: همیشه این هدر را بفرستید تا یک
قالب واحد داشته باشید. صفحهٔ مستندات HTML و دانلود بکاپ (باینری)
قالب JSON نیستند و همان‌طور می‌مانند.

```bash
curl -H "Authorization: Bearer $RMD_API_KEY" \
  -H "X-RMD-Envelope: 1" \
  https://panel.example.com/api/v1/clients
# {"ok": true, "data": {"clients": [...], "total": 3}}
```

## امنیت کلید

- کلید را هرگز داخل کد، گیت، یا سمت مرورگر (فرانت سایت) نگذارید؛ فقط سمت سرور ربات/سایت شما.
- برای هر ربات/سایت یک کلید جدا با **کمترین scope لازم** بسازید؛ اگر لو رفت فقط همان را لغو کنید.
- چرخش کلید: کلید تازه بسازید، در ربات جایگزین کنید، بعد کلید قبلی را لغو کنید.
- پنل فقط هش کلید را نگه می‌دارد؛ کلید گم‌شده قابل بازیابی نیست، تازه بسازید.

### Scopeها

| scope | دسترسی |
|---|---|
| `read` | خواندن وضعیت، آمار، کاربران، نودها، نماینده‌ها، سفارش‌ها، تیکت‌ها |
| `clients:write` | ساخت/ویرایش/حذف/تمدید کاربر و IP |
| `resellers:write` | ساخت/ویرایش نماینده |
| `wallet:write` | شارژ و تنظیم کیف پول (پنل نماینده / خریدار) |
| `orders:write` | عملیات سفارش |
| `tickets:write` | پاسخ و بستن تیکت |
| `nodes:write` | عملیات نود |
| `cache:write` | خالی‌کردن کش (`POST /cache/flush`) |
| `policies:write` | تغییر قوانین/دسته‌های گیمینگ (`POST /policies`) |
| `webhooks:write` | مدیریت وبهوک‌ها (خواندن وبهوک هم همین scope را می‌خواهد) |
| `plans:write` | ساخت/ویرایش/حذف پلن فروش (`POST|PUT|PATCH|DELETE /plans`)؛ خواندن پلن با `read` یا همین scope |
| `admin` | همه‌چیز، ازجمله مدیریت کلیدهای API |

کلید قدیمی مستر پنل همچنان با دسترسی `admin` کار می‌کند.

## محدودیت نرخ (Rate limit)

هر کلید سقف درخواست در دقیقه دارد. هدرهای پاسخ:

```
X-RateLimit-Limit: 300
X-RateLimit-Remaining: 299
X-RateLimit-Reset: 1735000000
```

پیش‌فرض کلید scoped ‏۳۰۰ درخواست/دقیقه (قابل تنظیم تا ۱۰۰۰۰)، کلید مستر/نشست
۱۲۰۰/دقیقه و ترمز احراز ناموفق ۶۰/دقیقه برای هر IP است. عبور از سقف یعنی `429`
با کد `rate_limited` و هدر `Retry-After`؛ بعد از زمان Reset دوباره تلاش کنید (backoff).

## Idempotency برای عملیات پولی

برای شارژ کیف پول و هر عملیات پولی هدر `Idempotency-Key` با یک شناسهٔ یکتا برای هر عملیات بفرستید.
اگر شبکه قطع شد و دوباره فرستادید، پنل همان نتیجهٔ اول را برمی‌گرداند
(`Idempotency-Replayed: true`) و پول دوبار جابه‌جا نمی‌شود. همان کلید با
**بدنهٔ متفاوت** یعنی `409 idempotency_conflict` و کلیدی که تلاش اولش وسط کار
قطع شده `409 idempotency_pending` است (اول تطبیق بدهید، کورکورانه تکرار نکنید).
رکوردها **۳۰ روز** نگه داشته می‌شوند. شارژ کیف پول نماینده در پنل هاست
`POST /resellers/{id}/wallet/charge {"amount":N}` و در پنل سرور
`POST /resellers/{id}/wallet {"action":"credit","amount":N}` است:

```bash
curl -X POST https://panel.example.com/ADMIN_PATH/api/v2/resellers/RESELLER_ID/wallet \
  -H "Authorization: Bearer $RMD_API_KEY" \
  -H "Idempotency-Key: charge-2026-0001" \
  -H "Content-Type: application/json" \
  -d '{"action":"credit","amount":100000}'
```

## منابع و مسیرها

### وضعیت و آمار
- `GET /api/v1/status` — وضعیت پنل، نسخه، شمار نود/کاربر/نماینده
- `GET /api/v1/version`
- `GET /api/v1/stats` — آمار مصرف و سلامت
- `GET /api/v1/policies` / `POST /api/v1/policies` — دسته‌های گیمینگ و قوانین
- `POST /api/v1/cache/flush` — خالی‌کردن کش پنل و نودها (`cache:write`)

### کاربران (اشتراک DNS)
- `GET /api/v1/clients` — فهرست
- `POST /api/v1/clients` — ساخت: `{"username":"ali01","days":30,"client_limit":2,"node_id":"..."}`
- `GET /api/v1/clients/{id}`
- `PUT /api/v1/clients/{id}` — ویرایش (روز، حجم، سقف IP، یادداشت، دانلود باز/بسته)
- `DELETE /api/v1/clients/{id}`
- `POST /api/v1/clients/{id}/renew` — `{"days":30}`
- `POST /api/v1/clients/{id}/toggle` — فعال/غیرفعال
- `POST /api/v1/clients/{id}/regenerate-token` — رمز/لینک تازهٔ ثبت IP
- `POST /api/v1/clients/{id}/reset-traffic`
- `POST /api/v1/clients/{id}/ips` و `DELETE /api/v1/clients/{id}/ips` — ثبت/حذف IP

پاسخ ساخت کاربر شامل لینک اشتراک، تنها DNS اصلی (Primary)، `dns_secondary` همیشه خالی و `dns_pair_status` (`single`|`none`؛ خانهٔ دوم در روتر، گوشی، کنسول و DNS Changer همیشه خالی می‌ماند و Primary در آن تکرار نمی‌شود) و رمز ثبت IP است تا ربات شما همان را به خریدار تحویل دهد.

### نودها
- `GET /api/v1/nodes` — فهرست نودها با آنلاین/آفلاین و مصرف
- `GET /api/v1/nodes/{id}`
- نوشتن گیت‌وی/نود (اسکوپ `nodes:write`): ساخت `POST /api/v1/gateways` (کد اتصال `join_code` فقط همان یک بار برگردانده می‌شود)، ویرایش/حذف `PATCH|DELETE /api/v1/gateways/{id}` و اکشن `POST /api/v1/gateways/{id}/action` (`enable|disable|approve|reject|join-code|revoke-join-code|rotate-credential|revoke-credential|cache-flush|doh-enable|doh-disable|dot-enable|dot-disable|acme-set`)؛ ساخت نود منطقی `POST /api/v1/nodes`، ویرایش/حذف `PATCH|DELETE /api/v1/nodes/{id}` و اکشن `enable|disable`. نصب مجدد و دستور آپدیت نود فقط از پنل است و از API رد می‌شود. ساخت کلاینت هم `customer`، `months`، `expires_at` (یونیکس)، `allowed_ips` (لیست)، `enabled`، `download_enabled`، `traffic_reset_cycle`، `note` و `node_id` می‌گیرد.

### نماینده‌ها و کیف پول پنل
- `GET /api/v1/resellers` / `GET /api/v1/resellers/{id}`
- `POST /api/v1/resellers` — ساخت نماینده؛ `billing_mode` نوع پنل است:
  `payg` یعنی **Pay as you go** (کیف پول پنل، هزینهٔ ثابت + هر کاربر
  فعال و حداقل شارژ؛ تا وقتی موجودی هست فعال است) و `manual` یعنی
  **دستی** (مدت ثابت `manual_duration_days`، سقف کاربر `max_users`،
  سقف حجم `traffic_cap_gb` و قیمت ثابت `manual_price`؛ سقف‌ها با
  ۰ = نامحدودند). در ساخت پنل نمایندگی داخل پنل و در افزودن محصول
  پنل در پنل تحت وب ربات، اول همین دو گزینه می‌آیند و هیچ‌کدام
  پیش‌فرض انتخاب نیست؛ ادمین خودش انتخاب می‌کند و بعد فرم همان نوع
  را می‌بیند. محصول‌های پنل ربات در `panel_products` تنظیمات فروش
  پنل ذخیره می‌شوند و خریدار نوع و سقف‌های هر محصول را پیش از خرید
  می‌بیند. در مدل دستی بعد از تمام‌شدن مدت یا حجم، پنل و کاربرانش
  تا تمدید غیرفعال می‌شوند و داده‌ای پاک نمی‌شود. نماینده‌های
  قبلی و Pay as you go موجود بدون تغییر رفتار می‌مانند و ویرایش
  نماینده نوع مدل و سقف کاربر را در هر دو مدل نشان می‌دهد
- `PUT /api/v1/resellers/{id}` — ویرایش سقف‌ها و تم اختصاصی نماینده؛
  `max_users` سقف تعداد کاربر پنل است (عدد صحیح نامنفی، **۰ = نامحدود**،
  برای پنل Pay as you go هم اعمال می‌شود). هر پیشنهاد فروش نمایندگی کنار
  مدتش `max_users` خودش را دارد، تمدید سقف را به پیشنهاد تازه به‌روز
  می‌کند و حذف کاربر جا باز می‌کند؛ تست رایگان پنل پیش‌فرض ۱ روز /
  ۵ کاربر است
- شارژ کیف پول پنل (`wallet:write` + Idempotency-Key): در پنل هاست `POST /api/v1/resellers/{id}/wallet/charge` با `{"amount":100000}` و در پنل سرور `POST /api/v1/resellers/{id}/wallet` با `{"action":"credit","amount":100000}`
- `GET /api/v1/resellers/{id}/wallet` — موجودی و دفتر تراکنش

### پلن‌های فروش
- `GET /api/v1/plans` / `GET /api/v1/plans/{id}` — خواندن با `read` یا `plans:write`
- `POST /api/v1/plans` و `PUT|PATCH|DELETE /api/v1/plans/{id}` — ساخت/ویرایش/حذف پلن فروش با scope ‏`plans:write` در هر دو پنل

### سفارش‌ها و تیکت‌ها
- `GET /api/v1/orders` / `GET /api/v1/orders/{id}`
- `GET /api/v1/tickets` / `GET /api/v1/tickets/{id}`
- `POST /api/v1/tickets/{id}/reply` — `{"text":"..."}`
- `POST /api/v1/tickets/{id}/close`

### کلیدهای API
- `GET /api/v1/api-keys` — فهرست (بدون نمایش کلید)
- `POST /api/v1/api-keys` — `{"name":"my-bot","scopes":["read","clients:write"]}` ← کلید یک بار برمی‌گردد
- `GET /api/v1/api-keys/{id}` — یک کلید
- `PUT|PATCH /api/v1/api-keys/{id}` — ویرایش نام و scope و سقف نرخ
  (در پنل هاست همچنین فعال/غیرفعال و زمان انقضا)
- `POST /api/v1/api-keys/{id}/rotate` — چرخش
- `POST /api/v1/api-keys/{id}/revoke` یا `DELETE /api/v1/api-keys/{id}` — لغو فوری

همین ویرایش کامل در رابط کاربری هر دو پنل هم هست (بخش API و
توسعه‌دهنده ← ویرایش کلید).

### وبهوک‌ها
- `GET /api/v1/webhooks` / `POST /api/v1/webhooks` — `{"url":"https://your.site/hook","events":["order.paid","client.created"]}`
- `GET /api/v1/webhooks/{id}` — یک وبهوک
- `PUT|PATCH /api/v1/webhooks/{id}` — ویرایش کامل نام/URL/رویدادها/فعال‌غیرفعال/secret
- `DELETE /api/v1/webhooks/{id}`
- `POST /api/v1/webhooks/{id}/test` — ارسال ping آزمایشی
- `POST /api/v1/webhooks/{id}/rotate-secret` — چرخش secret (یک بار نمایش داده می‌شود)
- `GET /api/v1/webhooks/{id}/deliveries` — لاگ تحویل و نتیجهٔ retryها

همین ویرایش کامل در رابط کاربری هر دو پنل هم هست (ویرایش وبهوک).

## وبهوک رویدادها

وقتی رویدادی رخ دهد پنل به URL شما POST می‌زند:

```json
{"event": "order.paid", "id": "evt_...", "created_at": 1735000000,
 "data": {"order_id": "...", "amount": 99000}}
```

هدرها: `X-RMD-Event`، `X-RMD-Delivery` و `X-RMD-Signature: t=<unix>,v1=<hex>` که
`v1` برابر HMAC-SHA256 با secret وبهوک شما روی رشتهٔ `t + "." + body` است.
حتماً امضا را بررسی کنید و timestamp قدیمی‌تر از ۵ دقیقه را رد کنید.
اگر سرور شما 2xx ندهد، پنل با backoff چند بار retry می‌کند و نتیجه در لاگ تحویل دیده می‌شود.
پاسخ شما باید سریع باشد؛ کار سنگین را صف کنید. رویدادها ممکن است تکراری برسند؛ با `id` رویداد dedupe کنید.

رویدادها (هر دو پنل): `client.created`، `client.renewed`، `client.deleted`، `order.paid`،
`wallet.charged`، `ticket.created`، `ticket.replied`، `reseller.created`،
`node.online`، `node.offline` و `ping` (تست).

نمونهٔ بررسی امضا در PHP:

```php
$body = file_get_contents('php://input');
parse_str(strtr($_SERVER['HTTP_X_RMD_SIGNATURE'] ?? '', ',', '&'), $parts);
$t = $parts['t'] ?? '0';
if (abs(time() - (int)$t) > 300) { http_response_code(401); exit; }
$expected = hash_hmac('sha256', $t . '.' . $body, getenv('RMD_WEBHOOK_SECRET'));
if (!hash_equals($expected, $parts['v1'] ?? '')) { http_response_code(401); exit; }
$event = json_decode($body, true);
```

## مثال‌ها

مثال کامل و آمادهٔ اجرا در پوشهٔ [`integrations/examples/`](../integrations/examples/) است:
ربات تلگرام پایتون، کلاینت Node و اتصال سایت PHP. در همهٔ مثال‌ها کلید از متغیر محیطی خوانده می‌شود
و هیچ secret واقعی داخلشان نیست.

### Python

```python
import os, requests
API = os.environ["RMD_PANEL_URL"] + "/api/v1"
H = {"Authorization": "Bearer " + os.environ["RMD_API_KEY"]}
r = requests.post(API + "/clients", headers=H, json={"username": "ali01", "days": 30})
print(r.json()["data"]["subscription_url"])
```

### Node.js

```js
const res = await fetch(process.env.RMD_PANEL_URL + "/api/v1/clients", {
  method: "POST",
  headers: { Authorization: "Bearer " + process.env.RMD_API_KEY, "Content-Type": "application/json" },
  body: JSON.stringify({ username: "ali01", days: 30 }),
});
console.log((await res.json()).data.subscription_url);
```

### PHP

```php
$ch = curl_init(getenv('RMD_PANEL_URL') . '/api/v1/clients');
curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true,
  CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . getenv('RMD_API_KEY'), 'Content-Type: application/json'],
  CURLOPT_POSTFIELDS => json_encode(['username' => 'ali01', 'days' => 30])]);
$data = json_decode(curl_exec($ch), true)['data'];
echo $data['subscription_url'];
```

## خطاها

| HTTP | code | معنی |
|---|---|---|
| 400 | `bad_request` | ورودی نامعتبر |
| 401 | `unauthorized` | کلید نیست/غلط است |
| 403 | `forbidden` | scope کلید کافی نیست |
| 404 | `not_found` | منبع پیدا نشد |
| 409 | `conflict` | تعارض (مثلاً نام کاربری تکراری) |
| 429 | `rate_limited` | سقف نرخ؛ بعد از Reset تلاش کنید |
| 500 | `internal` | خطای داخلی پنل |
