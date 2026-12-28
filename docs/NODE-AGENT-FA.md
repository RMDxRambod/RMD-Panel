# نود ایجنت (Node Agent) — حالت dedicated و gateway مشترک

باینری فعلی یک حالت نود دارد:

```bash
whiteprivatedns node -config /path/node.json -join-code-file /path/join-code.txt
whiteprivatedns node check  -config /path/node.json   # اعتبارسنجی + تست تعارض bind
whiteprivatedns node status -config /path/node.json   # وضعیت فعلی از فایل status.json
```

## اصول شبکه

- **مدیریت کاملاً outbound است.** نود هیچ پورت مدیریتی ورودی ندارد؛ با کد
  یک‌بارمصرف join می‌شود و بعد به‌صورت دوره‌ای به endpoint خنثیِ connect
  پنل heartbeat می‌زند. آدرس ورود مدیر پنل داخل باینری نیست و هرگز تماس
  گرفته نمی‌شود.
- **سرویس کاربر نهایی روی پورت‌های استاندارد است:** DNS روی 53 (UDP+TCP)،
  HTTP روی 80 و HTTPS/SNI روی 443، به‌علاوهٔ پورت‌های بازی تاریخی
  (5223/5222/2099/8393). پورت رندوم برای DNS کنسول/روتر قابل استفاده نیست؛
  کانفیگ نود پورت غیراستاندارد 53/80/443 را رد می‌کند مگر با
  `allow_nonstandard_ports: true` که فقط برای آزمایشگاه/تست است.
- **IP/دامنه دستی نیست.** نود IP خروجی خودش را تشخیص می‌دهد و دامنه را از
  hostname ماشین می‌گیرد؛ مرکز هنگام تأیید `public_ip`/`domain` نهایی را
  تأیید یا تعیین می‌کند. `bind_ip`/`domain` در کانفیگ فقط override اختیاری
  روی سرور چند-IP هستند. bind همیشه روی یک IP مشخص است (`0.0.0.0` رد
  می‌شود). قبل از join و شروع، همهٔ سوکت‌ها preflight می‌شوند؛ تعارض same
  IP/port با خطای روشن `bind conflict` باعث خروج می‌شود، نه شروع نصفه.
  هنگام شروع واقعی هم هر listener باید bind شود وگرنه هیچ‌کدام بالا
  نمی‌مانند.
- **هویت نود خودساخته است.** نود در اولین اجرا کلید Ed25519 و سرتیفیکیت
  self-signed خودش را می‌سازد (کلید خصوصی `node-key.pem` با مجوز 0600،
  هرگز از سرور خارج نمی‌شود) و CSR می‌فرستد تا مرکز در صورت تمایل
  سرتیفیکیت صادرشده برگرداند. درخواست‌های join/heartbeat با کلید نود
  امضا می‌شوند (`X-Node-Signature` روی timestamp+path+sha256(body)) و
  سرتیفیکیت نود به‌عنوان client certificate در TLS ارائه می‌شود. مدیر در
  پنل fingerprint کلید + IP/دامنهٔ تشخیص‌داده‌شده را می‌بیند و تأیید می‌کند.

## جریان اتصال و تأیید مدیر (pending approval)

1. مدیر در پنل یک **کد یک‌بارمصرف کوتاه‌عمر** برای اتصال نود می‌سازد.
2. نود با کد outbound join می‌کند و در وضعیت **`pending_approval`** می‌ماند:
   فقط یک credential موقتِ polling می‌گیرد، **config کاربران/پلن نمی‌گیرد**
   (اگر مرکز اشتباهاً بفرستد، نود ردش می‌کند) و **هیچ listener کاربر نهایی
   فعال نیست**.
3. مدیر در پنل IP/دامنه و fingerprint را بررسی و تأیید (یا رد) می‌کند.
4. heartbeat بعدی وضعیت را برمی‌گرداند:
   - `pending_approval` — همچنان بسته، فقط polling.
   - `approved` — credential نهایی تحویل داده می‌شود (فایل 0600)، بعد config
     نسخه‌دار اعمال و سرویس فعال می‌شود. سرور باید credential نهایی را تا
     وقتی نود با همان heartbeat نزده دوباره تحویل دهد تا پاسخ گم‌شده نود
     را گیر نیندازد.
   - `rejected` / `disabled` / `expired` — listenerها بسته، وضعیت روشن در
     status و heartbeat، polling ادامه دارد تا برگشت تصمیم/تمدید دیده شود.
   - `invalid_credential` (اشتباه/ناشناس) و `duplicate_credential` (تکراری) —
     fail-closed: سرویس بسته می‌شود. این با قطع شبکه فرق دارد؛ در قطع شبکه
     (transport error) نود با آخرین config تأییدشده به سرویس ادامه می‌دهد و
     وضعیت `offline` گزارش می‌شود.

## دو شکل استقرار

### dedicated — هر نود، IP خودش

هر instance فایل config، پوشهٔ data و فایل log جدا دارد (و روی سرور چند-IP با override `bind_ip` روی IP خودش قفل می‌شود) و دقیقاً
یک tenant منطقی سرویس می‌دهد. چند instance روی یک سرور با IPهای متفاوت
کنار هم اجرا می‌شوند.

### gateway — چند نود منطقی روی یک IP

یک پروسس gateway ورودی مشترک 53/80/443 را روی IP مشترک bind می‌کند.
nodeهای منطقی (tenantها) **bind جداگانه روی همان IP/port ندارند**. مسیریابی
هر کوئری DNS و هر اتصال SNI/HTTP:

1. IP ثبت‌شدهٔ کاربر → tenant صاحب آن حساب.
2. اگر یک IP زیر چند tenant ثبت شده باشد (مثلاً CGNAT مشترک)، دامنهٔ
   کوئری یا SNI/Host مقصد تصمیم می‌گیرد: tenant یکتایی که پلن/پروفایلش آن
   دامنه را proxy یا block می‌کند برنده است؛ اگر چند tenant چنین باشند
   درخواست رد می‌شود (حدس زده نمی‌شود). اگر هیچ‌کدام proxy/block نکنند،
   پاسخ direct برای همه یکی است و اولین candidate قطعی سرویس می‌دهد.
3. IP ناشناس فقط وقتی سرویس می‌گیرد که `default_tenant_id` مشخص باشد یا
   دقیقاً یک tenant فعال `allow_all` وجود داشته باشد؛ وگرنه REFUSED/قطع.
4. IP ثبت‌شده زیر tenant غیرفعال، به tenant دیگری نشت نمی‌کند؛ رد می‌شود.

ایزولاسیون ساختاری است: هر tenant دیتابیس رمزنگاری‌شده، matcher (پلن/قوانین)،
کش، آمار و لیست کاربران جدا دارد. مصرف، disable و خطا به‌ازای هر tenant جدا
گزارش می‌شود. حذف tenant از snapshot یعنی همان لحظه از جدول مسیریابی بیرون
می‌رود.

## قرارداد outbound با مرکز

### Join — `POST /api/node/join`

```json
{
  "join_code": "…", "instance_id": "node-…", "mode": "gateway",
  "name": "…", "version": "v…", "bind_ip": "203.0.113.10",
  "public_ip": "203.0.113.10",
  "secondary_public_ip": "203.0.113.11",
  "domain": "gw.example.com",
  "ports": {"dns": 53, "http": 80, "https": 443}
}
```

پاسخ موفق (200/201):

```json
{
  "status": "joined", "node_id": "gw-1", "credential": "…",
  "heartbeat_interval_sec": 30,
  "config": { "config_version": 1, "enabled": true, "tenants": [ … ] }
}
```

- کد join یک‌بارمصرف است؛ نود آن را ذخیره یا لاگ نمی‌کند. از فایل
  (`-join-code-file`) یا env ‏(`WPDNS_NODE_JOIN_CODE`) خوانده می‌شود.
- `instance_id` قبل از مصرف کد روی دیسک ذخیره می‌شود. **الزام سمت سرور:**
  join با همان کد + همان `instance_id` باید idempotent باشد (اگر پاسخ گم شد،
  تلاش دوباره همان `node_id`/`credential` را برگرداند)، وگرنه یک قطعی شبکه
  کد را می‌سوزاند.
- credential برگشتی در `<data_dir>/node-credential.json` با مجوز `0600`
  ذخیره می‌شود و فقط به‌صورت `Authorization: Bearer` در heartbeat می‌رود.

### Heartbeat — `POST /api/node/heartbeat`

بدنه: `node_id`، `instance_id`، `mode`، `version`، `bind_ip`، `public_ip`، `secondary_public_ip` (فقط وقتی DNS ساده روی آدرس دوم همان میزبان واقعاً سرویس می‌دهد؛ این آدرس هرگز به‌عنوان Secondary به خریدار تحویل داده نمی‌شود و تحویل همیشه تک‌آدرس با خانهٔ دوم خالی است)،
`domain`، `ports`، `state`، `enabled`، `serving`، `config_version` اعمال‌شده،
`health` (وضعیت، خطای آخر، وضعیت هر tenant)، `usage` کلی از شمارنده‌های
واقعی هسته (کوئری DNS، رلهٔ فعال/کل، بایت ارسالی/دریافتی، کش، CPU/RAM،
`boot_id` برای تشخیص ری‌استارت شمارنده‌ها) و `tenants[]` با مصرف جدا و
`client_usage[]` تجمعی هر کاربر (`traffic_used_bytes` ذخیره‌شده + pending).

پاسخ:

```json
{ "status": "ok", "enabled": true, "heartbeat_interval_sec": 30,
  "config_version": 42, "config": { …snapshot کامل… } }
```

- اگر `config_version` مرکز از نسخهٔ اعمال‌شده جلوتر است، snapshot کامل
  (`config`) باید همراه پاسخ بیاید. نسخهٔ قدیمی‌تر نادیده گرفته می‌شود،
  نسخهٔ مساوی no-op است، snapshot نامعتبر رد می‌شود و نسخه جلو نمی‌رود تا
  مرکز اصلاح و دوباره بفرستد (خطا در heartbeat بعدی دیده می‌شود).
- `enabled: false` یا وضعیت `disabled`/`suspended`/`revoked` یعنی disable:
  listenerهای DNS/SNI بسته می‌شوند (اتصال/کوئری جدید هیچ سوکتی نمی‌بیند)،
  وضعیت در `status.json` و heartbeat روشن `disabled` است و heartbeat
  outbound ادامه دارد تا re-enable سریع فهمیده شود. اتصال‌های برقرار
  قبلی قطع نمی‌شوند و با idle timeout تخلیه می‌شوند.
- قطع ارتباط با مرکز، نود را نمی‌خواباند: آخرین snapshot اعمال‌شده از کش
  `0600` روی دیسک سرویس می‌دهد و وضعیت `offline` گزارش می‌شود. snapshot
  کش‌شدهٔ disabled بعد از ری‌استارت هم disabled می‌ماند.

### چرخش توکن در نصب مجدد — `POST /api/node/rotate-credential`

نصب مجدد دو حالت توکن دارد: پیش‌فرض همان credential قبلی می‌ماند و
هیچ تماسی با پنل گرفته نمی‌شود؛ با `--new-token` نود خودش (با همان
credential فعلی + امضای کلید هویت ثبت‌شده در join + همان
`instance_id`) از پنل خودش برای همان gateway توکن تازه می‌گیرد:
همان هویت، کاربران، IPها، مصرف، حجم و زمان باقی‌مانده، بدون کد
اتصال و بدون تأیید دوباره.

- `POST /api/node/rotate-credential` (prepare): توکن تازه صادر
  می‌شود و توکن قبلی تا commit معتبر می‌ماند؛ تلاش دوباره همان
  توکن در انتظار را برمی‌گرداند (idempotent).
- `POST /api/node/rotate-credential/commit` با توکن **جدید**:
  توکن قبلی باطل می‌شود. اولین heartbeat با توکن جدید هم همین
  commit را انجام می‌دهد.
- `POST /api/node/rotate-credential/abort` قبل از commit: توکن
  قبلی دوباره نهایی و توکن تازه باطل می‌شود (rollback شکست صدور).
- فقط gateway تأییدشده می‌چرخد؛ credential موقتِ منتظر تأیید رد
  می‌شود. توکن خام فقط در پاسخ HTTPS و فایل `0600` credential
  است و هیچ‌جا چاپ/لاگ نمی‌شود.

### Snapshot کانفیگ نسخه‌دار

```json
{
  "config_version": 42,
  "enabled": true,
  "default_tenant_id": "t1",
  "tenants": [{
    "tenant_id": "t1", "enabled": true, "domain": "t1.example.com",
    "allowed_plans": ["gaming"], "allow_all": false,
    "plan_definitions": {"gaming": ["enable_riot", "enable_steam"]},
    "rules": {"enable_riot": true},
    "custom_blocked": [], "custom_direct": [],
    "clients": [{
      "id": "c1", "name": "…", "allowed_ips": ["203.0.113.7"],
      "profile_plan": "gaming", "custom_policies": ["enable_riot"],
      "max_clients": 2, "traffic_limit_gb": 50, "traffic_used_bytes": 123,
      "expires_at": 1798761600, "enabled": true
    }]
  }]
}
```

- snapshot کامل است، نه delta: tenant/کاربر غایب، محلی حذف می‌شود و اعمال
  idempotent است.
- شکل قدیمی تک‌tenant ‏(`{enabled, allowed_plans, clients}` بدون `tenants`)
  هم پذیرفته و به یک tenant نرمال می‌شود. حالت dedicated بیشتر از یک
  tenant را رد می‌کند.
- توکن اشتراک و register secret کاربر اختیاری است (`token`/
  `register_secret` در هر client): فقط وقتی فرستاده شود نود پورتال همان
  حساب را سرویس می‌دهد (پایین). بدون آن رکورد محلی توکن مصنوعی تصادفی
  دارد که هیچ‌جا قابل استفاده نیست و بین آپدیت‌ها حفظ می‌شود.
  `traffic_used_bytes` فقط وقتی در snapshot باشد authoritative است؛
  وگرنه شمارندهٔ تجمعی محلی عقب نمی‌رود.
- قوانین هر پلن از پنل sync می‌شود (`plan_definitions` در هر tenant؛
  دسته‌های هر پلن در تنظیمات پنل قابل ویرایش است و در heartbeat بعدی
  اعمال می‌شود). دسته‌های همیشه‌قفل (دانلود، AI، dev403، GeForce NOW،
  ادبلاک، FamilySafe) از پنل قابل فعال‌کردن نیستند و snapshot حاوی
  آن‌ها کامل رد می‌شود. نبودن `plan_definitions` یعنی پیش‌فرض داخلی.
- سقف کلاینت هر کاربر (`max_clients` در هر client) تعداد IP/دستگاه
  ثبت‌شدهٔ همان حساب است: ۰ یا ۱ یعنی یک IP، بالاتر یعنی چند IP تا
  سقف (ثبت IP تازه بعد از پرشدن سقف جای قدیمی‌ترین را می‌گیرد).
  snapshot با IP بیشتر از سقف کامل رد می‌شود و IPهای ثبت‌شده روی
  پورتال نود در heartbeat به پنل گزارش و ذخیره می‌شوند.
- انقضا و سقف هر نود منطقی: `expires_at` و `max_clients` و
  `traffic_limit_gb`/`traffic_limit_bytes` در هر tenant و `expires_at` در
  سطح کل نود. snapshot با client بیشتر از `max_clients` کامل رد می‌شود؛
  tenant منقضی/از سقف گذشته از مسیریابی خارج می‌شود؛ انقضای کل نود
  listenerها را مثل disable می‌بندد. غیرفعال/حذف/انقضای کاربر در snapshot
  بعدی اعمال می‌شود و watcher داخلی بین heartbeatها هم انقضا/سقف را
  اعمال می‌کند.

## پورتال اشتراک و ثبت IP روی نود

همان قرارداد پنل مشتری: `GET /sub/<token>` (صفحه/JSON) و
`POST /ip/<token>` با بدنهٔ `{"secret":"…","ip":"…"}` (رمز ثبت؛ IP اختیاری
و پیش‌فرض آدرس خود کاربر). توکن/رمز اشتباه یک پاسخ یکسان می‌گیرند.
سطح ارائه، تا حد معماری فعلی:

- روی HTTP ‏80 وقتی Host دامنهٔ gateway/tenant باشد، ورودی مشترک آن نام را
  به‌جای relay به‌صورت محلی سرویس می‌دهد.
- روی listener ‏DoH ‏(8443) وقتی گواهی تنظیم شده باشد.
- روی 443 برای دامنهٔ tenant خاتمهٔ TLS نیست (گواهی عمومی معتبر به‌ازای هر
  tenant لازم دارد)؛ لینک canonical اشتراک بهتر است روی پنل مرکزی/مشتری
  با HTTPS باشد و این سطح، معادل محلی روی نود است.
- `custom_proxied`/رکورد پین‌شده مثل پنل مشتری قفل و خالی است (راه دور
  زدن قفل پلن). قوانین خارج از `allowed_plans` توسط matcher رد و به‌صورت
  warning در وضعیت tenant گزارش می‌شوند.

## کانفیگ instance

نمونه‌ها: `node.dedicated.example.json` و `node.gateway.example.json` در
ریشهٔ ریپو. مسیرهای نسبی نسبت به پوشهٔ فایل config حل می‌شوند. پیش‌فرض‌ها:
`data_dir=<configdir>/data`، ‏`log_file=<data_dir>/node.log`،
credential و `status.json` و کش snapshot داخل `data_dir`، دیتابیس هر tenant
در `<data_dir>/tenants/<tenant_id>/`.

DoT ‏(853) و DoH ‏(8443) اختیاری‌اند و فقط با `tls.cert_file/key_file`
(گواهی دامنهٔ خود نود/gateway) روی همان `bind_ip` بالا می‌آیند؛ مسیریابی
همچنان با IP ثبت‌شده است.

## مرزهای MVP (صریح)

- IP بایند و پاسخ DNS فقط IPv4 است (هستهٔ فعلی پاسخ A می‌دهد)؛ نود
  IPv6-only پشتیبانی نمی‌شود.
- در gateway، hostname جدا برای DoT هر tenant نیست؛ یک گواهی gateway برای
  همه است. دامنهٔ هر tenant گزارش می‌شود ولی کلید مسیریابی نیست؛ کلید،
  IP ثبت‌شده + دامنه/SNI مقصد است. IP یکسان زیر چند tenant برای دامنه‌ای
  که چند tenant proxy می‌کنند مبهم و رد می‌شود؛ حل کامل آن credential
  به‌ازای کاربر می‌خواهد (مثلاً توکن DoH) که در این MVP نیست.
- ACME داخلی در حالت نود نیست؛ گواهی DoT/DoH را اپراتور/اینستالر می‌گذارد.
  اگر bind IP خصوصی پشت NAT باشد، public IP تأییدشدهٔ مرکز فقط وقتی کار
  می‌کند که فوروارد 53/80/443 واقعاً به نود برسد؛ تأیید مدیر باید همین را
  بررسی کند.
- پنل وب/ادمین روی نود نیست (مدیریت فقط outbound به مرکز است)؛ پورتال
  اشتراک/ثبت IP فقط روی HTTP ‏80 با Host دامنهٔ tenant و روی DoH ‏8443
  است، نه خاتمهٔ TLS روی 443. سرتیفیکیت self-signed هویت نود برای DoT/DoH
  کاربر نهایی نیست (Android گواهی عمومی معتبر می‌خواهد).
- tenant حذف‌شده تا خاموشی پروسس runtimeش باز می‌ماند (رله‌های در جریان
  مصرفشان را تمام کنند و tenant برگشته بدون جنگ قفل دیتابیس reuse شود)؛
  از جدول مسیریابی همان لحظه حذف است.
- مصرف تقریبیِ واقعی است: بایت رله از شمارنده‌های هسته (هندشیک + هر دو
  جهت)، مصرف کاربر تجمعیِ ذخیره‌شده + pending؛ کوئری DNS به‌ازای tenant از
  آمار همان tenant. `boot_id` ری‌استارت شمارنده‌های since-boot را مشخص
  می‌کند.

## آدرس دوم DNS همان نود (اختیاری؛ تحویل همچنان تک‌آدرس)

تحویل به خریدار همیشه تک‌آدرس است: فقط Primary داده می‌شود و خانهٔ دوم (Secondary/DNS 2) در روتر، گوشی، کنسول و DNS Changer همیشه خالی می‌ماند؛ Primary در خانهٔ دوم تکرار نمی‌شود. آدرس دوم زیر فقط یک listener اضافه روی همان سرور است و هرگز به‌عنوان Secondary تحویل داده نمی‌شود. اگر خواستید، یک IPv4 عمومی دوم به **همان سرور نود** اضافه کنید و در `node.json` تنظیم کنید:

```json
{
  "secondary_bind_ip": "203.0.113.11",
  "secondary_public_ip": "203.0.113.11"
}
```

- `secondary_bind_ip` آدرسی است که روی خود میزبان assign شده و DNS ساده (UDP+TCP پورت ۵۳) روی آن هم bind می‌شود. پشت NAT، `secondary_public_ip` فرم عمومی آن است؛ فقط یکی را بدهید، دیگری همان فرض می‌شود.
- آدرس دوم باید با `bind_ip`/`public_ip` متفاوت باشد؛ تکراری صریحاً رد می‌شود.
- UDP+TCP پورت ۵۳ را برای آدرس دوم در فایروال باز کنید و نود را ری‌استارت کنید.
- نود فقط وقتی هر دو listener آدرس دوم واقعاً بالا باشند `secondary_public_ip` را در join/heartbeat گزارش می‌کند، ولی پنل آن را به خریدار تحویل نمی‌دهد: تحویل همیشه «تک‌آدرس» با خانهٔ دوم خالی است؛ هرگز تکرار Primary، نود دیگر یا ریزالور عمومی داده نمی‌شود.
- نصب مجدد/آپدیت با همان دستور نصب فعلی این دو فیلد را حفظ می‌کند؛ دستور نصب عوض نشده است.
