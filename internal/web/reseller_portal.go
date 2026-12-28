package web

import (
	"net/http"
	"strings"
)

// Neutral reseller sign-in surface (buyer-facing).
//
// Panel delivery cards used to hand the buyer "<origin>/resellers",
// a path no route ever served: the buyer who just paid (or took the
// free trial) landed on a bare 404. The real reseller API lived only
// below the hidden admin prefix, which must never leak into a buyer
// link. This surface is the fix: /reseller/login serves a
// self-contained sign-in page at the root, and /reseller/api/* is an
// exact allowlist onto the reseller-scoped handlers (session +
// roleReseller enforced there, exactly as under the admin prefix).
// No admin route is reachable through it, and the page carries no
// master brand and no technical status beyond سرورها: آنلاین/آفلاین.

// resellerPortalAPIAllowed is the exact suffix allowlist under
// /reseller/api/. Anything else is the same bare 404 a stranger gets.
func resellerPortalAPIAllowed(suffix string) bool {
	// Path traversal segments never ride the prefix allowlist
	// ("nodes/../settings" must not reach settings handlers).
	for _, seg := range strings.Split(suffix, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return false
		}
	}
	switch suffix {
	case "login", "me", "wallet", "clients", "nodes", "settings", "sales":
		return true
	}
	return strings.HasPrefix(suffix, "clients/") || strings.HasPrefix(suffix, "nodes/")
}

// serveResellerPortal routes the neutral reseller surface. It
// reports whether the path belonged to it.
func (ws *WebServer) serveResellerPortal(w http.ResponseWriter, r *http.Request, inner http.Handler, p string) bool {
	switch {
	case p == "/resellers":
		// Links already delivered to buyers: land on the real
		// sign-in page instead of the 404 they used to get.
		http.Redirect(w, r, "/reseller/login", http.StatusFound)
		return true
	case p == "/reseller" || p == "/reseller/login":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return true
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(strings.Replace(resellerPortalPage, "__TG_CATALOG__", telegramCatalogJSON(true), 1)))
		return true
	case strings.HasPrefix(p, "/reseller/api/"):
		suffix := strings.TrimPrefix(p, "/reseller/api/")
		if !resellerPortalAPIAllowed(suffix) {
			http.NotFound(w, r)
			return true
		}
		clone := r.Clone(r.Context())
		u := *r.URL
		u.Path = "/api/reseller/" + suffix
		clone.URL = &u
		inner.ServeHTTP(w, clone)
		return true
	}
	return false
}

// resellerPortalPage is the whole reseller panel, at parity with
// the host panel's reseller surface: dashboard, full user CRUD
// (devices 1-5, allowed plan/node, renew/toggle/reset-traffic,
// subscription link + registration secret + fresh secret), wallet
// (manual term/caps or PAYG balance/prices, transaction pages),
// nodes (master mode: online/offline only; own mode: gateway
// create/join code/actions, update-latest, reinstall with either
// token, logical nodes), brand/theme/subscription-domain and
// sales-bot settings, and the sales summary. Bilingual fa/en,
// mobile + aria/focus friendly. Self-contained: no external
// asset, no master brand, no admin path anywhere. Server status
// never claims online when no node is registered.
const resellerPortalPage = `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title>ورود به پنل</title>
<style>
:root{--bg:#0a0a0c;--card:#15151a;--line:#26262e;--text:#f2f2f5;--muted:#a7a7b3;--input:#0f0f13;--accent:#f2f2f5;--on-accent:#0a0a0c;--danger:#ff8a8a;--ok:#7ee2a0;--warn:#ffd479}
*{box-sizing:border-box}
body{background:var(--bg);color:var(--text);font-family:system-ui,Tahoma,sans-serif;margin:0;padding:16px;line-height:1.6}
.wrap{max-width:980px;margin:0 auto}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin-bottom:14px}
h1{font-size:1.25rem;margin:0} h2{font-size:1.05rem;margin:0 0 10px} h3{font-size:.98rem;margin:14px 0 8px}
label{display:block;font-size:.85rem;color:var(--muted);margin:10px 0 4px}
input,select,textarea{width:100%;background:var(--input);color:var(--text);border:1px solid #33333d;border-radius:10px;padding:10px;font:inherit}
textarea{min-height:64px}
input[type=color]{padding:2px;height:42px}
button{background:var(--accent);color:var(--on-accent);border:0;border-radius:10px;padding:10px 18px;font-weight:700;cursor:pointer;margin-top:14px;font:inherit;min-height:42px}
button.ghost{background:#22222a;color:var(--text);padding:7px 12px;margin:6px 4px 0 0;font-weight:600;min-height:38px}
[dir=ltr] button.ghost{margin:6px 0 0 4px}
button.danger{background:#3a1d22;color:var(--danger)}
button:disabled{opacity:.45;cursor:not-allowed}
button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,a:focus-visible{outline:2px solid var(--warn);outline-offset:2px}
code{display:block;direction:ltr;text-align:left;background:var(--input);border:1px solid var(--line);border-radius:8px;padding:8px;word-break:break-all;margin:4px 0;font-size:.85rem}
.err{color:var(--danger);min-height:1.2em} .ok{color:var(--ok)} .muted{color:var(--muted);font-size:.88rem}
.hide{display:none!important}
.row{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.row>*{flex:1 1 180px} .row>.shrink{flex:0 0 auto}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
.stat{background:var(--input);border:1px solid var(--line);border-radius:12px;padding:14px}
.stat b{font-size:1.3rem;display:block}
nav.tabs{display:flex;flex-wrap:wrap;gap:6px;margin:14px 0}
nav.tabs button{background:#22222a;color:var(--text);margin:0;padding:9px 14px;font-weight:600}
nav.tabs button[aria-selected=true]{background:var(--accent);color:var(--on-accent)}
.tag{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:1px 10px;font-size:.8rem;margin-inline-end:6px}
.tag.on{color:var(--ok);border-color:var(--ok)} .tag.off{color:var(--danger);border-color:var(--danger)} .tag.warn{color:var(--warn);border-color:var(--warn)}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th,td{border-bottom:1px solid var(--line);padding:7px 6px;text-align:start;vertical-align:top}
.scroll{overflow-x:auto}
.bar{height:8px;background:#22222a;border-radius:99px;overflow:hidden;margin:6px 0}
.bar>i{display:block;height:100%;background:var(--ok)}
a{color:var(--warn)}
@media (max-width:560px){body{padding:10px}.card{padding:14px}button{width:100%}button.ghost{width:auto}nav.tabs button{flex:1 1 30%}}
</style>
</head>
<body>
<div class="wrap" id="app"></div>
<div class="wrap"><div id="live" class="muted" role="status" aria-live="polite"></div></div>
<script>
'use strict';
var L = {
fa:{login:'ورود به پنل',username:'نام کاربری',password:'رمز عبور',enter:'ورود',badLogin:'نام کاربری یا رمز عبور اشتباه است.',netErr:'ارتباط برقرار نشد؛ دوباره تلاش کنید.',panel:'پنل شما',refresh:'به‌روزرسانی',logout:'خروج',lang:'English',
dash:'داشبورد',users:'کاربران',nodes:'سرورها',wallet:'کیف پول',settings:'تنظیمات',sales:'فروش و ربات',
servers:'سرورها',online:'آنلاین',offline:'آفلاین',noServer:'سروری ثبت نشده است',service:'وضعیت سرویس',active:'فعال',paused:'متوقف',
balance:'موجودی کیف پول',toman:'تومان',model:'مدل پنل',payg:'Pay as you go (پرداخت به‌ازای مصرف)',manual:'دستی (مدت و حجم ثابت)',trial:'آزمایشی',legacy:'قدیمی',
termEnd:'پایان مدت پنل',usersCount:'کاربران شما',userCap:'سقف کاربر',unlimited:'نامحدود',trafficUsed:'حجم مصرف‌شدهٔ پنل',trafficCap:'سقف حجم پنل',
daysLeft:'روز مانده',expired:'منقضی شده',loading:'در حال بارگذاری…',loadFail:'بارگذاری انجام نشد؛ به‌روزرسانی را بزنید.',
createUser:'ساخت کاربر جدید',name:'نام کاربر',days:'مدت (روز)',gb:'حجم (گیگ؛ ۰ یعنی نامحدود)',devices:'تعداد دستگاه',plan:'پلن',gaming:'گیمینگ',node:'سرور',defaultNode:'پیش‌فرض',note:'یادداشت',
create:'ساخت کاربر',created:'کاربر ساخته شد؛ لینک اشتراک و رمز ثبت را به خریدار بدهید:',createdNoPassword:'کاربر ساخته شد؛ لینک اشتراک را به خریدار بدهید:',search:'جست‌وجوی کاربر',noUsers:'هنوز کاربری ندارید.',noMatch:'کاربری با این جست‌وجو پیدا نشد.',
subLink:'لینک اشتراک',noSubDomain:'دامنهٔ اشتراک خودتان تنظیم نشده؛ از تنظیمات دامنه بگذارید تا لینک ساخته شود',regSecret:'رمز ثبت IP',regIps:'ثبت IP (با کاما جدا کنید؛ خالی یعنی بازنشانی)',regIpsCreate:'ثبت IP دستی (اختیاری؛ با کاما جدا کنید)',regIpsHint:'IP عمومی اینترنت مشتری را وارد کنید، نه آدرس داخلی روتر مثل 192.168؛ خالی بگذارید تا خود مشتری از لینک اشتراک ثبت کند.',ipsList:'IPهای ثبت‌شده',addIp:'ثبت IP دستی',addIpHint:'IP عمومی اینترنت خریدار؛ اگر سقف دستگاه پر باشد جای قدیمی‌ترین IP می‌نشیند',copyLink:'کپی لینک',copySecret:'کپی رمز ثبت',copied:'کپی شد',copyFail:'کپی نشد؛ دستی انتخاب و کپی کنید',
newSecret:'رمز ثبت تازه',newSecretQ:'رمز ثبت تازه ساخته شود؟ رمز قبلی از کار می‌افتد.',edit:'ویرایش',save:'ذخیره',cancel:'انصراف',del:'حذف',delUserQ:'این کاربر حذف شود؟ لینک اشتراکش از کار می‌افتد و بازگشتی ندارد.',
renew:'تمدید',renewDays:'تمدید (روز)',enable:'فعال‌سازی',disable:'غیرفعال‌سازی',resetTraffic:'صفرکردن مصرف',resetQ:'مصرف این کاربر صفر شود؟',
editDays:'مدت از امروز (روز؛ خالی یعنی بدون تغییر)',expiry:'انقضا',used:'مصرف',enabledTag:'فعال',disabledTag:'غیرفعال',quotaTag:'حجم تمام شده',ips:'آی‌پی ثبت‌شده',done:'انجام شد',failed:'انجام نشد؛ دوباره تلاش کنید.',
walletTx:'تراکنش‌های کیف پول',noTx:'تراکنشی نیست.',amount:'مبلغ',after:'موجودی بعد',kind:'نوع',date:'تاریخ',older:'قدیمی‌تر',newer:'جدیدتر',
fixedHourly:'هزینهٔ ثابت ساعتی پنل',userHourly:'هزینهٔ ساعتی هر کاربر فعال',minCharge:'حداقل شارژ',panelMin:'حداقل موجودی پنل',perHour:'تومان/ساعت',
paygNote:'در مدل Pay as you go هزینهٔ پنل و هر کاربر فعال به‌صورت دقیقه‌ای از کیف پول کم می‌شود؛ با تمام‌شدن موجودی سرویس متوقف می‌شود و داده‌ها پاک نمی‌شوند.',
manualNote:'در مدل دستی مدت و سقف‌ها ثابت‌اند؛ با تمام‌شدن مدت یا حجم، پنل و کاربران تا تمدید متوقف می‌شوند و داده‌ها پاک نمی‌شوند.',
trialEnd:'پایان دورهٔ آزمایشی',suspended:'کیف پول معلق است',
nodeModeOwn:'حالت نود: سرورهای خودتان',nodeModeMaster:'حالت نود: سرورهای اختصاص‌داده‌شده به شما',masterNote:'مدیریت این سرورها با مدیر است؛ شما فقط وضعیت آنلاین/آفلاین را می‌بینید و کاربران را روی همین سرورها می‌سازید.',
addGateway:'افزودن سرور نود',gwName:'نام سرور',domain:'دامنه',serverIp:'آی‌پی سرور',createGw:'ساخت سرور و کد اتصال',
joinCode:'کد اتصال یک‌بارمصرف (فقط همین حالا دیده می‌شود)',joinExpires:'اعتبار کد تا',installCmd:'دستور نصب روی سرور نود',panelAddr:'آدرس پنل برای نصاب',
copy:'کپی',status:'وضعیت',version:'نسخه',lastSeen:'آخرین اتصال',usage:'مصرف',approval:'تأیید',pendingApproval:'در انتظار تأیید شما',rejected:'رد شده',awaitingJoin:'در انتظار اتصال',approved:'تأییدشده',
approve:'تأیید این نود',reject:'رد',rejectQ:'این نود رد شود؟ کانفیگ و سرویس کاربر نهایی تحویل نمی‌شود.',delGwQ:'این سرور نود حذف شود؟ کاربرانش هم حذف می‌شوند و کلید اتصالش از کار می‌افتد.',
newJoin:'کد اتصال تازه',revokeJoin:'لغو کدهای اتصال',revokeJoinQ:'کدهای اتصال استفاده‌نشده لغو شوند؟',rotate:'چرخش کلید اتصال',rotateQ:'کلید اتصال چرخش بخورد؟ نود در اتصال بعدی کلید تازه را می‌گیرد.',
revokeCred:'لغو کلید اتصال',revokeCredQ:'کلید اتصال لغو شود؟ نود قطع می‌شود تا با کد تازه دوباره وصل و تأیید شود.',flushCache:'پاک‌کردن کش',
updateLatest:'آپدیت به آخرین نسخه',updateNote:'دستور آپدیت ثبت شد؛ نود در اتصال بعدی آن را می‌گیرد و ممکن است ناموفق باشد — نتیجه را در وضعیت آپدیت همین سرور ببینید.',updateStatus:'وضعیت آپدیت',updateVersion:'نسخهٔ دستور آپدیت',
reinstall:'نصب مجدد نود',reinstallKeep:'نصب مجدد با توکن قبلی',reinstallNew:'نصب مجدد با توکن جدید',
reinstallQ:'نصب مجدد از پنل درخواست شود؟ در اتصال بعدی نود اجرا می‌شود و تا گزارش خود نود، وضعیت «در انتظار» می‌ماند.',
reinstallCmdKeep:'دستور نصب مجدد با توکن قبلی (روی خود سرور نود)',reinstallCmdNew:'دستور نصب مجدد با توکن جدید (روی خود سرور نود)',reinstallState:'وضعیت نصب مجدد',
health:'سلامت',cpu:'پردازنده',mem:'حافظه',disk:'دیسک',uptime:'آپتایم',hours:'ساعت',lastError:'آخرین خطا',
logicalNodes:'نودهای منطقی این سرور',addLogical:'نود منطقی جدید',tenant:'شناسه (اختیاری؛ حروف کوچک انگلیسی و عدد)',sni:'دامنه‌های سرویس (هر خط یکی)',nodeRegIps:'آی‌پی‌های ثبت‌شده (هر خط یکی)',delNodeQ:'این نود منطقی حذف شود؟ کاربرانش هم حذف می‌شوند.',
doh:'DoH',dot:'DoT',running:'در حال اجرا',stopped:'متوقف',acme:'صدور/تمدید گواهی روی نود',acmeDomain:'دامنهٔ گواهی',acmeEmail:'ایمیل (اختیاری)',acmeNote:'درخواست گواهی ثبت شد؛ صدور در اتصال بعدی نود انجام می‌شود و ممکن است ناموفق باشد — نتیجه را در وضعیت گواهی ببینید.',certExpiry:'انقضای گواهی',certStatus:'وضعیت گواهی',
editGw:'ویرایش سرور',noGateways:'هنوز سرور نودی نساخته‌اید؛ با فرم بالا یکی بسازید و با کد اتصال وصلش کنید.',
brand:'برند و اشتراک',brandName:'نام برند',neon:'رنگ اصلی',slogan:'شعار صفحهٔ اشتراک',subDomain:'دامنهٔ اشتراک شما',checkDomain:'چک دامنه',domainOk:'قالب دامنه درست است',domainBad:'قالب دامنه درست نیست؛ نمونه: sub.example.com',
domainHttpsOk:'دامنه به HTTPS پاسخ داد.',domainHttpsFail:'دامنه هنوز به HTTPS پاسخ نمی‌دهد؛ رکورد DNS را به همین سرور اشاره دهید و کمی صبر کنید. یکتایی و مجازبودن دامنه هنگام ذخیره بررسی می‌شود.',
themeMode:'حالت تم اشتراک',dark:'تیره',light:'روشن',bgColor:'رنگ پس‌زمینهٔ اشتراک',theme:'تم صفحهٔ اشتراک',themeDefault:'پیش‌فرض پنل',locked:'برند اشتراک شما توسط مدیر قفل شده و قابل تغییر نیست؛ تنظیمات ربات همچنان قابل ویرایش است.',
bot:'ربات فروش شما',botEnabled:'ربات فعال',botToken:'توکن ربات (فقط برای ثبت/تعویض؛ خالی یعنی بدون تغییر)',hasToken:'توکن ثبت شده است',noToken:'توکنی ثبت نشده است',clearToken:'حذف توکن ربات',
botAdmin:'آیدی عددی تلگرام مدیر ربات',cardNumber:'شمارهٔ کارت',cardHolder:'نام صاحب کارت',support:'پشتیبانی (آیدی یا متن)',welcome:'متن خوش‌آمد',rules:'قوانین',faq:'پرسش‌های پرتکرار',
trialDays:'روز تست رایگان ربات',referral:'درصد کمیسیون زیرمجموعه',banner:'بنر (متن/لینک)',pauseDns:'توقف فروش DNS در ربات',effects:'افکت پیام تلگرام (هر بخش)',reactions:'ری‌اکشن ربات روی پیام کاربر',searchFx:'جست‌وجو…',allCats:'همهٔ دسته‌ها',fxOff:'خاموش',fxDefault:'پیش‌فرض',fxNone:'هیچ‌کدام',fxPreview:'پیش‌نمایش',fxNote:'پیش‌فرض منوی اصلی 🔥 آتش و بقیه خاموش است. اگر تلگرام افکت پریمیوم را رد کند پیام بدون افکت ارسال می‌شود.',saveSettings:'ذخیرهٔ تنظیمات',saved:'ذخیره شد',
salesUsers:'کاربران ربات',orders:'سفارش‌ها',noOrders:'هنوز سفارشی نیست.',orderKind:'نوع',orderStatus:'وضعیت',price:'مبلغ',buyer:'خریدار (تلگرام)',totalOrders:'مجموع سفارش‌ها',botOff:'ربات فروش فعال نیست؛ از تنظیمات توکن را ثبت و فعالش کنید.',botOn:'ربات فعال است',goSettings:'رفتن به تنظیمات ربات',
renewal:'تمدید',purchase:'خرید',other:'سایر'},
en:{login:'Panel sign-in',username:'Username',password:'Password',enter:'Sign in',badLogin:'Wrong username or password.',netErr:'Connection failed; try again.',panel:'Your panel',refresh:'Refresh',logout:'Sign out',lang:'فارسی',
dash:'Dashboard',users:'Users',nodes:'Servers',wallet:'Wallet',settings:'Settings',sales:'Sales & bot',
servers:'Servers',online:'Online',offline:'Offline',noServer:'No server registered yet',service:'Service status',active:'Active',paused:'Paused',
balance:'Wallet balance',toman:'Toman',model:'Panel model',payg:'Pay as you go',manual:'Manual (fixed term & caps)',trial:'Trial',legacy:'Legacy',
termEnd:'Panel term ends',usersCount:'Your users',userCap:'User cap',unlimited:'Unlimited',trafficUsed:'Panel traffic used',trafficCap:'Panel traffic cap',
daysLeft:'days left',expired:'Expired',loading:'Loading…',loadFail:'Loading failed; press Refresh.',
createUser:'Create a new user',name:'User name',days:'Duration (days)',gb:'Volume (GB; 0 = unlimited)',devices:'Devices',plan:'Plan',gaming:'Gaming',node:'Server',defaultNode:'Default',note:'Note',
create:'Create user',created:'User created; give the subscription link and registration secret to the buyer:',createdNoPassword:'User created; give the subscription link to the buyer:',search:'Search users',noUsers:'No users yet.',noMatch:'No user matches this search.',
subLink:'Subscription link',noSubDomain:'Your subscription domain is not set; set it in Settings to build the link',regSecret:'IP registration password',regIps:'Register IP (comma-separated; empty resets)',regIpsCreate:'Manual IP registration (optional; comma-separated)',regIpsHint:'Enter the buyer public internet IP, not a router/LAN address like 192.168; leave empty for the buyer to register from the subscription link.',ipsList:'Registered IPs',addIp:'Register IP manually',addIpHint:'Buyer public internet IP; at the device cap it replaces the oldest IP',copyLink:'Copy link',copySecret:'Copy secret',copied:'Copied',copyFail:'Copy failed; select and copy manually',
newSecret:'New registration secret',newSecretQ:'Create a new registration secret? The old one stops working.',edit:'Edit',save:'Save',cancel:'Cancel',del:'Delete',delUserQ:'Delete this user? Their subscription link stops working; there is no undo.',
renew:'Renew',renewDays:'Renew (days)',enable:'Enable',disable:'Disable',resetTraffic:'Reset usage',resetQ:'Reset this user usage to zero?',
editDays:'Duration from today (days; empty = unchanged)',expiry:'Expiry',used:'Used',enabledTag:'Enabled',disabledTag:'Disabled',quotaTag:'Volume exhausted',ips:'registered IPs',done:'Done',failed:'Failed; try again.',
walletTx:'Wallet transactions',noTx:'No transactions.',amount:'Amount',after:'Balance after',kind:'Kind',date:'Date',older:'Older',newer:'Newer',
fixedHourly:'Fixed hourly panel fee',userHourly:'Hourly fee per active user',minCharge:'Minimum charge',panelMin:'Minimum panel balance',perHour:'Toman/hour',
paygNote:'On Pay as you go the panel fee and each active user are charged per minute from the wallet; when the balance runs out the service pauses and no data is deleted.',
manualNote:'On Manual the term and caps are fixed; when the term or volume ends, the panel and its users pause until renewal and no data is deleted.',
trialEnd:'Trial ends',suspended:'Wallet suspended',
nodeModeOwn:'Node mode: your own servers',nodeModeMaster:'Node mode: servers assigned to you',masterNote:'These servers are managed by the admin; you only see online/offline and create users on them.',
addGateway:'Add a node server',gwName:'Server name',domain:'Domain',serverIp:'Server IP',createGw:'Create server & join code',
joinCode:'One-time join code (shown only now)',joinExpires:'Code valid until',installCmd:'Install command on the node server',panelAddr:'Panel address for the installer',
copy:'Copy',status:'Status',version:'Version',lastSeen:'Last connection',usage:'Usage',approval:'Approval',pendingApproval:'Awaiting your approval',rejected:'Rejected',awaitingJoin:'Awaiting join',approved:'Approved',
approve:'Approve this node',reject:'Reject',rejectQ:'Reject this node? No config or end-user service will be delivered.',delGwQ:'Delete this node server? Its users are deleted too and its credential stops working.',
newJoin:'New join code',revokeJoin:'Revoke join codes',revokeJoinQ:'Revoke unused join codes?',rotate:'Rotate credential',rotateQ:'Rotate the credential? The node picks up the new key on its next connection.',
revokeCred:'Revoke credential',revokeCredQ:'Revoke the credential? The node disconnects until it rejoins with a new code and is approved again.',flushCache:'Flush cache',
updateLatest:'Update to latest version',updateNote:'Update request recorded; the node picks it up on its next connection and it may still fail — see the outcome in this server update status.',updateStatus:'Update status',updateVersion:'Update directive version',
reinstall:'Reinstall node',reinstallKeep:'Reinstall with current token',reinstallNew:'Reinstall with new token',
reinstallQ:'Request a panel reinstall? It runs on the node next connection and stays pending until the node itself reports.',
reinstallCmdKeep:'Reinstall command with current token (on the node server itself)',reinstallCmdNew:'Reinstall command with new token (on the node server itself)',reinstallState:'Reinstall status',
health:'Health',cpu:'CPU',mem:'Memory',disk:'Disk',uptime:'Uptime',hours:'hours',lastError:'Last error',
logicalNodes:'Logical nodes on this server',addLogical:'New logical node',tenant:'ID (optional; lowercase letters and digits)',sni:'Service domains (one per line)',nodeRegIps:'Registered IPs (one per line)',delNodeQ:'Delete this logical node? Its users are deleted too.',
doh:'DoH',dot:'DoT',running:'Running',stopped:'Stopped',acme:'Issue/renew certificate on node',acmeDomain:'Certificate domain',acmeEmail:'Email (optional)',acmeNote:'Certificate request recorded; issuance runs on the node next connection and may still fail — see the outcome in the certificate status.',certExpiry:'Certificate expiry',certStatus:'Certificate status',
editGw:'Edit server',noGateways:'No node server yet; create one above and connect it with the join code.',
brand:'Brand & subscription',brandName:'Brand name',neon:'Accent colour',slogan:'Subscription page slogan',subDomain:'Your subscription domain',checkDomain:'Check domain',domainOk:'Domain format is valid',domainBad:'Domain format is not valid; example: sub.example.com',
domainHttpsOk:'The domain answered over HTTPS.',domainHttpsFail:'The domain does not answer over HTTPS yet; point its DNS record at this server and wait a little. Uniqueness and eligibility are checked on save.',
themeMode:'Subscription theme mode',dark:'Dark',light:'Light',bgColor:'Subscription background colour',theme:'Subscription page theme',themeDefault:'Panel default',locked:'Your subscription brand is locked by the admin; bot settings stay editable.',
bot:'Your sales bot',botEnabled:'Bot enabled',botToken:'Bot token (only to set/replace; empty = unchanged)',hasToken:'A token is registered',noToken:'No token registered',clearToken:'Remove bot token',
botAdmin:'Bot admin Telegram numeric ID',cardNumber:'Card number',cardHolder:'Card holder name',support:'Support (ID or text)',welcome:'Welcome text',rules:'Rules',faq:'FAQ',
trialDays:'Bot free-trial days',referral:'Referral commission percent',banner:'Banner (text/link)',pauseDns:'Pause DNS sales in the bot',effects:'Telegram message effects (per section)',reactions:'Bot reactions on user messages',searchFx:'Search…',allCats:'All categories',fxOff:'Off',fxDefault:'Default',fxNone:'None',fxPreview:'Preview',fxNote:'Default: fire on the main menu, off elsewhere. If Telegram refuses a Premium effect, the message is sent without it.',saveSettings:'Save settings',saved:'Saved',
salesUsers:'Bot users',orders:'Orders',noOrders:'No orders yet.',orderKind:'Kind',orderStatus:'Status',price:'Amount',buyer:'Buyer (Telegram)',totalOrders:'Orders total',botOff:'The sales bot is not enabled; register the token and enable it in Settings.',botOn:'Bot is enabled',goSettings:'Go to bot settings',
renewal:'Renewal',purchase:'Purchase',other:'Other'}
};
var THEMES=[['',''],['liquid-glass-dark','Liquid Glass'],['dashboard-tabs','Dashboard tabs'],['gaming-neon','Gaming neon'],['minimal-white','Minimal white'],['terminal','Terminal'],['live-clock','Live clock'],['big-status','Big status'],['sidebar-pro','Sidebar pro'],['ocean-wave','Ocean wave'],['royal-gold','Royal gold'],['rose-neon','Rose neon'],['liquid-glass-light','Liquid Glass light']];
var INSTALL_CMD='curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- install';
var S={lang:localStorage.getItem('reseller_lang')==='en'?'en':'fa',token:localStorage.getItem('reseller_token')||'',tab:'dash',me:null,wallet:null,clients:null,nodes:null,settings:null,sales:null,err:'',msg:'',created:null,join:null,editClient:'',editGw:'',editLogical:'',search:'',busy:false};
function t(k){return (L[S.lang]&&L[S.lang][k])||L.fa[k]||k;}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function num(n){return Number(String(n==null?0:n).replace(/,/g,'')).toLocaleString(S.lang==='fa'?'fa-IR':'en-US');}
function bytes(b){b=Number(b||0);if(b<1024)return num(b)+' B';var u=['KB','MB','GB','TB'];var i=-1;do{b/=1024;i++;}while(b>=1024&&i<3);return num(Math.round(b*100)/100)+' '+u[i];}
function dateStr(v){if(!v)return '—';var d=typeof v==='number'?new Date(v*1000):new Date(v);if(isNaN(d))return '—';return d.toLocaleString(S.lang==='fa'?'fa-IR':'en-US');}
function daysLeft(v){if(!v)return null;var ms=(typeof v==='number'?v*1000:new Date(v).getTime())-Date.now();return Math.ceil(ms/86400000);}
function api(path,opts){opts=opts||{};opts.headers={'Content-Type':'application/json'};if(S.token)opts.headers['Authorization']='Bearer '+S.token;
  return fetch('/reseller/api/'+path,opts).then(function(r){return r.json().catch(function(){return {};}).then(function(d){return {ok:r.ok,status:r.status,data:d};});});}
function errText(r){return (r&&r.data&&(r.data.error||r.data.message))||t('failed');}
function say(m,isErr){S.msg=isErr?'':m;S.err=isErr?m:'';var el=document.getElementById('live');if(el)el.textContent=m;}
function snapshot(){var o={};document.querySelectorAll('#app input,#app select,#app textarea').forEach(function(el){if(el.id)o[el.id]=el.type==='checkbox'?el.checked:el.value;});return o;}
function restore(o){Object.keys(o||{}).forEach(function(id){var el=document.getElementById(id);if(!el)return;if(el.type==='checkbox')el.checked=!!o[id];else el.value=o[id];});}
function render(keep){var snap=keep?snapshot():null;document.documentElement.lang=S.lang;document.documentElement.dir=S.lang==='fa'?'rtl':'ltr';document.title=t('login');
  document.getElementById('app').innerHTML=S.token&&S.me?panelHtml():loginHtml();restore(snap);}
function langBtn(){return '<button type="button" class="ghost shrink" data-act="lang" aria-label="Language / زبان">'+t('lang')+'</button>';}
function loginHtml(){return '<div class="card"><div class="row"><h1 style="flex:1">'+t('login')+'</h1>'+langBtn()+'</div>'+
  '<form data-form="login"><label for="u">'+t('username')+'</label><input id="u" dir="ltr" autocomplete="username" required>'+
  '<label for="pw">'+t('password')+'</label><input id="pw" type="password" dir="ltr" autocomplete="current-password" required>'+
  '<div class="err" role="alert">'+esc(S.err)+'</div><button type="submit" '+(S.busy?'disabled':'')+'>'+t('enter')+'</button></form></div>';}
function reseller(){return (S.me&&S.me.reseller)||{};}
function walletObj(){return (S.wallet&&S.wallet.wallet)||reseller().wallet||{};}
function billingMode(){return reseller().billing_mode||walletObj().billing_mode||'legacy';}
function nodeList(){return (S.nodes&&S.nodes.nodes)||(S.me&&S.me.nodes)||[];}
function gateways(){return (S.nodes&&S.nodes.gateways)||[];}
function serverStatus(){var ns=nodeList();if(!ns.length)return {label:t('noServer'),cls:'warn'};var on=ns.some(function(n){return n&&n.online===true;});
  return on?{label:t('servers')+': '+t('online'),cls:'on'}:{label:t('servers')+': '+t('offline'),cls:'off'};}
function panelHtml(){var r=reseller();var tabs=[['dash',t('dash')],['users',t('users')],['nodes',t('nodes')],['wallet',t('wallet')],['settings',t('settings')],['sales',t('sales')]];
  var h='<div class="card"><div class="row"><h1 style="flex:1">'+esc(r.brand_name||t('panel'))+(r.username?' — <span dir="ltr">'+esc(r.username)+'</span>':'')+'</h1>'+langBtn()+
  '<button type="button" class="ghost shrink" data-act="refresh">'+t('refresh')+'</button><button type="button" class="ghost shrink" data-act="logout">'+t('logout')+'</button></div>'+
  '<nav class="tabs" role="tablist" aria-label="'+t('panel')+'">'+tabs.map(function(x){return '<button type="button" role="tab" aria-selected="'+(S.tab===x[0])+'" data-act="tab" data-tab="'+x[0]+'">'+x[1]+'</button>';}).join('')+'</nav>'+
  (S.err?'<div class="err" role="alert">'+esc(S.err)+'</div>':'')+(S.msg?'<div class="ok" role="status">'+esc(S.msg)+'</div>':'')+'</div>';
  h+='<section role="tabpanel" aria-label="'+esc(t(S.tab==='dash'?'dash':S.tab))+'">';
  if(S.tab==='dash')h+=dashHtml();else if(S.tab==='users')h+=usersHtml();else if(S.tab==='nodes')h+=nodesHtml();
  else if(S.tab==='wallet')h+=walletHtml();else if(S.tab==='settings')h+=settingsHtml();else h+=salesHtml();
  return h+'</section>';}
function stat(label,value,sub){return '<div class="stat"><span class="muted">'+label+'</span><b>'+value+'</b>'+(sub?'<span class="muted">'+sub+'</span>':'')+'</div>';}
function modeLabel(m){return t(m==='payg'?'payg':m==='manual'?'manual':m==='trial'?'trial':'legacy');}
function termHtml(r){var end=r.panel_offer_expires_at||0;if(!end)return '—';var d=daysLeft(end);
  return dateStr(end)+(d!==null?' ('+(d>0?num(d)+' '+t('daysLeft'):t('expired'))+')':'');}
function dashHtml(){var r=reseller(),w=walletObj(),st=serverStatus(),cs=S.clients||[];
  var activeUsers=cs.filter(function(c){return c.enabled&&!(c.expires_at&&new Date(c.expires_at)<new Date());}).length;
  var capBytes=r.traffic_cap_bytes||0,used=w.manual_traffic_used_bytes||r.manual_traffic_used_bytes||0;
  var h='<div class="card"><h2>'+t('dash')+'</h2><div class="grid">'+
  stat(t('service'),'<span class="tag '+(r.service_active?'on':'off')+'">'+(r.service_active?t('active'):t('paused'))+'</span>',modeLabel(billingMode()))+
  stat(t('servers'),'<span class="tag '+st.cls+'">'+esc(st.label)+'</span>',num(nodeList().filter(function(n){return n.online;}).length)+' / '+num(nodeList().length)+' '+t('online'))+
  stat(t('usersCount'),num(cs.length),num(activeUsers)+' '+t('active'))+
  (billingMode()==='manual'
    ? stat(t('termEnd'),termHtml(r),t('trafficUsed')+': '+bytes(used)+' / '+(capBytes?bytes(capBytes):t('unlimited')))
    : stat(t('balance'),num(w.balance_toman||0)+' '+t('toman'),w.suspended?t('suspended'):''))+
  stat(t('userCap'),r.max_users?num(r.max_users):t('unlimited'),'')+
  stat(t('salesUsers'),num(S.sales?S.sales.users:0),num(S.sales?(S.sales.orders||[]).length:0)+' '+t('orders'))+
  '</div></div>';
  if(billingMode()==='manual'&&capBytes){var pct=Math.min(100,Math.round(used/capBytes*100));
    h+='<div class="card"><h2>'+t('trafficUsed')+'</h2><div class="bar" role="progressbar" aria-valuenow="'+pct+'" aria-valuemin="0" aria-valuemax="100"><i style="width:'+pct+'%"></i></div><span class="muted">'+bytes(used)+' / '+bytes(capBytes)+' ('+num(pct)+'٪)</span></div>';}
  return h;}
function planOptions(sel){var plans=(reseller().allowed_plans||['gaming']).filter(function(p){return p==='gaming';});if(!plans.length)plans=['gaming'];
  return plans.map(function(p){return '<option value="'+esc(p)+'"'+(p===sel?' selected':'')+'>'+t('gaming')+'</option>';}).join('');}
function nodeOptions(sel){var ns=nodeList();var h='<option value="">'+t('defaultNode')+'</option>'+ns.map(function(n){
  return '<option value="'+esc(n.id)+'"'+(n.id===sel?' selected':'')+'>'+esc(n.name||n.id)+' — '+(n.online?t('online'):t('offline'))+'</option>';}).join('');
  // Keep the client's current node selected even when it is no
  // longer in the allowed list: without this the select fell
  // back to "Default", so an IP-only edit silently moved the
  // user or dead-ended on the node-assignment cap.
  if(sel&&!ns.some(function(n){return n.id===sel;}))h+='<option value="'+esc(sel)+'" selected>'+esc(sel)+'</option>';
  return h;}
function deviceOptions(sel){var h='';for(var i=1;i<=5;i++)h+='<option value="'+i+'"'+(i===sel?' selected':'')+'>'+num(i)+'</option>';return h;}
function subLink(c){var d=(S.settings&&S.settings.sub_domain)||reseller().sub_domain||'';
  // No own subscription domain: empty link, never location.origin
  // (the master panel domain must not leak to the reseller's buyer,
  // same rule as the public portal).
  return d?'https://'+d+'/sub/'+(c.token||''):'';}
function clientCard(c){var link=subLink(c);var exp=c.expires_at?new Date(c.expires_at):null;var isExp=exp&&exp<new Date()&&exp.getFullYear()>1970;
  var node=nodeList().filter(function(n){return n.id===c.node_id;})[0];
  var h='<div class="card"><b>'+esc(c.name||'')+'</b> '+
  '<span class="tag '+(c.enabled&&!isExp?'on':'off')+'">'+(isExp?t('expired'):c.enabled?t('enabledTag'):t('disabledTag'))+'</span>'+
  (c.quota_exceeded?'<span class="tag warn">'+t('quotaTag')+'</span>':'')+
  '<div class="muted">'+t('expiry')+': '+(exp&&exp.getFullYear()>1970?dateStr(c.expires_at)+(daysLeft(c.expires_at)>0?' ('+num(daysLeft(c.expires_at))+' '+t('daysLeft')+')':''):t('unlimited'))+
  ' · '+t('used')+': '+bytes(c.traffic_used_bytes)+' / '+(c.traffic_limit_gb?num(c.traffic_limit_gb)+' GB':t('unlimited'))+
  ' · '+t('devices')+': '+num(c.max_clients||1)+' · '+t('plan')+': '+t('gaming')+
  (node?' · '+t('node')+': '+esc(node.name||''):'')+
  ((c.allowed_ips||[]).length?' · '+num(c.allowed_ips.length)+' '+t('ips'):'')+
  (c.note?' · '+esc(c.note):'')+'</div>'+
  (link?'<div class="muted">'+t('subLink')+':</div><code>'+esc(link)+'</code>'+
  '<button type="button" class="ghost" data-act="copy" data-v="'+esc(link)+'">'+t('copyLink')+'</button>'
  :'<div class="muted">'+t('subLink')+': '+t('noSubDomain')+'</div>')+
  ((c.allowed_ips||[]).length?'<div class="muted">'+t('ipsList')+': <span dir="ltr">'+esc((c.allowed_ips||[]).join(', '))+'</span></div>':'')+
  '<div class="row"><span><label for="ip-'+esc(c.id)+'">'+t('addIp')+'</label><input id="ip-'+esc(c.id)+'" dir="ltr" autocomplete="off" placeholder="1.2.3.4"></span>'+
  '<span class="shrink"><button type="button" class="ghost" data-act="add-ip" data-id="'+esc(c.id)+'">'+t('addIp')+'</button></span></div>'+
  '<div class="muted">'+t('addIpHint')+'</div>'+
  (S.ipNoPassword?'':'<div class="muted">'+t('regSecret')+':</div><code>'+esc(c.register_secret||'')+'</code>'+
  '<button type="button" class="ghost" data-act="copy" data-v="'+esc(c.register_secret||'')+'">'+t('copySecret')+'</button>'+
  '<button type="button" class="ghost" data-act="regen" data-id="'+esc(c.id)+'">'+t('newSecret')+'</button>')+
  '<div class="row"><span class="shrink"><label for="rn-'+esc(c.id)+'">'+t('renewDays')+'</label><input id="rn-'+esc(c.id)+'" type="number" min="1" value="30" style="width:110px"></span>'+
  '<span class="shrink"><button type="button" class="ghost" data-act="renew" data-id="'+esc(c.id)+'">'+t('renew')+'</button></span>'+
  '<span class="shrink"><button type="button" class="ghost" data-act="toggle" data-id="'+esc(c.id)+'" data-v="'+(c.enabled?'0':'1')+'">'+(c.enabled?t('disable'):t('enable'))+'</button></span>'+
  '<span class="shrink"><button type="button" class="ghost" data-act="edit-client" data-id="'+esc(c.id)+'">'+t('edit')+'</button></span>'+
  '<span class="shrink"><button type="button" class="ghost" data-act="reset-traffic" data-id="'+esc(c.id)+'">'+t('resetTraffic')+'</button></span>'+
  '<span class="shrink"><button type="button" class="ghost danger" data-act="del-client" data-id="'+esc(c.id)+'">'+t('del')+'</button></span></div>';
  if(S.editClient===c.id){h+='<form data-form="edit-client" data-id="'+esc(c.id)+'"><h3>'+t('edit')+': '+esc(c.name||'')+'</h3><div class="row">'+
    '<span><label for="e-name">'+t('name')+'</label><input id="e-name" value="'+esc(c.name||'')+'" required></span>'+
    '<span><label for="e-days">'+t('editDays')+'</label><input id="e-days" type="number" min="0" placeholder=""></span>'+
    '<span><label for="e-gb">'+t('gb')+'</label><input id="e-gb" type="number" min="0" step="any" value="'+esc(c.traffic_limit_gb||0)+'"></span></div><div class="row">'+
    '<span><label for="e-dev">'+t('devices')+'</label><select id="e-dev">'+deviceOptions(Math.min(5,Math.max(1,c.max_clients||1)))+'</select></span>'+
    '<span><label for="e-plan">'+t('plan')+'</label><select id="e-plan">'+planOptions(c.profile_plan||'gaming')+'</select></span>'+
    '<span><label for="e-node">'+t('node')+'</label><select id="e-node">'+nodeOptions(c.node_id||'')+'</select></span>'+
    '<span><label for="e-note">'+t('note')+'</label><input id="e-note" value="'+esc(c.note||'')+'"></span></div>'+
    '<label for="e-ips">'+t('regIps')+'</label><input id="e-ips" dir="ltr" value="'+esc((c.allowed_ips||[]).join(', '))+'" placeholder="203.0.113.10">'+
    '<button type="submit">'+t('save')+'</button> <button type="button" class="ghost" data-act="edit-client" data-id="">'+t('cancel')+'</button></form>';}
  return h+'</div>';}
function usersHtml(){var cs=(S.clients||[]).filter(function(c){return !S.search||String(c.name||'').toLowerCase().indexOf(S.search.toLowerCase())>=0;});
  var h='<div class="card"><h2>'+t('createUser')+'</h2><form data-form="create-client"><div class="row">'+
  '<span><label for="c-name">'+t('name')+'</label><input id="c-name" required></span>'+
  '<span><label for="c-days">'+t('days')+'</label><input id="c-days" type="number" min="0" value="30"></span>'+
  '<span><label for="c-gb">'+t('gb')+'</label><input id="c-gb" type="number" min="0" step="any" value="0"></span></div><div class="row">'+
  '<span><label for="c-dev">'+t('devices')+'</label><select id="c-dev">'+deviceOptions(1)+'</select></span>'+
  '<span><label for="c-plan">'+t('plan')+'</label><select id="c-plan">'+planOptions('gaming')+'</select></span>'+
  '<span><label for="c-node">'+t('node')+'</label><select id="c-node">'+nodeOptions('')+'</select></span>'+
  '<span><label for="c-note">'+t('note')+'</label><input id="c-note"></span></div>'+
  '<label for="c-ips">'+t('regIpsCreate')+'</label><input id="c-ips" dir="ltr" autocomplete="off" placeholder="203.0.113.10">'+
  '<div class="muted">'+t('regIpsHint')+'</div>'+
  '<button type="submit" '+(S.busy?'disabled':'')+'>'+t('create')+'</button></form>'+
  (S.created?'<h3>'+t(S.ipNoPassword?'createdNoPassword':'created')+'</h3>'+clientCard(S.created):'')+'</div>'+
  '<div class="card"><h2>'+t('users')+' ('+num((S.clients||[]).length)+')</h2>'+
  '<label for="q">'+t('search')+'</label><input id="q" value="'+esc(S.search)+'" data-search="1"></div>'+
  (cs.length?cs.map(clientCard).join(''):'<div class="card muted">'+((S.clients||[]).length?t('noMatch'):t('noUsers'))+'</div>');
  return h;}
function walletHtml(){var r=reseller(),w=walletObj(),p=w.prices||{},mode=billingMode();
  var h='<div class="card"><h2>'+t('wallet')+'</h2><div class="grid">'+
  stat(t('model'),modeLabel(mode),r.service_active?t('active'):t('paused'))+
  (mode==='manual'
    ? stat(t('termEnd'),termHtml(r),'')+stat(t('trafficUsed'),bytes(w.manual_traffic_used_bytes||r.manual_traffic_used_bytes||0),t('trafficCap')+': '+(r.traffic_cap_bytes?bytes(r.traffic_cap_bytes):t('unlimited')))
    : stat(t('balance'),num(w.balance_toman||0)+' '+t('toman'),w.suspended?t('suspended'):''))+
  stat(t('userCap'),r.max_users?num(r.max_users):t('unlimited'),num(r.users||(S.clients||[]).length)+' '+t('usersCount'))+
  (w.trial_ends_at?stat(t('trialEnd'),dateStr(w.trial_ends_at),''):'')+'</div>'+
  '<p class="muted">'+(mode==='manual'?t('manualNote'):t('paygNote'))+'</p>';
  if(mode!=='manual'&&p.fixed_hourly!==undefined){h+='<div class="grid">'+
    stat(t('fixedHourly'),num(p.fixed_hourly)+' '+t('perHour'),'')+stat(t('userHourly'),num(p.user_hourly)+' '+t('perHour'),'')+
    stat(t('minCharge'),num(p.min_charge)+' '+t('toman'),'')+stat(t('panelMin'),num(p.panel_min_balance)+' '+t('toman'),'')+'</div>';}
  h+='</div><div class="card"><h2>'+t('walletTx')+'</h2>';
  var txs=((S.wallet&&S.wallet.tx)||[]).slice().reverse();
  if(!txs.length)h+='<div class="muted">'+t('noTx')+'</div>';
  else{h+='<div class="scroll"><table><thead><tr><th>'+t('date')+'</th><th>'+t('kind')+'</th><th>'+t('amount')+'</th><th>'+t('after')+'</th></tr></thead><tbody>'+
    txs.map(function(x){var amt=(x.amount_micro||0)/1000000;return '<tr><td>'+dateStr(x.created_at)+'</td><td dir="ltr">'+esc(x.kind||x.detail||'')+'</td><td class="'+(amt<0?'err':'ok')+'">'+num(amt)+' '+t('toman')+'</td><td>'+num((x.balance_after_micro||0)/1000000)+'</td></tr>';}).join('')+
    '</tbody></table></div>';}
  h+='<div class="row"><span class="shrink"><button type="button" class="ghost" data-act="tx-older" '+((S.wallet&&S.wallet.tx_has_older)?'':'disabled')+'>'+t('older')+'</button></span>'+
  '<span class="shrink"><button type="button" class="ghost" data-act="tx-newer" '+((S.wallet&&S.wallet.tx_has_more)?'':'disabled')+'>'+t('newer')+'</button></span></div></div>';
  return h;}
function shellQuote(v){return "'"+String(v||'').replace(/'/g,"'\\''")+"'";}
function reinstallCmd(name,newToken){return 'curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- reinstall --name '+shellQuote(name)+' --yes'+(newToken?' --new-token':'');}
function joinHtml(){if(!S.join)return '';var j=S.join;
  return '<div class="card"><h2>'+t('joinCode')+'</h2><code>'+esc(j.code)+'</code>'+
  '<button type="button" class="ghost" data-act="copy" data-v="'+esc(j.code)+'">'+t('copy')+'</button>'+
  (j.expires?'<div class="muted">'+t('joinExpires')+': '+dateStr(j.expires)+'</div>':'')+
  '<div class="muted">'+t('installCmd')+':</div><code>'+esc(INSTALL_CMD)+'</code>'+
  '<button type="button" class="ghost" data-act="copy" data-v="'+esc(INSTALL_CMD)+'">'+t('copy')+'</button>'+
  '<div class="muted">'+t('panelAddr')+':</div><code>'+esc(location.origin)+'</code>'+
  '<button type="button" class="ghost" data-act="copy" data-v="'+esc(location.origin)+'">'+t('copy')+'</button></div>';}
function gwStatus(g){if(g.approval_status==='pending_approval')return '<span class="tag warn">'+t('pendingApproval')+'</span>';
  if(g.approval_status==='rejected')return '<span class="tag off">'+t('rejected')+'</span>';
  if(!g.enabled)return '<span class="tag off">'+t('disabledTag')+'</span>';
  return g.online?'<span class="tag on">'+t('online')+'</span>':'<span class="tag off">'+t('offline')+'</span>';}
function approvalLabel(g){return g.approval_status==='approved'?t('approved'):g.approval_status==='pending_approval'?t('pendingApproval'):g.approval_status==='rejected'?t('rejected'):t('awaitingJoin');}
function logicalHtml(g){var ns=g.nodes||[];var h='<h3>'+t('logicalNodes')+' ('+num(ns.length)+')</h3>';
  h+=ns.map(function(n){var e='<div class="card"><b>'+esc(n.name||'')+'</b> <span class="tag '+(n.enabled?'on':'off')+'">'+(n.enabled?t('enabledTag'):t('disabledTag'))+'</span>'+
    '<span class="muted" dir="ltr">'+esc(n.tenant_id||'')+'</span><div class="muted">'+t('plan')+': '+t('gaming')+' · '+t('usage')+': '+bytes(n.usage_bytes)+' · '+num(n.last_client_count||0)+' '+t('usersCount')+
    ((n.sni_domains||[]).length?'<br>'+t('sni')+': <span dir="ltr">'+esc(n.sni_domains.join(', '))+'</span>':'')+
    ((n.registered_user_ips||[]).length?'<br>'+t('nodeRegIps')+': <span dir="ltr">'+esc(n.registered_user_ips.join(', '))+'</span>':'')+'</div>'+
    '<button type="button" class="ghost" data-act="edit-logical" data-id="'+esc(n.id)+'">'+t('edit')+'</button>'+
    '<button type="button" class="ghost danger" data-act="del-logical" data-id="'+esc(n.id)+'">'+t('del')+'</button>';
    if(S.editLogical===n.id){e+='<form data-form="edit-logical" data-id="'+esc(n.id)+'"><div class="row">'+
      '<span><label for="ln-name">'+t('name')+'</label><input id="ln-name" value="'+esc(n.name||'')+'" required></span>'+
      '<span><label for="ln-enabled">'+t('status')+'</label><select id="ln-enabled"><option value="1"'+(n.enabled?' selected':'')+'>'+t('enabledTag')+'</option><option value="0"'+(!n.enabled?' selected':'')+'>'+t('disabledTag')+'</option></select></span></div>'+
      '<label for="ln-sni">'+t('sni')+'</label><textarea id="ln-sni" dir="ltr">'+esc((n.sni_domains||[]).join('\n'))+'</textarea>'+
      '<label for="ln-ips">'+t('nodeRegIps')+'</label><textarea id="ln-ips" dir="ltr">'+esc((n.registered_user_ips||[]).join('\n'))+'</textarea>'+
      '<button type="submit">'+t('save')+'</button> <button type="button" class="ghost" data-act="edit-logical" data-id="">'+t('cancel')+'</button></form>';}
    return e+'</div>';}).join('');
  h+='<form data-form="create-logical" data-id="'+esc(g.id)+'"><h3>'+t('addLogical')+'</h3><div class="row">'+
    '<span><label for="nl-name-'+esc(g.id)+'">'+t('name')+'</label><input id="nl-name-'+esc(g.id)+'" required></span>'+
    '<span><label for="nl-tenant-'+esc(g.id)+'">'+t('tenant')+'</label><input id="nl-tenant-'+esc(g.id)+'" dir="ltr"></span></div>'+
    '<button type="submit">'+t('create')+'</button></form>';
  return h;}
function gatewayCard(g){var approved=g.approval_status==='approved';
  var h='<div class="card"><b>'+esc(g.name||'')+'</b> '+gwStatus(g)+
  '<div class="muted">'+t('approval')+': '+approvalLabel(g)+
  (g.domain||g.server_ip?' · <span dir="ltr">'+esc(g.domain||g.server_ip)+'</span>':'')+
  (g.version?' · '+t('version')+': <span dir="ltr">'+esc(g.version)+'</span>':'')+
  (g.last_heartbeat_at?' · '+t('lastSeen')+': '+dateStr(g.last_heartbeat_at):'')+
  ' · '+t('usage')+': '+bytes(g.usage_bytes)+
  (g.last_client_count?' · '+num(g.last_client_count)+' '+t('usersCount'):'')+'</div>';
  if(approved){h+='<div class="muted">'+t('health')+': <span dir="ltr">'+esc(g.last_health_status||g.last_reported_status||'—')+'</span>'+
    (g.cpu_percent?' · '+t('cpu')+': '+num(Math.round(g.cpu_percent))+'٪':'')+
    (g.memory_percent?' · '+t('mem')+': '+num(Math.round(g.memory_percent))+'٪':'')+
    (g.disk_percent?' · '+t('disk')+': '+num(Math.round(g.disk_percent))+'٪':'')+
    (g.uptime_seconds?' · '+t('uptime')+': '+num(Math.round(g.uptime_seconds/3600))+' '+t('hours'):'')+'</div>'+
    (g.last_health_message?'<div class="muted">'+esc(g.last_health_message)+'</div>':'')+
    (g.last_error?'<div class="err">'+t('lastError')+': '+esc(g.last_error)+'</div>':'')+
    '<div class="muted">'+t('doh')+': '+(g.doh_running?t('running'):t('stopped'))+' · '+t('dot')+': '+(g.dot_running?t('running'):t('stopped'))+
    (g.cert_not_after?' · '+t('certExpiry')+': '+dateStr(g.cert_not_after):'')+
    (g.acme_status?' · '+t('certStatus')+': <span dir="ltr">'+esc(g.acme_status)+'</span>':'')+
    (g.update_version?' · '+t('updateVersion')+': <span dir="ltr">'+esc(g.update_version)+'</span>':'')+
    (g.update_status?' · '+t('updateStatus')+': <span dir="ltr">'+esc(g.update_status)+'</span>':'')+
    (g.reinstall_state?' · '+t('reinstallState')+': <span dir="ltr">'+esc(g.reinstall_state)+'</span>'+(g.reinstall_message?' — '+esc(g.reinstall_message):''):'')+'</div>';}
  h+='<div>';
  if(g.approval_status==='pending_approval'){
    h+='<button type="button" data-act="gw" data-id="'+esc(g.id)+'" data-v="approve">'+t('approve')+'</button> '+
       '<button type="button" class="ghost danger" data-act="gw-confirm" data-id="'+esc(g.id)+'" data-v="reject" data-q="'+esc(t('rejectQ'))+'">'+t('reject')+'</button>';
  }
  h+='<button type="button" class="ghost" data-act="gw" data-id="'+esc(g.id)+'" data-v="join-code">'+t('newJoin')+'</button>'+
  '<button type="button" class="ghost" data-act="gw-confirm" data-id="'+esc(g.id)+'" data-v="revoke-join-code" data-q="'+esc(t('revokeJoinQ'))+'">'+t('revokeJoin')+'</button>'+
  '<button type="button" class="ghost" data-act="gw" data-id="'+esc(g.id)+'" data-v="'+(g.enabled?'disable':'enable')+'">'+(g.enabled?t('disable'):t('enable'))+'</button>'+
  '<button type="button" class="ghost" data-act="edit-gw" data-id="'+esc(g.id)+'">'+t('editGw')+'</button>';
  if(approved){
    h+='<button type="button" class="ghost" data-act="update-latest" data-id="'+esc(g.id)+'">'+t('updateLatest')+'</button>'+
    '<button type="button" class="ghost" data-act="reinstall" data-id="'+esc(g.id)+'" data-v="0">'+t('reinstallKeep')+'</button>'+
    '<button type="button" class="ghost" data-act="reinstall" data-id="'+esc(g.id)+'" data-v="1">'+t('reinstallNew')+'</button>'+
    '<button type="button" class="ghost" data-act="gw-confirm" data-id="'+esc(g.id)+'" data-v="rotate-credential" data-q="'+esc(t('rotateQ'))+'">'+t('rotate')+'</button>'+
    '<button type="button" class="ghost" data-act="gw" data-id="'+esc(g.id)+'" data-v="cache-flush">'+t('flushCache')+'</button>'+
    '<button type="button" class="ghost" data-act="gw" data-id="'+esc(g.id)+'" data-v="'+(g.doh_enabled===false?'doh-enable':'doh-disable')+'">'+t('doh')+': '+(g.doh_enabled===false?t('enable'):t('disable'))+'</button>'+
    '<button type="button" class="ghost" data-act="gw" data-id="'+esc(g.id)+'" data-v="'+(g.dot_enabled===false?'dot-enable':'dot-disable')+'">'+t('dot')+': '+(g.dot_enabled===false?t('enable'):t('disable'))+'</button>'+
    '<button type="button" class="ghost danger" data-act="gw-confirm" data-id="'+esc(g.id)+'" data-v="revoke-credential" data-q="'+esc(t('revokeCredQ'))+'">'+t('revokeCred')+'</button>';
  }
  h+='<button type="button" class="ghost danger" data-act="del-gw" data-id="'+esc(g.id)+'">'+t('del')+'</button></div>';
  if(S.editGw===g.id){h+='<form data-form="edit-gw" data-id="'+esc(g.id)+'"><div class="row">'+
    '<span><label for="gw-name">'+t('gwName')+'</label><input id="gw-name" value="'+esc(g.name||'')+'" required></span>'+
    '<span><label for="gw-domain">'+t('domain')+'</label><input id="gw-domain" dir="ltr" value="'+esc(g.domain||'')+'"></span>'+
    '<span><label for="gw-ip">'+t('serverIp')+'</label><input id="gw-ip" dir="ltr" value="'+esc(g.server_ip||'')+'"></span></div>'+
    '<button type="submit">'+t('save')+'</button> <button type="button" class="ghost" data-act="edit-gw" data-id="">'+t('cancel')+'</button></form>';}
  if(approved){
    var ck=reinstallCmd(g.name,false),cn=reinstallCmd(g.name,true);
    h+='<div class="muted">'+t('reinstallCmdKeep')+':</div><code>'+esc(ck)+'</code><button type="button" class="ghost" data-act="copy" data-v="'+esc(ck)+'">'+t('copy')+'</button>'+
    '<div class="muted">'+t('reinstallCmdNew')+':</div><code>'+esc(cn)+'</code><button type="button" class="ghost" data-act="copy" data-v="'+esc(cn)+'">'+t('copy')+'</button>'+
    '<form data-form="acme" data-id="'+esc(g.id)+'"><h3>'+t('acme')+'</h3><div class="row">'+
    '<span><label for="acme-d-'+esc(g.id)+'">'+t('acmeDomain')+'</label><input id="acme-d-'+esc(g.id)+'" dir="ltr" value="'+esc(g.acme_domain||g.domain||'')+'"></span>'+
    '<span><label for="acme-e-'+esc(g.id)+'">'+t('acmeEmail')+'</label><input id="acme-e-'+esc(g.id)+'" dir="ltr" value="'+esc(g.acme_email||'')+'"></span></div>'+
    '<button type="submit" class="ghost">'+t('acme')+'</button></form>';
  }
  h+=logicalHtml(g)+'</div>';
  return h;}
function nodesHtml(){var mode=(S.nodes&&S.nodes.node_mode)||reseller().node_mode||'own';var st=serverStatus();
  var h='<div class="card"><h2>'+t('nodes')+'</h2><span class="tag '+st.cls+'">'+esc(st.label)+'</span> <span class="muted">'+(mode==='own'?t('nodeModeOwn'):t('nodeModeMaster'))+'</span></div>'+joinHtml();
  if(mode!=='own'){
    h+='<div class="card"><p class="muted">'+t('masterNote')+'</p>'+
    (nodeList().length?nodeList().map(function(n){return '<div><b>'+esc(n.name||'')+'</b> <span class="tag '+(n.online?'on':'off')+'">'+(n.online?t('online'):t('offline'))+'</span>'+
      '<span class="muted">'+(n.gateway_name?' '+esc(n.gateway_name):'')+((n.domain||n.server_ip)?' · <span dir="ltr">'+esc(n.domain||n.server_ip)+'</span>':'')+' · '+t('plan')+': '+t('gaming')+'</span></div>';}).join('')
      :'<div class="muted">'+t('noServer')+'</div>')+'</div>';
    return h;
  }
  h+='<div class="card"><h2>'+t('addGateway')+'</h2><form data-form="create-gw"><div class="row">'+
  '<span><label for="ng-name">'+t('gwName')+'</label><input id="ng-name" required></span>'+
  '<span><label for="ng-domain">'+t('domain')+'</label><input id="ng-domain" dir="ltr"></span>'+
  '<span><label for="ng-ip">'+t('serverIp')+'</label><input id="ng-ip" dir="ltr"></span></div>'+
  '<button type="submit" '+(S.busy?'disabled':'')+'>'+t('createGw')+'</button></form></div>';
  h+=gateways().length?gateways().map(gatewayCard).join(''):'<div class="card muted">'+t('noGateways')+'</div>';
  return h;}

var TG=__TG_CATALOG__;
var fxFilter={q:'',cat:''};
function fxName(x){return S.lang==='en'?(x.en||x.fa):x.fa;}
function fxCatName(c){return S.lang==='en'?((TG.categories_en||{})[c]||c):(TG.categories[c]||c);}
function fxVisible(list){var q=fxFilter.q.trim().toLowerCase();return list.filter(function(x){return(!fxFilter.cat||x.cat===fxFilter.cat)&&(!q||x.fa.indexOf(fxFilter.q)>=0||(x.en||'').toLowerCase().indexOf(q)>=0||x.emoji.indexOf(fxFilter.q)>=0||(x.id||'').indexOf(fxFilter.q)>=0);});}
function fxOpt(x,val){return '<option value="'+(x.id||x.emoji)+'"'+(val===(x.id||x.emoji)?' selected':'')+'>'+x.emoji+' '+esc(fxName(x))+' · '+esc(fxCatName(x.cat))+(x.free===false?' · Premium':'')+'</option>';}
function fxPinned(list,vis,val){if(!val||val==='__default'||val==='off')return '';var cur=null;list.forEach(function(x){if((x.id||x.emoji)===val)cur=x;});if(!cur)return '';var shown=vis.some(function(x){return (x.id||x.emoji)===val;});return shown?'':fxOpt(cur,val);}
function fxCatOpts(){var h='<option value="">'+t('allCats')+'</option>';for(var k in TG.categories)h+='<option value="'+k+'"'+(fxFilter.cat===k?' selected':'')+'>'+esc(fxCatName(k))+'</option>';return h;}
function fxFilterHtml(){return '<div class="row"><span><label for="fx-q">'+t('searchFx')+'</label><input id="fx-q" type="search" aria-label="'+t('searchFx')+'" placeholder="'+t('searchFx')+'" value="'+esc(fxFilter.q)+'"></span><span><label for="fx-cat">'+t('allCats')+'</label><select id="fx-cat" aria-label="'+t('allCats')+'">'+fxCatOpts()+'</select></span></div>';}
function effectsHtml(s){var cur=s.bot_message_effects||{};var vis=fxVisible(TG.effects);
  var h='<h3>'+t('effects')+'</h3><p class="muted">'+t('fxNote')+'</p>'+fxFilterHtml()+'<div class="row">';
  TG.sections.forEach(function(sec){var stored=cur[sec.key];var val=stored===undefined?'__default':stored;
    var curItem=null;TG.effects.forEach(function(e){if(e.id===stored)curItem=e;});
    if(!curItem&&stored===undefined&&sec.key==='main_menu')curItem=TG.effects[0];
    h+='<span><label for="fx-'+sec.key+'">'+esc(S.lang==='en'?sec.en:sec.fa)+'</label><select id="fx-'+sec.key+'" data-fx="'+sec.key+'">'+
    '<option value="__default"'+(val==='__default'?' selected':'')+'>'+t('fxDefault')+(sec.key==='main_menu'?' (🔥)':'')+'</option>'+
    '<option value="off"'+(val==='off'?' selected':'')+'>'+t('fxOff')+'</option>'+
    fxPinned(TG.effects,vis,val)+
    vis.map(function(e){return fxOpt(e,val);}).join('')+
    '</select><span class="muted" data-preview-fx="'+sec.key+'">'+t('fxPreview')+': '+(curItem?curItem.emoji+' '+esc(fxName(curItem)):t('fxOff'))+'</span></span>';});
  return h+'</div>';}
function reactionsHtml(s){var cur=s.bot_reactions||{};var vis=fxVisible(TG.reactions);
  var h='<h3>'+t('reactions')+'</h3><div class="row">';
  TG.reaction_sections.forEach(function(sec){var val=cur[sec.key]||'';var curItem=null;
    TG.reactions.forEach(function(r){if(r.emoji===val)curItem=r;});
    h+='<span><label for="rx-'+sec.key+'">'+esc(S.lang==='en'?sec.en:sec.fa)+'</label><select id="rx-'+sec.key+'" data-rx="'+sec.key+'">'+
    '<option value=""'+(!val?' selected':'')+'>'+t('fxNone')+'</option>'+
    fxPinned(TG.reactions,vis,val)+
    vis.map(function(r){return fxOpt(r,val);}).join('')+
    '</select><span class="muted" data-preview-rx="'+sec.key+'">'+t('fxPreview')+': '+(curItem?curItem.emoji+' '+esc(fxName(curItem)):t('fxNone'))+'</span></span>';});
  return h+'</div>';}
function settingsHtml(){var s=S.settings||reseller();var locked=!!s.sub_locked;var dis=locked?' disabled':'';
  var themeOpts=THEMES.map(function(x){var label=x[0]===''?t('themeDefault'):x[1];
    return '<option value="'+esc(x[0])+'"'+(x[0]===(s.sub_theme_id||'')?' selected':'')+'>'+esc(label)+'</option>';}).join('');
  if(s.sub_theme_id&&!THEMES.some(function(x){return x[0]===s.sub_theme_id;}))
    themeOpts+='<option value="'+esc(s.sub_theme_id)+'" selected>'+esc(s.sub_theme_id)+'</option>';
  return '<form data-form="settings"><div class="card"><h2>'+t('brand')+'</h2>'+(locked?'<p class="muted">'+t('locked')+'</p>':'')+'<div class="row">'+
  '<span><label for="s-brand">'+t('brandName')+'</label><input id="s-brand" value="'+esc(s.brand_name||'')+'"'+dis+'></span>'+
  '<span><label for="s-neon">'+t('neon')+'</label><input id="s-neon" type="color" value="'+esc(/^#[0-9a-fA-F]{6}$/.test(s.neon_color||'')?s.neon_color:'#f2f2f5')+'"'+dis+'></span>'+
  '<span><label for="s-slogan">'+t('slogan')+'</label><input id="s-slogan" value="'+esc(s.sub_slogan||'')+'"'+dis+'></span></div><div class="row">'+
  '<span><label for="s-domain">'+t('subDomain')+'</label><input id="s-domain" dir="ltr" placeholder="sub.example.com" value="'+esc(s.sub_domain||'')+'"'+dis+'></span>'+
  '<span class="shrink"><button type="button" class="ghost" data-act="check-domain"'+dis+'>'+t('checkDomain')+'</button></span></div>'+
  '<div id="domain-result" class="muted" role="status" aria-live="polite"></div><div class="row">'+
  '<span><label for="s-mode">'+t('themeMode')+'</label><select id="s-mode"'+dis+'><option value="dark"'+(s.sub_theme_mode!=='light'?' selected':'')+'>'+t('dark')+'</option><option value="light"'+(s.sub_theme_mode==='light'?' selected':'')+'>'+t('light')+'</option></select></span>'+
  '<span><label for="s-bg">'+t('bgColor')+'</label><input id="s-bg" type="color" value="'+esc(/^#[0-9a-fA-F]{6}$/.test(s.sub_bg_color||'')?s.sub_bg_color:'#0a0a0c')+'"'+dis+'></span>'+
  '<span><label for="s-theme">'+t('theme')+'</label><select id="s-theme"'+dis+'>'+themeOpts+'</select></span></div></div>'+
  '<div class="card"><h2>'+t('bot')+'</h2><div class="muted">'+(s.has_bot_token?t('hasToken'):t('noToken'))+(s.bot_username?' · <span dir="ltr">@'+esc(s.bot_username)+'</span>':'')+'</div><div class="row">'+
  '<span><label for="s-botenabled">'+t('botEnabled')+'</label><select id="s-botenabled"><option value="1"'+(s.bot_enabled?' selected':'')+'>'+t('active')+'</option><option value="0"'+(!s.bot_enabled?' selected':'')+'>'+t('paused')+'</option></select></span>'+
  '<span><label for="s-pause">'+t('pauseDns')+'</label><select id="s-pause"><option value="0"'+(!s.bot_pause_dns?' selected':'')+'>'+t('active')+'</option><option value="1"'+(s.bot_pause_dns?' selected':'')+'>'+t('paused')+'</option></select></span></div>'+
  '<label for="s-token">'+t('botToken')+'</label><input id="s-token" type="password" dir="ltr" autocomplete="off">'+
  '<label><input id="s-cleartoken" type="checkbox" style="width:auto"> '+t('clearToken')+'</label><div class="row">'+
  '<span><label for="s-botadmin">'+t('botAdmin')+'</label><input id="s-botadmin" dir="ltr" inputmode="numeric" value="'+esc(s.bot_admin_telegram_id||'')+'"></span>'+
  '<span><label for="s-card">'+t('cardNumber')+'</label><input id="s-card" dir="ltr" inputmode="numeric" value="'+esc(s.bot_card_number||'')+'"></span>'+
  '<span><label for="s-holder">'+t('cardHolder')+'</label><input id="s-holder" value="'+esc(s.bot_card_holder||'')+'"></span>'+
  '<span><label for="s-support">'+t('support')+'</label><input id="s-support" value="'+esc(s.bot_support||'')+'"></span></div><div class="row">'+
  '<span><label for="s-trial">'+t('trialDays')+'</label><input id="s-trial" type="number" min="0" value="'+esc(s.bot_trial_days||0)+'"></span>'+
  '<span><label for="s-ref">'+t('referral')+'</label><input id="s-ref" type="number" min="0" max="100" value="'+esc(s.bot_referral_percent||0)+'"></span>'+
  '<span><label for="s-banner">'+t('banner')+'</label><input id="s-banner" value="'+esc(s.bot_banner||'')+'"></span></div>'+
  '<label for="s-welcome">'+t('welcome')+'</label><textarea id="s-welcome">'+esc(s.bot_welcome||'')+'</textarea>'+
  '<label for="s-rules">'+t('rules')+'</label><textarea id="s-rules">'+esc(s.bot_rules||'')+'</textarea>'+
  '<label for="s-faq">'+t('faq')+'</label><textarea id="s-faq">'+esc(s.bot_faq||'')+'</textarea>'+
  effectsHtml(s)+reactionsHtml(s)+
  '<button type="submit" '+(S.busy?'disabled':'')+'>'+t('saveSettings')+'</button></div></form>';}
function salesHtml(){var s=S.sales||{};var orders=s.orders||[];
  var total=orders.reduce(function(a,o){return a+(o.price||0);},0);
  var h='<div class="card"><h2>'+t('sales')+'</h2><div class="grid">'+
  stat(t('bot'),s.bot_enabled?t('botOn'):t('botOff'),s.bot_username?'<span dir="ltr">@'+esc(s.bot_username)+'</span>':'')+
  stat(t('salesUsers'),num(s.users||0),'')+stat(t('orders'),num(orders.length),t('totalOrders')+': '+num(total)+' '+t('toman'))+'</div>'+
  (s.bot_enabled?'':'<p class="muted">'+t('botOff')+'</p><button type="button" class="ghost" data-act="tab" data-tab="settings">'+t('goSettings')+'</button>')+'</div>'+
  '<div class="card"><h2>'+t('orders')+'</h2>';
  if(!orders.length)h+='<div class="muted">'+t('noOrders')+'</div>';
  else h+='<div class="scroll"><table><thead><tr><th>'+t('date')+'</th><th>'+t('orderKind')+'</th><th>'+t('orderStatus')+'</th><th>'+t('price')+'</th><th>'+t('buyer')+'</th></tr></thead><tbody>'+
    orders.slice().reverse().map(function(o){return '<tr><td>'+dateStr(o.created_at)+'</td><td>'+(o.kind==='renewal'?t('renewal'):o.kind?t('purchase'):t('other'))+'</td><td dir="ltr">'+esc(o.status||'')+'</td><td>'+num(o.price||0)+' '+t('toman')+'</td><td dir="ltr">'+esc(o.telegram_user_id||'')+'</td></tr>';}).join('')+
    '</tbody></table></div>';
  return h+'</div>';}
function loadAll(){if(!S.token){render();return Promise.resolve();}
  return Promise.all([api('me'),api('wallet'),api('clients'),api('nodes'),api('settings'),api('sales')]).then(function(rs){
    if(!rs[0].ok){S.token='';localStorage.removeItem('reseller_token');S.me=null;say(t('badLogin'),true);render();return;}
    S.me=rs[0].data;S.wallet=rs[1].ok?rs[1].data:null;S.clients=rs[2].ok?(rs[2].data.clients||[]):[];S.ipNoPassword=!!(rs[2].ok&&rs[2].data.ip_register_no_password);
    S.nodes=rs[3].ok?rs[3].data:null;S.settings=rs[4].ok?rs[4].data:null;S.sales=rs[5].ok?rs[5].data:null;
    if(rs.some(function(r){return !r.ok;}))say(t('loadFail'),true);
    render(true);
  }).catch(function(){say(t('netErr'),true);render(true);});}
function after(r,msg){if(r.ok){say(msg||t('done'));return loadAll();}
  say(errText(r),true);render(true);return Promise.resolve();}
function val(id){var el=document.getElementById(id);return el?el.value.trim():'';}
function numVal(id){return Number(val(id))||0;}
function fxPreviewUpdate(){document.querySelectorAll('[data-fx]').forEach(function(el){var sec=el.getAttribute('data-fx');var span=document.querySelector('[data-preview-fx="'+sec+'"]');if(!span)return;var cur=null;TG.effects.forEach(function(e){if(e.id===el.value)cur=e;});if(!cur&&el.value==='__default'&&sec==='main_menu')cur=TG.effects[0];span.textContent=t('fxPreview')+': '+(cur?cur.emoji+' '+fxName(cur):t('fxOff'));});
  document.querySelectorAll('[data-rx]').forEach(function(el){var sec=el.getAttribute('data-rx');var span=document.querySelector('[data-preview-rx="'+sec+'"]');if(!span)return;var cur=null;TG.reactions.forEach(function(r){if(r.emoji===el.value)cur=r;});span.textContent=t('fxPreview')+': '+(cur?cur.emoji+' '+fxName(cur):t('fxNone'));});}
function fxRefilter(){var visE=fxVisible(TG.effects),visR=fxVisible(TG.reactions);
  document.querySelectorAll('[data-fx]').forEach(function(el){var v=el.value;var sec=el.getAttribute('data-fx');
    el.innerHTML='<option value="__default">'+t('fxDefault')+(sec==='main_menu'?' (🔥)':'')+'</option><option value="off">'+t('fxOff')+'</option>'+
    fxPinned(TG.effects,visE,v)+
    visE.map(function(e){return fxOpt(e,v);}).join('');
    el.value=v;});
  document.querySelectorAll('[data-rx]').forEach(function(el){var v=el.value;
    el.innerHTML='<option value="">'+t('fxNone')+'</option>'+
    fxPinned(TG.reactions,visR,v)+
    visR.map(function(r){return fxOpt(r,v);}).join('');
    el.value=v;});
  fxPreviewUpdate();}
document.addEventListener('input',function(e){if(e.target&&e.target.id==='fx-q'){fxFilter.q=e.target.value;fxRefilter();return;}
  if(e.target&&e.target.getAttribute&&e.target.getAttribute('data-search')){S.search=e.target.value;
  var pos=e.target.selectionStart;render(true);var q=document.getElementById('q');if(q){q.focus();try{q.setSelectionRange(pos,pos);}catch(_){}}}});
document.addEventListener('keydown',function(e){if(e.target&&e.target.id==='fx-q'&&e.key==='Enter'){e.preventDefault();}});
document.addEventListener('change',function(e){if(e.target&&e.target.id==='fx-cat'){fxFilter.cat=e.target.value;fxRefilter();return;}
  if(e.target&&e.target.getAttribute&&(e.target.getAttribute('data-fx')||e.target.getAttribute('data-rx')))fxPreviewUpdate();});
document.addEventListener('submit',function(e){var f=e.target;if(!f.getAttribute||!f.getAttribute('data-form'))return;e.preventDefault();
  var kind=f.getAttribute('data-form'),id=f.getAttribute('data-id')||'';S.busy=true;
  var done=function(p){return p.then(function(){S.busy=false;render(true);},function(){S.busy=false;say(t('netErr'),true);render(true);});};
  if(kind==='login'){done(api('login',{method:'POST',body:JSON.stringify({username:val('u'),password:document.getElementById('pw').value})}).then(function(r){
    if(!r.ok||!r.data.token){say(t('badLogin'),true);render(true);return;}
    S.token=r.data.token;localStorage.setItem('reseller_token',S.token);say('');return loadAll();}));}
  else if(kind==='create-client'){done(api('clients',{method:'POST',body:JSON.stringify({name:val('c-name'),days:numVal('c-days'),traffic_limit_gb:numVal('c-gb'),
    max_clients:Math.min(5,Math.max(1,numVal('c-dev')||1)),profile_plan:val('c-plan')||'gaming',node_id:val('c-node'),note:val('c-note'),
    allowed_ips:val('c-ips').split(/[,;\s]+/).filter(Boolean)})}).then(function(r){
    if(r.ok){S.created=r.data;say(t(S.ipNoPassword?'createdNoPassword':'created'));return loadAll();}say(errText(r),true);render(true);}));}
  else if(kind==='edit-client'){var body={name:val('e-name'),traffic_limit_gb:numVal('e-gb'),max_clients:Math.min(5,Math.max(1,numVal('e-dev')||1)),
    profile_plan:val('e-plan')||'gaming',node_id:val('e-node'),note:val('e-note'),
    allowed_ips:val('e-ips').split(/[,;\s]+/).filter(Boolean)};var d=numVal('e-days');if(d>0)body.days=d;
    done(api('clients/'+encodeURIComponent(id),{method:'PUT',body:JSON.stringify(body)}).then(function(r){if(r.ok)S.editClient='';return after(r);}));}
  else if(kind==='create-gw'){done(api('nodes/gateways',{method:'POST',body:JSON.stringify({name:val('ng-name'),domain:val('ng-domain'),server_ip:val('ng-ip')})}).then(function(r){
    if(r.ok){S.join={code:r.data.join_code||'',expires:r.data.join_code_expires_at||0};say(t('done'));return loadAll();}say(errText(r),true);render(true);}));}
  else if(kind==='edit-gw'){var g=gateways().filter(function(x){return x.id===id;})[0]||{};
    done(api('nodes/gateways/'+encodeURIComponent(id),{method:'PUT',body:JSON.stringify({name:val('gw-name'),domain:val('gw-domain'),server_ip:val('gw-ip'),
    guide_primary:g.guide_primary||'',guide_secondary:'',guide_doh_url:g.guide_doh_url||'',guide_public_ip:g.guide_public_ip||''})})
    .then(function(r){if(r.ok)S.editGw='';return after(r);}));}
  else if(kind==='create-logical'){done(api('nodes/logical',{method:'POST',body:JSON.stringify({gateway_id:id,name:val('nl-name-'+id),tenant_id:val('nl-tenant-'+id)})}).then(function(r){return after(r);}));}
  else if(kind==='edit-logical'){var lines=function(x){return val(x).split('\n').map(function(s){return s.trim();}).filter(Boolean);};
    done(api('nodes/logical/'+encodeURIComponent(id),{method:'PUT',body:JSON.stringify({name:val('ln-name'),enabled:val('ln-enabled')==='1',
    sni_domains:lines('ln-sni'),registered_user_ips:lines('ln-ips')})}).then(function(r){if(r.ok)S.editLogical='';return after(r);}));}
  else if(kind==='acme'){done(api('nodes/gateways/'+encodeURIComponent(id)+'/action',{method:'POST',body:JSON.stringify({action:'acme-set',
    acme_domain:val('acme-d-'+id),acme_email:val('acme-e-'+id)})}).then(function(r){return after(r,t('acmeNote'));}));}
  else if(kind==='settings'){var s=S.settings||reseller();var b={bot_enabled:val('s-botenabled')==='1',bot_pause_dns:val('s-pause')==='1',
    bot_admin_telegram_id:val('s-botadmin'),bot_card_number:val('s-card'),bot_card_holder:val('s-holder'),bot_support:val('s-support'),
    bot_welcome:val('s-welcome'),bot_rules:val('s-rules'),bot_faq:val('s-faq'),bot_trial_days:numVal('s-trial'),
    bot_referral_percent:numVal('s-ref'),bot_banner:val('s-banner')};
    b.bot_message_effects={};document.querySelectorAll('[data-fx]').forEach(function(el){if(el.value!=='__default')b.bot_message_effects[el.getAttribute('data-fx')]=el.value;});
    b.bot_reactions={};document.querySelectorAll('[data-rx]').forEach(function(el){if(el.value)b.bot_reactions[el.getAttribute('data-rx')]=el.value;});
    if(!s.sub_locked){b.brand_name=val('s-brand');b.sub_slogan=val('s-slogan');b.sub_domain=val('s-domain').toLowerCase();
      // Colour inputs always carry a value: an unset stored colour
      // left at the picker default stays unset, so a bot-only save
      // never silently brands the subscription page.
      b.neon_color=(!s.neon_color&&val('s-neon')==='#f2f2f5')?'':val('s-neon');
      b.sub_bg_color=(!s.sub_bg_color&&val('s-bg')==='#0a0a0c')?'':val('s-bg');
      b.sub_theme_mode=val('s-mode');b.sub_theme_id=val('s-theme');}
    var tok=document.getElementById('s-token').value.trim();if(tok)b.bot_token=tok;
    if(document.getElementById('s-cleartoken').checked)b.clear_bot_token=true;
    done(api('settings',{method:'PUT',body:JSON.stringify(b)}).then(function(r){return after(r,t('saved'));}));}
});
document.addEventListener('click',function(e){var b=e.target.closest?e.target.closest('[data-act]'):null;if(!b||b.disabled)return;
  var act=b.getAttribute('data-act'),id=b.getAttribute('data-id')||'',v=b.getAttribute('data-v')||'';
  if(act==='lang'){S.lang=S.lang==='fa'?'en':'fa';localStorage.setItem('reseller_lang',S.lang);render(true);}
  else if(act==='tab'){S.tab=b.getAttribute('data-tab');say('');render();}
  else if(act==='refresh'){say(t('loading'));loadAll();}
  else if(act==='logout'){S.token='';localStorage.removeItem('reseller_token');S.me=null;S.created=null;S.join=null;say('');render();}
  else if(act==='copy'){var txt=v;var ok=function(){b.textContent=t('copied');say(t('copied'));};
    if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(txt).then(ok,function(){say(t('copyFail'),true);});
    else say(t('copyFail'),true);}
  else if(act==='regen'){if(confirm(t('newSecretQ')))api('clients/'+encodeURIComponent(id)+'/regenerate-register-secret',{method:'POST',body:'{}'}).then(function(r){after(r);});}
  else if(act==='renew'){var d=Number((document.getElementById('rn-'+id)||{}).value)||30;
    api('clients/'+encodeURIComponent(id)+'/renew',{method:'POST',body:JSON.stringify({extend_days:d})}).then(function(r){after(r);});}
  else if(act==='toggle'){api('clients/'+encodeURIComponent(id)+'/toggle',{method:'POST',body:JSON.stringify({enabled:v==='1'})}).then(function(r){after(r);});}
  else if(act==='reset-traffic'){if(confirm(t('resetQ')))api('clients/'+encodeURIComponent(id)+'/reset-traffic',{method:'POST',body:'{}'}).then(function(r){after(r);});}
  else if(act==='del-client'){if(confirm(t('delUserQ')))api('clients/'+encodeURIComponent(id),{method:'DELETE'}).then(function(r){if(S.created&&S.created.id===id)S.created=null;after(r);});}
  else if(act==='add-ip'){var ip=((document.getElementById('ip-'+id)||{}).value||'').trim();
    if(!ip){say(t('addIp'),true);return;}
    api('clients/'+encodeURIComponent(id)+'/ips',{method:'POST',body:JSON.stringify({ip:ip})}).then(function(r){after(r);});}
  else if(act==='edit-client'){S.editClient=id;render();}
  else if(act==='edit-gw'){S.editGw=id;render();}
  else if(act==='edit-logical'){S.editLogical=id;render();}
  else if(act==='tx-older'||act==='tx-newer'){var w=S.wallet||{};var limit=w.tx_limit||20;var off=(w.tx_offset||0)+(act==='tx-older'?-limit:limit);if(off<0)off=0;
    api('wallet?limit='+limit+'&offset='+off).then(function(r){if(r.ok){S.wallet=r.data;render();}else say(errText(r),true);});}
  else if(act==='gw'||act==='gw-confirm'){if(act==='gw-confirm'&&!confirm(b.getAttribute('data-q')||t('done')+'?'))return;
    api('nodes/gateways/'+encodeURIComponent(id)+'/action',{method:'POST',body:JSON.stringify({action:v})}).then(function(r){
      if(r.ok&&r.data.join_code){S.join={code:r.data.join_code,expires:r.data.expires_at||0};say(t('done'));loadAll();}
      else after(r);});}
  else if(act==='update-latest'){api('nodes/gateways/'+encodeURIComponent(id)+'/action',{method:'POST',body:JSON.stringify({action:'update-latest'})})
    .then(function(r){after(r,t('updateNote'));});}
  else if(act==='reinstall'){if(confirm(t('reinstallQ')))api('nodes/gateways/'+encodeURIComponent(id)+'/action',
    {method:'POST',body:JSON.stringify({action:'reinstall',new_token:v==='1'})}).then(function(r){after(r);});}
  else if(act==='del-gw'){if(confirm(t('delGwQ')))api('nodes/gateways/'+encodeURIComponent(id),{method:'DELETE'}).then(function(r){after(r);});}
  else if(act==='del-logical'){if(confirm(t('delNodeQ')))api('nodes/logical/'+encodeURIComponent(id),{method:'DELETE'}).then(function(r){after(r);});}
  else if(act==='check-domain'){var d=val('s-domain').toLowerCase();var out=document.getElementById('domain-result');
    var valid=/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(d);
    if(!valid){out.textContent=t('domainBad');out.className='err';return;}
    out.textContent=t('domainOk')+' — '+t('loading');out.className='muted';
    var ctrl=('AbortController' in window)?new AbortController():null;
    var timer=ctrl?setTimeout(function(){ctrl.abort();},6000):null;
    fetch('https://'+d+'/',{mode:'no-cors',signal:ctrl?ctrl.signal:undefined}).then(function(){if(timer)clearTimeout(timer);
      out.textContent=t('domainOk')+'. '+t('domainHttpsOk');out.className='ok';},
      function(){if(timer)clearTimeout(timer);out.textContent=t('domainOk')+'. '+t('domainHttpsFail');out.className='err';});}
});
render();
if(S.token)loadAll();
</script>
</body>
</html>
`
