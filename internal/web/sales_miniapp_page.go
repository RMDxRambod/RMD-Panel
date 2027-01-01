package web

// The mini app page: one self-contained dark page (no external
// assets besides Telegram's own script). All data and every money
// action go through the initData-authenticated API on this same
// path; the page itself is inert without a valid Telegram session.
const miniAppHTML = `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>فروشگاه</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
:root{--bg:#0b0b0f;--card:#16161e;--line:#262633;--text:#f2f2f5;--muted:#9a9aad;--accent:#6d4aff;--on-accent:#fff;--accent-line:#9d85ff;--ok:#2ecc71;--bad:#ff5c5c;--tabs-h:84px}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:Tahoma,system-ui,sans-serif;padding:calc(14px + env(safe-area-inset-top)) calc(14px + env(safe-area-inset-right)) calc(14px + var(--tabs-h)) calc(14px + env(safe-area-inset-left))}
h1{font-size:19px;margin:4px 0 2px;overflow-wrap:anywhere}.muted{color:var(--muted);font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px;margin:10px 0}
.plan{display:flex;justify-content:space-between;align-items:center;gap:8px;cursor:pointer}
.plan.sel{border-color:var(--accent-line)}
button{background:var(--accent);color:var(--on-accent);overflow-wrap:anywhere;border:0;border-radius:10px;padding:11px 14px;font-size:15px;cursor:pointer;width:100%;margin:6px 0}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--text)}
button:disabled{opacity:.45}
input,textarea,select{width:100%;background:#0f0f16;border:1px solid var(--line);color:var(--text);border-radius:10px;padding:11px;margin:6px 0;font-size:16px}
.row{display:flex;gap:8px}.row>*{flex:1;min-width:0}
/* Long unbroken plan/ticket/rules text must wrap inside its card,
   never push the page sideways on a phone. */
.card,.plan>*,#rulesText,#tickets .card div,#subs .card,#txns,#orders{overflow-wrap:anywhere;min-width:0}
.plan>*{min-width:0}input,textarea,select{min-width:0}
.tabs{position:fixed;bottom:0;right:0;left:0;background:#101018;border-top:1px solid var(--line);display:flex;padding:8px calc(8px + env(safe-area-inset-right)) calc(8px + env(safe-area-inset-bottom)) calc(8px + env(safe-area-inset-left))}
.tabs.hide{display:none}
.tabs button{background:transparent;color:var(--muted);margin:0;border-radius:8px;flex:1;min-width:0;font-size:13px;line-height:1.25;padding:8px 4px}
.tabs button.on{color:#fff;background:#1e1e2a}
#msg{white-space:pre-wrap;font-size:14px;margin:10px 0}
.big{font-size:22px;font-weight:bold}
code{direction:ltr;unicode-bidi:embed;word-break:break-all}
.hide{display:none}
.plan{width:100%;text-align:start;color:var(--text);font:inherit}
.plan:focus-visible,button:focus-visible,input:focus-visible,textarea:focus-visible{outline:2px solid var(--accent-line);outline-offset:2px}
label{display:block;font-size:13px;color:var(--muted);margin-top:8px}
.banner{border:1px solid var(--accent-line);border-radius:14px;padding:12px;margin:10px 0;background:#1b1830}
.notice{border:1px solid var(--bad);border-radius:10px;padding:10px;margin:8px 0;color:var(--text)}
.tag{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:1px 8px;font-size:12px}
.tag.on{color:var(--ok)}.tag.off{color:var(--bad)}
[aria-invalid="true"]{border-color:var(--bad)!important}
</style>
</head>
<body>
<img id="logo" alt="" style="max-height:56px;max-width:100%;width:auto;height:auto;object-fit:contain;display:none">
<h1 id="brand">فروشگاه</h1>
<div id="trustBox" class="hide"><button class="ghost" id="trustBtn"></button></div>
<div class="muted" id="balanceLine"></div>
<div id="msg" role="status" aria-live="polite"></div>

<section id="rulesBox" class="card hide">
  <div id="rulesText" style="white-space:pre-wrap"></div>
  <button id="acceptRules" data-i18n="acceptRules">✅ قوانین را می‌پذیرم</button>
</section>

<main id="app" class="hide">
  <section id="tab-buy" role="tabpanel" aria-labelledby="tabbtn-buy">
    <div class="card" id="guideCard"><b data-i18n="guideTitle"></b><div class="muted" data-i18n="buyIntro" style="margin-top:6px"></div><ol id="guideSteps" style="margin:8px 0;padding-inline-start:22px"></ol></div>
    <div class="card" id="serversCard"><b data-i18n="servers"></b> <span id="serversStatus"></span></div>
    <div class="card hide" id="noNodeCard" role="alert"><b data-i18n="noNode"></b></div>
    <div class="banner hide" id="renewBanner"><span id="renewText"></span>
      <button class="ghost" id="renewCancel" data-i18n="cancelRenew"></button></div>
    <div id="plans" role="radiogroup" aria-label="plans"></div>
    <div class="card hide" id="panelCard">
      <div><b data-i18n="panelSale"></b></div>
      <div class="muted" id="panelInfo"></div>
      <div class="muted" id="panelCaps"></div>
      <div id="panelProducts" role="radiogroup" aria-label="panel products"></div>
      <label for="panelAmount" data-i18n="panelAmount"></label><input id="panelAmount" inputmode="numeric" class="hide" placeholder="مبلغ شارژ پنل به تومان">
      <div id="panelCouponBox" class="hide">
        <label for="panelCoupon" data-i18n="coupon"></label><input id="panelCoupon" placeholder="🎟 کد تخفیف (اختیاری)">
        <div class="row"><button class="ghost" id="panelCouponCheck" data-i18n="checkCoupon">بررسی کد</button></div>
        <div id="panelDueLine" class="muted"></div>
      </div>
      <div id="panelError" role="alert"></div>
      <div id="panelButtons"></div>
      <div id="panelCardBox" class="hide">
        <div id="panelCardAmount" class="muted"></div>
        <div class="muted" data-i18n="cardNumber"></div>
        <code id="panelCardNumber"></code>
        <div class="muted" id="panelCardHolder"></div>
        <button class="ghost" data-copy-card="panel" data-i18n="copyCard"></button>
        <label for="panelReceipt" data-i18n="receipt"></label><textarea id="panelReceipt" rows="2" placeholder="🧾 رسید پرداخت را اینجا بنویسید"></textarea>
        <button id="panelCardPay" data-i18n="submitReceipt">ثبت سفارش با رسید</button>
      </div>
      <!-- Label set in renderPanel from backend trial_days (no data-i18n: the string is a {days} template). -->
      <button class="ghost hide" id="panelTrial">🧪 تست پنل</button>
      <button class="ghost hide" id="panelRenewToggle">🔄 تمدید پنل</button>
    </div>
    <div class="card hide" id="trialCard"><button id="trialBtn" data-i18n="trialBtn">🧪 تست رایگان DNS</button></div>
    <div class="card" id="dnsCard">
      <label for="coupon" data-i18n="coupon"></label><input id="coupon" placeholder="🎟 کد تخفیف (اختیاری)">
      <div class="row">
        <button class="ghost" id="couponCheck" data-i18n="checkCoupon">بررسی کد</button>
      </div>
      <div id="dueLine" class="muted"></div>
      <div id="payButtons"></div>
      <div id="cardBox" class="hide">
        <div id="cardAmount" class="muted"></div>
        <div class="muted" data-i18n="cardNumber"></div>
        <code id="cardNumber"></code>
        <div class="muted" id="cardHolder"></div>
        <button class="ghost" data-copy-card="buy" data-i18n="copyCard"></button>
        <label for="receipt" data-i18n="receipt"></label><textarea id="receipt" rows="2" placeholder="🧾 رسید پرداخت را اینجا بنویسید"></textarea>
        <button id="cardPay" data-i18n="submitReceipt">ثبت سفارش با رسید</button>
      </div>
    </div>
  </section>

  <section id="tab-wallet" class="hide" role="tabpanel" aria-labelledby="tabbtn-wallet">
    <div class="card">
      <div class="muted" data-i18n="walletBalance"></div>
      <div class="big" id="balance"></div>
    </div>
    <div class="card">
      <div><b data-i18n="topupTitle"></b></div>
      <label for="topupAmount" data-i18n="topupAmount"></label><input id="topupAmount" inputmode="numeric" placeholder="مبلغ به تومان">
      <div class="muted" id="topupHint"></div><div id="topupError" role="alert"></div><div id="topupButtons"></div>
      <div id="topupCardBox" class="hide">
        <div id="topupCardAmount" class="muted"></div>
        <div class="muted" data-i18n="cardNumber"></div>
        <code id="topupCardNumber"></code>
        <div class="muted" id="topupCardHolder"></div>
        <button class="ghost" data-copy-card="topup" data-i18n="copyCard"></button>
        <label for="topupReceipt" data-i18n="receipt"></label><textarea id="topupReceipt" rows="2" placeholder="🧾 رسید پرداخت را اینجا بنویسید"></textarea>
        <button id="topupCardPay" data-i18n="submitTopup">ثبت شارژ با رسید</button>
      </div>
    </div>
    <div class="card">
      <div><b data-i18n="transferTitle"></b></div>
      <label for="transferTo" data-i18n="transferTo"></label><input id="transferTo" inputmode="numeric" placeholder="123456789">
      <label for="transferAmount" data-i18n="transferAmount"></label><input id="transferAmount" inputmode="numeric" placeholder="مبلغ به تومان">
      <button id="transferBtn" data-i18n="transferBtn">انتقال موجودی</button>
    </div>
    <div class="card">
      <div><b data-i18n="giftTitle"></b></div>
      <label for="giftCode" data-i18n="gift"></label><input id="giftCode" placeholder="کد هدیه">
      <button id="giftRedeem" data-i18n="redeemGift">اعمال کد هدیه</button>
    </div>
    <div class="card">
      <div><b data-i18n="referral"></b></div>
      <div class="muted" id="referralInfo"></div>
      <code id="referralLink"></code>
      <button class="ghost" id="copyReferral" data-i18n="copyReferral">📋 کپی لینک دعوت</button>
    </div>
    <div class="card"><div><b data-i18n="txns"></b></div><div id="txns" class="muted"></div></div>
  </section>

  <section id="tab-subs" class="hide" role="tabpanel" aria-labelledby="tabbtn-subs">
    <div id="subs"></div>
    <div class="card"><div><b data-i18n="orders"></b></div><div id="orders" class="muted"></div></div>
  </section>

  <section id="tab-tickets" class="hide" role="tabpanel" aria-labelledby="tabbtn-tickets">
    <div class="card">
      <div><b data-i18n="newTicket"></b></div>
      <label for="ticketText" data-i18n="ticketText"></label><textarea id="ticketText" rows="3" placeholder="مشکل یا سؤال‌تان را بنویسید"></textarea>
      <button id="ticketCreate" data-i18n="sendTicket">ارسال تیکت</button>
    </div>
    <div id="tickets"></div>
  </section>
</main>

<!-- Hidden until state loads and the rules are accepted: tabs
     over a hidden app are dead controls (clickable, focusable,
     switching panels nobody can see). render() unhides it. -->
<nav class="tabs hide" id="tabs" role="tablist">
  <button role="tab" id="tabbtn-buy" aria-controls="tab-buy" aria-selected="true" data-tab="buy" class="on">🛒 خرید</button>
  <button role="tab" id="tabbtn-wallet" aria-controls="tab-wallet" aria-selected="false" tabindex="-1" data-tab="wallet">👛 کیف پول</button>
  <button role="tab" id="tabbtn-subs" aria-controls="tab-subs" aria-selected="false" tabindex="-1" data-tab="subs">📦 اشتراک‌ها</button>
  <button role="tab" id="tabbtn-tickets" aria-controls="tab-tickets" aria-selected="false" tabindex="-1" data-tab="tickets">🎫 تیکت</button>
</nav>

<script>
const tg = window.Telegram && window.Telegram.WebApp;
if (tg) { tg.ready(); tg.expand(); }
const initData = tg ? tg.initData : "";
let S = null, selectedPlan = null, renewClient = "", renewName = "";
let currentDue = null, panelCouponDue = null, cardMethod = "card";

const $ = id => document.getElementById(id);
const esc = v => String(v == null ? "" : v).replace(/[&<>"']/g, c =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt = n => (n||0).toLocaleString(LANG==="en"?"en-US":"fa-IR") + (LANG==="en"?" Toman":" تومان");
// Persian/Arabic digits + thousand separators + decimal (٫/.):
// "۳۰۰٬۰۰۰" and "۵۰٫۵" must parse, not strip to nothing/15.
const parseAmountFa = v => {
  const norm = String(v||"")
    .replace(/[۰-۹]/g, d => "۰۱۲۳۴۵۶۷۸۹".indexOf(d))
    .replace(/[٠-٩]/g, d => "٠١٢٣٤٥٦٧٨٩".indexOf(d))
    .replace(/[٬,\s]/g, "")
    .replace("٫", ".");
  const n = parseFloat(norm);
  return isFinite(n) && n > 0 ? Math.round(n) : 0;
};

// Buyer language comes from the server state (S.lang); English
// buyers get English + LTR, not a Persian page. Before the state
// loads (and for the open-in-bot / login-failed messages, which
// have no state) Telegram's own language_code seeds it.
let LANG = (tg && tg.initDataUnsafe && tg.initDataUnsafe.user &&
  /^en/i.test(tg.initDataUnsafe.user.language_code || "")) ? "en" : "fa";
const STR = {
fa:{shop:"فروشگاه",balance:"موجودی کیف پول: ",guideTitle:"🛒 خرید اشتراک DNS گیمینگ",buyIntro:"برای بازی آنلاین، یک اشتراک آماده و بی‌دردسر بگیرید؛ بسته را انتخاب کنید، پرداخت کنید و لینک اشتراک در ربات برایتان ارسال می‌شود.",servers:"سرورها:",online:"آنلاین",offline:"آفلاین",noNode:"⚠️ این فروشگاه هنوز نود ندارد و فروش اشتراک ممکن نیست؛ اول نود بزن (مدیر فروشگاه: از پنل، بخش نودها، سرور را وصل کنید). مبلغی گرفته نمی‌شود.",copyPrimary:"📋 کپی Primary DNS",singleDNS:"این اشتراک فقط یک آدرس DNS دارد. در همهٔ دستگاه‌ها و شبکه‌ها (روتر، گوشی، کنسول و برنامهٔ DNS Changer) فقط Primary/DNS 1 را وارد کنید و خانهٔ دوم (Secondary/DNS 2) را همیشه خالی بگذارید؛ Primary را در خانهٔ دوم تکرار نکنید و DNS عمومی یا آدرس دیگری نگذارید. اگر برنامه یا روتر خانهٔ دوم را خودکار با همان آدرس یا DNS عمومی پر کرده است، آن را پاک کنید.",dnsCopied:"آدرس DNS کپی شد.",
cancelRenew:"لغو تمدید",renewing:"در حال تمدید اشتراک «{name}» — بسته را انتخاب و پرداخت را کامل کنید؛ این خرید جدید نیست.",
renewConfirm:"تمدید اشتراک «{name}» انجام شود؟",renewOff:"فروش و تمدید اشتراک DNS فعلاً غیرفعال است؛ برای تمدید با پشتیبانی تماس بگیرید.",selectPlan:"اول یک پلن انتخاب کنید.",noPay:"روش پرداختی فعال نیست؛ برای خرید با پشتیبانی تماس بگیرید.",
noPlan:"پلنی برای فروش فعال نیست.",days:"روز",months:"ماه",lifetime:"مادام‌العمر",gb:"گیگ",unlimited:"نامحدود",
coupon:"کد تخفیف (اختیاری)",receipt:"رسید پرداخت",panelAmount:"مبلغ شارژ پنل به تومان",topupAmount:"مبلغ شارژ به تومان",
gift:"کد هدیه",ticketText:"متن تیکت",copyCard:"📋 کپی شماره کارت",cardCopied:"شماره کارت کپی شد.",holder:"به نام: ",
active:"فعال",inactive:"غیرفعال",expired:"منقضی شده",quotaDone:"حجم تمام شده",expiry:"انقضا: ",used:"مصرف: ",renew:"♻️ تمدید",copyLink:"📋 کپی لینک اشتراک",copySecret:"📋 کپی رمز ثبت",secretLabel:"🔑 رمز ثبت آی‌پی (داخل لینک واردش کنید):",secretCopied:"رمز ثبت کپی شد.",
linkCopied:"لینک اشتراک کپی شد.",noSubs:"اشتراکی ندارید.",sub:"اشتراک",
steps:["بستهٔ مناسب‌تان را از فهرست زیر انتخاب کنید.","اگر کد تخفیف دارید، وارد و بررسی کنید.","پرداخت را کامل کنید؛ بعد از تأیید، لینک اشتراک در ربات ارسال می‌شود.","لینک را باز کنید و طبق راهنمای داخل آن، اشتراک را روی دستگاه‌تان فعال کنید."],
topupRange:"مبلغ شارژ بین {min} و {max} است.",topupBad:"مبلغ باید بین {min} و {max} باشد.",
walletPay:"👛 پرداخت با کیف پول",cardPay:"💳 کارت‌به‌کارت",split:"👛 پرداخت ترکیبی: سهم کیف پول {a} · باقی‌مانده {b}",
acceptRules:"✅ قوانین را می‌پذیرم",panelSale:"🖥 پنل فروش DNS",cardNumber:"شماره کارت:",submitReceipt:"ثبت سفارش با رسید",
panelTrial:"🧪 تست پنل ({days} روز)",checkCoupon:"بررسی کد",walletBalance:"موجودی کیف پول",topupTitle:"➕ شارژ کیف پول",
submitTopup:"ثبت شارژ با رسید",giftTitle:"🎁 کد هدیه",redeemGift:"اعمال کد هدیه",referral:"👥 زیرمجموعه‌گیری",
copyReferral:"📋 کپی لینک دعوت",txns:"تراکنش‌ها",orders:"سفارش‌ها",newTicket:"🎫 تیکت جدید",sendTicket:"ارسال تیکت",buy:"🛒 خرید",wallet:"👛 کیف پول",subs:"📦 اشتراک‌ها",tickets:"🎫 تیکت",
panelUser:"نام کاربری پنل: {name} · موجودی پنل: {balance} · حداقل شارژ: {min}",
panelCost:"هزینه: ثابت {fixed}/ساعت + هر کاربر فعال {user}/ساعت · حداقل موجودی شروع: {min}",
panelCaps:"مدت: {duration} · سقف کاربر: {cap}",panelCapsCurrent:"سقف‌های فعلی پنل شما: ",panelCapsRenew:"تمدید پنل: ",panelCapsTrial:"تست رایگان: ",
panelDurationDays:"{n} روز",panelNoDuration:"بدون محدودیت زمان (تا وقتی موجودی هست)",panelExpired:"منقضی شده (نیاز به تمدید)",panelCapUsers:"{n} کاربر",
panelRenewBtn:"🔄 تمدید پنل",panelChargeBtn:"➕ شارژ پنل",panelManual:"دستی",panelTraffic:"سقف حجم: {cap}",panelPrice:"قیمت: {price}",panelSelectProduct:"اول یک محصول پنل انتخاب کنید.",panelType:"نوع پنل: {type}",panelUsed:"مصرف‌شده: {used} گیگ",panelNoProduct:"فعلاً محصول پنلی برای فروش فعال نیست.",
trustChannel:"✅ کانال اعتماد",
referralPercent:"پورسانت هر خرید زیرمجموعه: {percent}٪ · ",referralInvited:"زیرمجموعه: {n}",referralEarned:"پورسانت گرفته‌شده: {amount}",
noTxns:"تراکنشی نیست.",noOrders:"سفارشی نیست.",
walletShare:"سهم کیف پول {amount}",remaining:"باقی‌مانده {amount}",
ticket:"تیکت",support:"پشتیبانی",you:"شما",reply:"پاسخ",send:"ارسال",replySent:"پاسخ ارسال شد.",error:"خطا",
totalAmount:"مبلغ کل {amount}",cardRemainingOnly:"فقط باقی‌مانده را کارت‌به‌کارت کنید: {amount}",payableAmount:"مبلغ قابل پرداخت: {amount}",
enterPanelAmount:"مبلغ شارژ پنل را وارد کنید.",panelAmountUnknown:"مبلغ پنل مشخص نیست.",panelBad:"مبلغ شارژ پنل باید حداقل {min} باشد.",
payFailed:"پرداخت انجام نشد.",payLink:"\n🌐 پرداخت",redirecting:"در حال انتقال به صفحهٔ پرداخت…",
doneDefault:"✅ انجام شد. جزئیات در ربات ارسال شد.",walletDeducted:"سهم کیف پول {amount} کم شد",
rulesAccepted:"قوانین پذیرفته شد.",rulesAcceptFailed:"پذیرش قوانین ثبت نشد؛ دوباره تلاش کنید.",
discountLine:"تخفیف: {discount} · قابل پرداخت: {due}",couponValid:"کد تخفیف معتبر است.",couponInvalid:"کد معتبر نیست.",
panelTrialFailed:"تست پنل ممکن نشد.",panelTrialDone:"✅ تست پنل فعال شد. جزئیات در ربات ارسال شد.",
giftAdded:"🎁 {amount} به کیف پول اضافه شد.",noReferralLink:"لینک دعوتی وجود ندارد.",referralCopied:"لینک دعوت کپی شد.",
enterGift:"کد هدیه را وارد کنید.",enterReceipt:"رسید پرداخت را بنویسید.",enterTicket:"متن تیکت را بنویسید.",enterReply:"متن پاسخ را بنویسید.",enterCoupon:"اول کد تخفیف را وارد کنید.",ticketCreated:"🎫 تیکت #{id} ثبت شد.",
openInBot:"این صفحه را از داخل ربات تلگرام باز کنید.",loginFailed:"ورود ممکن نشد؛ صفحه را از داخل ربات باز کنید.",
copyManual:"کپی خودکار ممکن نشد؛ متن را دستی انتخاب و کپی کنید.",
busyWait:"در حال انجام درخواست قبلی…",badResponse:"پاسخ سرور خوانا نبود؛ دوباره تلاش کنید.",
connFailed:"اتصال برقرار نشد؛ اینترنت را بررسی و دوباره تلاش کنید.",
transferTitle:"↔️ انتقال موجودی",transferTo:"آیدی عددی گیرنده",transferAmount:"مبلغ انتقال به تومان",transferBtn:"انتقال موجودی",
transferConfirm:"انتقال {amount} به کاربر {id} انجام شود؟ گیرنده باید قبلاً همین ربات را استارت کرده باشد.",transferDone:"✅ انتقال انجام شد.",
trialBtn:"🧪 تست رایگان DNS",trialDone:"✅ تست رایگان فعال شد. جزئیات در ربات ارسال شد.",
autoRenewOn:"🔁 تمدید خودکار: روشن (سقف {amount}) — خاموش کن",autoRenewOff:"🔁 تمدید خودکار از کیف پول ({amount})",
autoRenewConfirm:"نزدیک انقضا {amount} از کیف پول کم و اشتراک تمدید شود؟ اگر قیمت بیشتر شود، تمدید خودکار متوقف می‌شود و مبلغی کم نمی‌شود.",
registerIP:"📍 ثبت آی‌پی فعلی",registeredIPs:"آی‌پی‌های ثبت‌شده: ",ipRegistered:"✅ آی‌پی فعلی با موفقیت ثبت شد.",ipReplaceNote:"اگر آی‌پی‌تان عوض شد فقط آی‌پی جدید را ثبت کنید؛ خودکار جای آی‌پی قدیمی می‌نشیند و حذف دستی لازم نیست.",
continuePay:"🌐 ادامه پرداخت",resendReceipt:"🧾 ارسال مجدد رسید",resendPrompt:"متن رسید جدید را بنویسید",onlyLatestLink:"فقط آخرین لینک پرداخت را پرداخت کنید."},
en:{shop:"Shop",balance:"Wallet balance: ",guideTitle:"🛒 Buy a gaming DNS subscription",buyIntro:"Get set up for online gaming in a few taps: pick a package, pay, and your subscription link is sent in the bot.",servers:"Servers:",online:"Online",offline:"Offline",noNode:"⚠️ This shop has no node yet, so subscriptions cannot be sold; add a node first (shop owner: connect your server from the panel Nodes section). No money is taken.",copyPrimary:"📋 Copy Primary DNS",singleDNS:"This subscription has only one DNS address. On every device and network (router, phone, console and DNS Changer apps) enter only the Primary/DNS 1 and always leave the second field (Secondary/DNS 2) blank; do not repeat the Primary in the second field and do not enter a public DNS or any other address. If an app or router auto-filled the second field with the same address or a public DNS, clear it.",dnsCopied:"DNS address copied.",
cancelRenew:"Cancel renewal",renewing:"Renewing subscription “{name}” — pick a package and complete the payment; this is not a new purchase.",
renewConfirm:"Renew subscription “{name}”?",renewOff:"DNS subscription sales and renewal are currently unavailable; please contact support to renew.",selectPlan:"Select a plan first.",noPay:"No payment method is available; please contact support to buy.",
noPlan:"No plan is available for sale.",days:"days",months:"months",lifetime:"Lifetime",gb:"GB",unlimited:"Unlimited",
coupon:"Discount code (optional)",receipt:"Payment receipt",panelAmount:"Panel top-up amount (Toman)",topupAmount:"Top-up amount (Toman)",
gift:"Gift code",ticketText:"Ticket text",copyCard:"📋 Copy card number",cardCopied:"Card number copied.",holder:"Account holder: ",
active:"Active",inactive:"Inactive",expired:"Expired",quotaDone:"Quota used up",expiry:"Expires: ",used:"Used: ",renew:"♻️ Renew",copyLink:"📋 Copy subscription link",copySecret:"📋 Copy registration secret",secretLabel:"🔑 IP registration secret (enter it inside the link):",secretCopied:"Registration secret copied.",
linkCopied:"Subscription link copied.",noSubs:"You have no subscriptions.",sub:"Subscription",
steps:["Pick the package that fits you from the list below.","Enter and check a discount code if you have one.","Complete the payment; once it is confirmed, your subscription link is sent in the bot.","Open the link and follow the guide inside it to activate the subscription on your device."],
topupRange:"Top-up amount must be between {min} and {max}.",topupBad:"Amount must be between {min} and {max}.",
walletPay:"👛 Pay with wallet",cardPay:"💳 Card to card",split:"👛 Split payment: wallet share {a} · remaining {b}",
acceptRules:"✅ I accept the rules",panelSale:"🖥 DNS panel sale",cardNumber:"Card number:",submitReceipt:"Submit order with receipt",
panelTrial:"🧪 Panel trial ({days} day(s))",checkCoupon:"Check code",walletBalance:"Wallet balance",topupTitle:"➕ Top up wallet",
submitTopup:"Submit top-up with receipt",giftTitle:"🎁 Gift code",redeemGift:"Redeem gift code",referral:"👥 Referrals",
copyReferral:"📋 Copy invite link",txns:"Transactions",orders:"Orders",newTicket:"🎫 New ticket",sendTicket:"Send ticket",buy:"🛒 Buy",wallet:"👛 Wallet",subs:"📦 Subscriptions",tickets:"🎫 Tickets",
panelUser:"Panel username: {name} · Panel balance: {balance} · Minimum charge: {min}",
panelCost:"Cost: fixed {fixed}/hour + {user}/hour per active user · Minimum starting balance: {min}",
panelCaps:"Duration: {duration} · User cap: {cap}",panelCapsCurrent:"Your current panel caps: ",panelCapsRenew:"Panel renewal: ",panelCapsTrial:"Free trial: ",
panelDurationDays:"{n} day(s)",panelNoDuration:"no fixed duration (while balance remains)",panelExpired:"expired (renewal needed)",panelCapUsers:"{n} user(s)",
panelRenewBtn:"🔄 Renew panel",panelChargeBtn:"➕ Charge panel",panelManual:"Manual",panelTraffic:"Traffic cap: {cap}",panelPrice:"Price: {price}",panelSelectProduct:"Select a panel product first.",panelType:"Panel type: {type}",panelUsed:"Used: {used} GB",panelNoProduct:"No panel product is on sale right now.",
trustChannel:"✅ Trust channel",
referralPercent:"Referral commission per purchase: {percent}% · ",referralInvited:"Invited: {n}",referralEarned:"Commission earned: {amount}",
noTxns:"No transactions.",noOrders:"No orders.",
walletShare:"Wallet share {amount}",remaining:"Remaining {amount}",
ticket:"Ticket",support:"Support",you:"You",reply:"Reply",send:"Send",replySent:"Reply sent.",error:"Error",
totalAmount:"Total {amount}",cardRemainingOnly:"Card-to-card only the remainder: {amount}",payableAmount:"Amount payable: {amount}",
enterPanelAmount:"Enter the panel top-up amount.",panelAmountUnknown:"Panel amount is not set.",panelBad:"Panel top-up must be at least {min}.",
payFailed:"Payment did not go through.",payLink:"\n🌐 Pay",redirecting:"Redirecting to the payment page…",
doneDefault:"✅ Done. Details were sent in the bot.",walletDeducted:"Wallet share {amount} deducted",
rulesAccepted:"Rules accepted.",rulesAcceptFailed:"Accepting the rules was not recorded; please try again.",
discountLine:"Discount: {discount} · Payable: {due}",couponValid:"Discount code is valid.",couponInvalid:"Code is not valid.",
panelTrialFailed:"Panel trial is not possible.",panelTrialDone:"✅ Panel trial activated. Details were sent in the bot.",
giftAdded:"🎁 {amount} added to your wallet.",noReferralLink:"There is no invite link.",referralCopied:"Invite link copied.",
enterGift:"Enter the gift code.",enterReceipt:"Write the payment receipt.",enterTicket:"Write the ticket text.",enterReply:"Write the reply text.",enterCoupon:"Enter a discount code first.",ticketCreated:"🎫 Ticket #{id} created.",
openInBot:"Open this page from inside the Telegram bot.",loginFailed:"Login failed; open the page from inside the bot.",
copyManual:"Automatic copy failed; select and copy the text manually.",
busyWait:"Previous request still in progress…",badResponse:"Server response was unreadable; please try again.",
connFailed:"Connection failed; check your internet and try again.",
transferTitle:"↔️ Transfer balance",transferTo:"Recipient numeric id",transferAmount:"Transfer amount (Toman)",transferBtn:"Transfer balance",
transferConfirm:"Transfer {amount} to user {id}? The recipient must have started this bot.",transferDone:"✅ Transfer done.",
trialBtn:"🧪 Free DNS trial",trialDone:"✅ Free trial activated. Details were sent in the bot.",
autoRenewOn:"🔁 Auto-renew: on (cap {amount}) — turn off",autoRenewOff:"🔁 Auto-renew from wallet ({amount})",
autoRenewConfirm:"Charge {amount} from your wallet near expiry and renew? If the price rises, auto-renew stops and nothing is charged.",
registerIP:"📍 Register current IP",registeredIPs:"Registered IPs: ",ipRegistered:"✅ Your current IP was registered.",ipReplaceNote:"If your IP changes, just register the new one; it replaces the old IP automatically and no manual delete is needed.",
continuePay:"🌐 Continue payment",resendReceipt:"🧾 Resend receipt",resendPrompt:"Write the new receipt text",onlyLatestLink:"Pay only the latest payment link."}};
function t(k, vars){ let v=(STR[LANG]&&STR[LANG][k])||STR.fa[k]||k;
  if(vars) Object.keys(vars).forEach(x=>{ v=String(v).replace("{"+x+"}", vars[x]); }); return v; }
function applyLang(){
  if (S) LANG = S.lang === "en" ? "en" : "fa";
  document.documentElement.lang = LANG;
  document.documentElement.dir = LANG === "en" ? "ltr" : "rtl";
  document.querySelectorAll("[data-i18n]").forEach(el=>{ el.textContent = t(el.dataset.i18n); });
  $("guideSteps").innerHTML = t("steps").map(x=>"<li>"+esc(x)+"</li>").join("");
  document.querySelectorAll("#tabs button").forEach(b=>{ b.textContent = t(b.dataset.tab); });
  document.title = t("shop");
  const ph = {panelAmount:"panelAmount",coupon:"coupon",topupAmount:"topupAmount",giftCode:"gift",
    receipt:"receipt",panelReceipt:"receipt",topupReceipt:"receipt",ticketText:"ticketText"};
  Object.keys(ph).forEach(id=>{ const el=$(id); if(el) el.placeholder=t(ph[id]); });
}

function msg(t, ok){ const m=$("msg"); m.textContent=t||""; m.style.color=ok?"var(--ok)":"var(--bad)";
  if (t && !(document.activeElement && /INPUT|TEXTAREA/.test(document.activeElement.tagName))) m.scrollIntoView({behavior:"smooth", block:"center"}); }
const orderStatus = {fa:{pending:"در انتظار بررسی", approved:"تأیید شده", rejected:"رد شده",
  cancelled:"لغو شده", canceled:"لغو شده", paid:"پرداخت شده", expired:"منقضی شده",
  awaiting_payment:"در انتظار پرداخت آنلاین", provisioning:"در حال آماده‌سازی"},
  en:{pending:"Pending review", approved:"Approved", rejected:"Rejected",
  cancelled:"Cancelled", canceled:"Cancelled", paid:"Paid", expired:"Expired",
  awaiting_payment:"Awaiting online payment", provisioning:"Being prepared"}};
const ticketStatus = {fa:{open:"باز", answered:"پاسخ داده شده", closed:"بسته شده", pending:"در انتظار"},
  en:{open:"Open", answered:"Answered", closed:"Closed", pending:"Pending"}};
const statusLabel = (map, st) => (map[LANG] && map[LANG][st]) || map.fa[st] || st;
// Server message in the buyer's language: message is already
// localized by the backend; message_fa/message_en pairs (session
// expiry) pick by LANG instead of always showing Persian.
const serverMsg = r => (r && (r.message || (LANG==="en" ? r.message_en : r.message_fa))) || "";
async function copyText(text, okMsg){
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text); msg(okMsg, true); return;
    }
    throw new Error("no clipboard");
  } catch(e) {
    // The fallback textarea steals focus (and any text selection);
    // removing it used to drop focus to <body>. Restore both.
    const prev = document.activeElement;
    let selStart = null, selEnd = null;
    if (prev && /INPUT|TEXTAREA/.test(prev.tagName)){
      try { selStart = prev.selectionStart; selEnd = prev.selectionEnd; } catch(e2) {}
    }
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    let done = false;
    try { done = document.execCommand("copy"); } catch(e2) {}
    ta.remove();
    if (prev && prev !== document.body && document.contains(prev) && prev.focus){
      prev.focus({preventScroll:true});
      if (selStart !== null && prev.setSelectionRange){
        try { prev.setSelectionRange(selStart, selEnd); } catch(e2) {}
      }
    }
    if (done) msg(okMsg, true);
    else msg(t("copyManual"));
  }
}

// render() rebuilds plans/pay/subs/tickets innerHTML, destroying the
// focused node (plan selection, payment, reply): capture a stable
// identity before and restore focus to its replacement after.
function focusIdentity(el){
  if (!el || el === document.body || !el.dataset) return null;
  if (el.id) return "#" + CSS.escape(el.id);
  const attrs = [["plan","data-plan"],["pay","data-pay"],["renew","data-renew"],
    ["copyLink","data-copy-link"],["copyCard","data-copy-card"],["reply","data-reply"],["tab","data-tab"]];
  for (const [key, attr] of attrs)
    if (el.dataset[key]) return "[" + attr + "=\"" + CSS.escape(el.dataset[key]) + "\"]";
  return null;
}
function restoreFocus(sel){
  if (!sel) return false;
  const el = document.querySelector(sel);
  if (!el || el.disabled || el.closest(".hide")) return false;
  if (document.activeElement !== el) el.focus({preventScroll:true});
  return document.activeElement === el;
}
let apiBusy = false, sessionToken = "";
const pendingKeys = {};
const mutating = {buy:1,renew:1,panel_buy:1,panel_charge:1,panel_trial:1,topup:1,gift:1,ticket_create:1,ticket_reply:1,accept_rules:1,"wallet/transfer":1,trial:1,"orders/continue-payment":1,"orders/resend":1,"sub/register-ip":1,"sub/auto-renew":1};
function newIdemKey(){
  if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
  return "k" + Date.now() + Math.random().toString(16).slice(2);
}
async function api(action, extra){
  if (apiBusy) return {ok:false, message:t("busyWait")};
  apiBusy = true;
  const focusSel = focusIdentity(document.activeElement);
  const btns = [...document.querySelectorAll("button")];
  // Snapshot, don't blanket-enable afterwards: a top-up button
  // disabled for an invalid amount (or a renew button while DNS
  // sales are off) must stay disabled after any request.
  const wasDisabled = new Map(btns.map(b=>[b, b.disabled]));
  btns.forEach(b=>{ b.disabled = true; });
  const payload = Object.assign({action:action}, extra||{});
  if (sessionToken) payload.session_token = sessionToken;
  else payload.init_data = initData;
  let intentKey = "";
  if (mutating[action]) {
    intentKey = action + "|" + JSON.stringify(extra||{});
    if (!pendingKeys[intentKey]) pendingKeys[intentKey] = newIdemKey();
    payload.idempotency_key = pendingKeys[intentKey];
  }
  try {
    const r = await fetch(location.pathname + "?app=api", {
      method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify(payload)
    });
    let data;
    try { data = await r.json(); }
    catch(e){ return {ok:false, message:t("badResponse")}; }
    if (data.session_token) sessionToken = data.session_token;
    if (data.ok && intentKey) delete pendingKeys[intentKey];
    return data;
  } catch(e) {
    return {ok:false, message:t("connFailed")};
  } finally {
    apiBusy = false;
    wasDisabled.forEach((d,b)=>{ b.disabled = d; });
    validateTopup();
    validatePanel();
    restoreFocus(focusSel);
  }
}

function selectedDue(){
  if (currentDue !== null) return currentDue;
  const p = (S.plans||[]).find(p=>p.id===selectedPlan);
  return p ? p.price : null;
}

function payButtonsHTML(prefix){
  let h = "";
  const noPay = '<div class="notice" role="alert">'+esc(t("noPay"))+'</div>';
  const splitLine = amount => '<div class="muted">'+esc(t("split",{a:fmt(S.balance),b:fmt(amount-S.balance)}))+'</div>';
  if (prefix === "panel"){
    const P = S.panel||{}, amount = panelDue();
    if ((!P.has_panel || panelRenewMode) && !selectedPanelProductObj())
      return '<div class="muted">'+esc(t("panelSelectProduct"))+'</div>';
    const split = (!P.has_panel || panelRenewMode) && S.wallet_enabled && amount !== null &&
      S.balance > 0 && S.balance < amount;
    if (S.wallet_enabled && amount !== null && S.balance >= amount)
      h += '<button data-pay="panel:wallet">'+esc(t("walletPay"))+' ('+fmt(S.balance)+')</button>';
    if (split) h += splitLine(amount);
    (S.online||[]).forEach(g=>{
      if (split) h += '<button data-pay="panel:wallet_online:'+esc(g.id)+'">👛+🌐 '+esc(g.label)+
        ' ('+fmt(amount - S.balance)+')</button>';
      h += '<button data-pay="panel:online:'+esc(g.id)+'">🌐 '+esc(g.label)+'</button>';
    });
    if (S.card_number){
      if (split) h += '<button data-pay="panel:wallet_card">👛+'+esc(t("cardPay"))+' ('+
        fmt(amount - S.balance)+')</button>';
      h += '<button class="ghost" data-pay="panel:card">'+esc(t("cardPay"))+'</button>';
    }
    return h || noPay;
  }
  if (prefix === "topup"){
    (S.online||[]).forEach(g=>{ h += '<button data-pay="topup:online:'+esc(g.id)+'">🌐 '+esc(g.label)+'</button>'; });
    if (S.card_number) h += '<button class="ghost" data-pay="topup:card">'+esc(t("cardPay"))+'</button>';
    return h || noPay;
  }
  if (!selectedPlan) return '<div class="muted">'+esc(t("selectPlan"))+'</div>';
  const due = selectedDue();
  const couponUnchecked = $("coupon").value.trim() && currentDue === null;
  const split = S.wallet_enabled && due !== null && S.balance > 0 && S.balance < due && !couponUnchecked;
  if (S.wallet_enabled && due !== null && S.balance >= due)
    h += '<button data-pay="buy:wallet">'+esc(t("walletPay"))+' ('+fmt(S.balance)+')</button>';
  if (split) h += splitLine(due);
  (S.online||[]).forEach(g=>{
    if (split) h += '<button data-pay="buy:wallet_online:'+esc(g.id)+'">👛+🌐 '+esc(g.label)+
      ' ('+fmt(due - S.balance)+')</button>';
    h += '<button data-pay="buy:online:'+esc(g.id)+'">🌐 '+esc(g.label)+'</button>';
  });
  if (S.card_number){
    if (split) h += '<button data-pay="buy:wallet_card">👛+'+esc(t("cardPay"))+' ('+
      fmt(due - S.balance)+')</button>';
    h += '<button class="ghost" data-pay="buy:card">'+esc(t("cardPay"))+'</button>';
  }
  return h || noPay;
}

let panelRenewMode = false;
let selectedPanelProduct = "";
function panelProductList(){ return ((S.panel||{}).products)||[]; }
function selectedPanelProductObj(){
  const list = panelProductList();
  const found = list.find(p=>p.id===selectedPanelProduct);
  if (found) return found;
  return list.length===1 ? list[0] : null;
}
function panelModeText(mode){
  if (mode==="manual") return t("panelManual");
  if (mode==="trial") return LANG==="en" ? "Trial" : "تست";
  if (mode==="legacy") return LANG==="en" ? "Legacy" : "قدیمی";
  return "Pay as you go";
}
function panelCapsText(days, cap, mode, expired){
  const num = n => Number(n||0).toLocaleString(LANG==="en"?"en-US":"fa-IR");
  // A held fixed-term panel at zero days is expired, not the
  // PAYG no-fixed-end shape (round 16, mirrors the bot label).
  const duration = days > 0 ? t("panelDurationDays",{n:num(days)})
    : (expired && mode && mode!=="payg" ? t("panelExpired") : t("panelNoDuration"));
  return t("panelCaps",{duration: duration,
    cap: cap > 0 ? t("panelCapUsers",{n:num(cap)}) : t("unlimited")});
}
function panelProductText(p){
  const P = S.panel||{};
  let line = (p.name ? p.name+" ("+panelModeText(p.billing_mode)+")" : panelModeText(p.billing_mode))
    + " · " + panelCapsText(p.duration_days, p.max_users, p.billing_mode, false)
    + (p.duration_months ? " · " + p.duration_months + " " + t("months") : "");
  if (p.billing_mode==="manual"){
    line += " · " + t("panelTraffic",{cap:p.traffic_cap_gb>0 ? p.traffic_cap_gb+" "+t("gb") : t("unlimited")});
    line += " · " + t("panelPrice",{price:fmt(p.due ?? p.price)});
    if (p.discount) line += " · " + t("discountLine",{discount:fmt(p.discount),due:fmt(p.due)});
  } else {
    line += " · " + t("panelCost",{fixed:fmt(P.fixed_hourly),user:fmt(P.user_hourly),min:fmt(P.min_balance)});
  }
  return line;
}
function panelListAmount(){
  const P = S.panel||{};
  const product = selectedPanelProductObj();
  if (!product) return null;
  return product.list_price ?? (product.billing_mode==="manual" ? (product.price||null) : (P.min_balance||null));
}
function panelDue(){
  const P = S.panel||{};
  if (!P.enabled) return null;
  if (P.has_panel && !panelRenewMode){
    const v = parseAmountFa($("panelAmount").value);
    return v > 0 ? v : null;
  }
  const product = selectedPanelProductObj();
  if (!product) return null;
  // Round 84: the real payable amount — checked coupon due,
  // else the server-quoted due after automatic discount.
  if (panelCouponDue !== null) return panelCouponDue;
  return product.due ?? panelListAmount();
}
function renderPanelProducts(){
  const P = S.panel||{};
  const buying = !P.has_panel || panelRenewMode;
  const list = panelProductList();
  if (!buying || !list.length){
    $("panelProducts").innerHTML = buying && P.enabled && !list.length
      ? '<div class="muted">'+esc(t("panelNoProduct"))+'</div>' : "";
    return;
  }
  const sel = selectedPanelProductObj();
  $("panelProducts").innerHTML = list.map(p =>
    '<button type="button" role="radio" aria-checked="'+(sel&&sel.id===p.id)+'" class="card plan'+
    (sel&&sel.id===p.id?" sel":"")+'" data-panel-product="'+esc(p.id)+'"><span>'+
    esc(panelProductText(p))+'</span></button>').join("");
  document.querySelectorAll("[data-panel-product]").forEach(el=>{
    el.onclick=()=>{ selectedPanelProduct = el.dataset.panelProduct; panelCouponDue = null; $("panelDueLine").textContent=""; hideCardBoxes(); renderPanel(); bindPay();
      // Re-render replaced the button: hand keyboard focus back
      // to the selected product instead of dropping it to body.
      document.querySelectorAll("[data-panel-product]").forEach(b=>{
        if (b.dataset.panelProduct===selectedPanelProduct) b.focus();
      }); };
  });
}

function renderPanel(){
  const P = S.panel||{};
  $("panelCard").classList.toggle("hide", !P.enabled);
  if (!P.enabled) return;
  if (P.has_panel){
    const manual = P.billing_mode==="manual";
    if (manual) panelRenewMode = true;
    $("panelInfo").textContent = manual
      ? t("panelType",{type:panelModeText(P.billing_mode)})+" · "+(P.username||"")
      : t("panelUser",{name:P.username||"",balance:fmt(P.balance),min:fmt(P.min_charge)})
        +" · "+t("panelType",{type:panelModeText(P.billing_mode)});
    let caps = t("panelCapsCurrent") + panelCapsText(P.current_duration_days, P.current_max_users, P.billing_mode, !!P.current_expired);
    if (manual){
      caps += " · " + t("panelTraffic",{cap:P.traffic_cap_gb>0 ? P.traffic_cap_gb+" "+t("gb") : t("unlimited")})
        + " · " + t("panelUsed",{used:P.traffic_used_gb||0});
    }
    $("panelCaps").textContent = caps;
    $("panelAmount").classList.toggle("hide", panelRenewMode || manual);
    $("panelTrial").classList.add("hide");
    $("panelRenewToggle").classList.toggle("hide", manual);
    $("panelRenewToggle").textContent = panelRenewMode ? t("panelChargeBtn") : t("panelRenewBtn");
  } else {
    panelRenewMode = false;
    $("panelInfo").textContent = "";
    $("panelCaps").textContent = P.trial_days > 0
      ? t("panelCapsTrial") + panelCapsText(P.trial_days, P.trial_max_users, "trial", false) : "";
    $("panelAmount").classList.add("hide");
    $("panelTrial").classList.toggle("hide", !(P.trial_days > 0));
    $("panelRenewToggle").classList.add("hide");
    const trialDays = P.trial_days > 0 ? P.trial_days : 1;
    $("panelTrial").textContent = t("panelTrial",{days:trialDays.toLocaleString(LANG==="en"?"en-US":"fa-IR")});
  }
  renderPanelProducts();
  const buyingPanel = !P.has_panel || panelRenewMode;
  $("panelCouponBox").classList.toggle("hide", !buyingPanel);
  if (buyingPanel && panelCouponDue === null){
    const prod = selectedPanelProductObj();
    $("panelDueLine").textContent = prod && prod.discount
      ? t("discountLine",{discount:fmt(prod.discount),due:fmt(prod.due)}) : "";
  }
  $("panelButtons").innerHTML = payButtonsHTML("panel");
  validatePanel();
  $("panelCardNumber").textContent = S.card_number||"";
}

let clearDrafts = {};
// A card box quotes an amount for one plan/coupon/balance/amount
// combination. Any state re-render (plan change, fresh state after
// an action, renewal start) can invalidate that quote, so the box
// closes and its amount is cleared instead of letting the buyer
// card-to-card a stale sum; reopening it re-quotes from bindPay.
function hideCardBoxes(){
  ["cardBox","panelCardBox","topupCardBox"].forEach(id=>$(id).classList.add("hide"));
  ["cardAmount","panelCardAmount","topupCardAmount"].forEach(id=>{ $(id).textContent=""; });
}
// The fixed tab bar grows when a long label wraps (narrow phone,
// English "Subscriptions"): body bottom padding follows its real
// height so the last card/button is never under the bar.
function syncTabsPad(){
  const tabs = $("tabs");
  if (!tabs || tabs.classList.contains("hide")) return;
  document.documentElement.style.setProperty("--tabs-h", tabs.offsetHeight+"px");
}
window.addEventListener("resize", syncTabsPad);
function render(){
  if (!S) return;
  const focusSel = focusIdentity(document.activeElement);
  // Preserve every draft (ticket, replies, coupon, receipts):
  // re-rendering state must not erase what the buyer typed.
  const drafts = {};
  document.querySelectorAll("input[id],textarea[id]").forEach(el=>{ drafts[el.id]=el.value; });
  applyLang();
  hideCardBoxes();
  $("brand").textContent = S.brand || t("shop");
  if (S.accent){
    document.documentElement.style.setProperty("--accent", S.accent);
    // A light custom accent with fixed white button text fails
    // contrast; pick the button text colour by luminance.
    const m = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(S.accent.trim());
    if (m){
      const hex = m[1].length === 3 ? m[1].split("").map(c=>c+c).join("") : m[1];
      const n = parseInt(hex, 16);
      const lin = [16,8,0].map(sh=>{ const c=((n>>sh)&255)/255;
        return c<=0.03928 ? c/12.92 : Math.pow((c+0.055)/1.055,2.4); });
      const lum = 0.2126*lin[0]+0.7152*lin[1]+0.0722*lin[2];
      document.documentElement.style.setProperty("--on-accent",
        (lum+0.05)/0.054 >= 1.05/(lum+0.05) ? "#0b0b0f" : "#ffffff");
      // A dark accent as a border/outline/link on the dark page is
      // invisible: derive a lightened variant for those roles
      // (focus outline, selected plan, banner, pay link) until it
      // clears 3:1 against the page background. The accent itself
      // still fills buttons, with --on-accent text.
      let rgb = [16,8,0].map(sh=>(n>>sh)&255);
      const lumOf = c => { const l=c.map(v=>{ const x=v/255;
        return x<=0.03928 ? x/12.92 : Math.pow((x+0.055)/1.055,2.4); });
        return 0.2126*l[0]+0.7152*l[1]+0.0722*l[2]; };
      for (let i=0;i<24 && (lumOf(rgb)+0.05)/0.054 < 3;i++)
        rgb = rgb.map(v=>Math.round(v+(255-v)*0.12));
      document.documentElement.style.setProperty("--accent-line",
        "#"+rgb.map(v=>v.toString(16).padStart(2,"0")).join(""));
    }
  }
  if (S.logo) { const lg = $("logo"); lg.src = S.logo; lg.style.display = "block"; }
  if (S.trust && S.trust.enabled && S.trust.link && /^https:\/\//.test(S.trust.link)) {
    $("trustBox").classList.remove("hide");
    $("trustBtn").textContent = S.trust.title || t("trustChannel");
    $("trustBtn").onclick = () => { if (tg && tg.openLink) tg.openLink(S.trust.link); else location.href = S.trust.link; };
  } else {
    $("trustBox").classList.add("hide");
  }
  // The muted top balance must not show when the wallet is off
  // (its tab is hidden then) or before the rules are accepted.
  const showBalance = S.wallet_enabled !== false && S.rules_accepted;
  $("balanceLine").classList.toggle("hide", !showBalance);
  $("balanceLine").textContent = showBalance ? t("balance") + fmt(S.balance) : "";
  $("balance").textContent = fmt(S.balance);
  const rules = !S.rules_accepted;
  $("rulesBox").classList.toggle("hide", !rules);
  $("app").classList.toggle("hide", rules);
  // No live tab bar over the rules gate (or before acceptance):
  // it would switch panels inside the hidden app.
  $("tabs").classList.toggle("hide", rules);
  if (rules){ $("rulesText").textContent = ((LANG==="en"?(S.rules_en||S.rules_fa):S.rules_fa)||"").replace(/<[^>]+>/g,""); restoreFocus(focusSel); return; }

  const planTabId = (S.plans||[]).some(p=>p.id===selectedPlan) ? selectedPlan : ((S.plans||[])[0]||{}).id;
  $("plans").innerHTML = (S.plans||[]).map(p =>
    '<button type="button" role="radio" tabindex="'+(p.id===planTabId?"0":"-1")+'" aria-checked="'+(selectedPlan===p.id)+'" class="card plan'+(selectedPlan===p.id?" sel":"")+'" data-plan="'+esc(p.id)+'">' +
    "<span><b>"+esc(p.label)+"</b><span class='muted' style='display:block'>"+((p.duration_months||p.days)?[p.duration_months?esc(p.duration_months)+" "+t("months"):"",p.days?esc(p.days)+" "+t("days"):""].filter(Boolean).join(" + "):t("lifetime"))+" · "+
    (p.traffic_gb?esc(p.traffic_gb)+" "+t("gb"):t("unlimited"))+"</span></span><b>"+fmt(p.price)+"</b></button>").join("")
    || '<div class="card muted">'+esc(t("noPlan"))+'</div>';
  document.querySelectorAll("[data-plan]").forEach(el=>{
    el.onclick=()=>{ selectedPlan = el.dataset.plan; currentDue=null; $("dueLine").textContent=""; render(); };
    el.onkeydown=e=>{
      if (!["ArrowDown","ArrowUp","ArrowLeft","ArrowRight","Home","End"].includes(e.key)) return;
      e.preventDefault();
      const items=[...document.querySelectorAll("[data-plan]")];
      const i=items.indexOf(el);
      // Horizontal arrows follow the page direction: in RTL
      // ArrowLeft moves to the next plan, ArrowRight back.
      const rtl=document.documentElement.dir==="rtl";
      const d=e.key==="ArrowDown"?1:e.key==="ArrowUp"?-1:
        (e.key==="ArrowRight")!==rtl?1:-1;
      const next=e.key==="Home"?items[0]:e.key==="End"?items[items.length-1]:
        items[(i+d+items.length)%items.length];
      if(next){ next.focus(); next.click(); }
    };
  });
  const dnsOff = S.dns_enabled === false;
  // DNS sales off: a stale renewal must not ride into the buy tab,
  // where only the panel card would be left to pay by mistake.
  if (dnsOff && renewClient){ renewClient = ""; renewName = ""; }
  // A lifetime sub must never ride into renewal either.
  if (renewClient && (S.subs||[]).some(sb=>sb.client_id===renewClient && (sb.lifetime || !sb.expires_at))){
    renewClient = ""; renewName = "";
  }
  // Renewal banner stays until cancelled or paid.
  $("renewBanner").classList.toggle("hide", !renewClient);
  if (renewClient) $("renewText").textContent = t("renewing",{name:renewName||t("sub")});
  const srv = S.servers||{};
  $("serversStatus").textContent = srv.any_online ? t("online") : t("offline");
  $("serversStatus").className = "tag " + (srv.any_online ? "on" : "off");
  const noNode = !!S.no_node;
  $("noNodeCard").classList.toggle("hide", !noNode || dnsOff);
  $("plans").classList.toggle("hide", dnsOff || noNode);
  $("dnsCard").classList.toggle("hide", dnsOff || noNode);
  // Panel-only shop: the DNS buying guide and the servers card
  // describe a product this shop does not sell — hide both.
  $("guideCard").classList.toggle("hide", dnsOff);
  $("serversCard").classList.toggle("hide", dnsOff);
  const buyOff = dnsOff && !(S.panel&&S.panel.enabled);
  $("tabbtn-buy").classList.toggle("hide", buyOff);
  $("tabbtn-wallet").classList.toggle("hide", S.wallet_enabled === false);
  // A selected-but-hidden tab is dead: selection, roving tabindex
  // and focus would sit on a button nobody can see or reach.
  const selTab = document.querySelector('#tabs button[aria-selected="true"]');
  if (!selTab || selTab.classList.contains("hide")) switchTab("subs");
  $("trialCard").classList.toggle("hide", !(S.trial && S.trial.enabled && !S.trial.claimed) || dnsOff);
  renderPanel();
  $("payButtons").innerHTML = payButtonsHTML("buy");
  $("topupButtons").innerHTML = payButtonsHTML("topup");
  bindPay();
  $("cardNumber").textContent = S.card_number||"";
  $("topupCardNumber").textContent = S.card_number||"";
  const holder = S.card_holder ? t("holder")+S.card_holder : "";
  $("cardHolder").textContent = holder;
  $("topupCardHolder").textContent = holder;
  $("panelCardHolder").textContent = holder;
  $("topupHint").textContent = t("topupRange",{min:fmt(S.topup_min),max:fmt(S.topup_max)});
  validateTopup();
  const ref = S.referral||{};
  $("referralInfo").textContent = (ref.percent? t("referralPercent",{percent:ref.percent}):"") +
    t("referralInvited",{n:ref.invited||0})+" · "+t("referralEarned",{amount:fmt(ref.earned)});
  $("referralLink").textContent = ref.link||"";
  $("txns").innerHTML = (S.txns||[]).map(tx=>
    "<div>"+esc(tx.label)+": "+(tx.delta>=0?"+":"−")+fmt(Math.abs(tx.delta))+"</div>").join("") || esc(t("noTxns"));
  $("subs").innerHTML = (S.subs||[]).map(sb=>{
    const exp = sb.expires_at ? new Date(sb.expires_at*1000).toLocaleDateString(LANG==="en"?"en-US":"fa-IR",{timeZone:"Asia/Tehran"}) : t("lifetime");
    // Effective status from the backend (active/expired/
    // quota_exceeded/disabled), never the raw enabled flag alone.
    const st = sb.status || (sb.enabled ? "active" : "disabled");
    const stLabel = st==="active" ? t("active") : st==="expired" ? t("expired")
      : st==="quota_exceeded" ? t("quotaDone") : t("inactive");
    return '<div class="card"><b>'+esc(sb.name||t("sub"))+'</b> <span class="tag '+(st==="active"?"on":"off")+'">'+
      esc(stLabel)+'</span><div class="muted">'+esc(t("expiry"))+esc(exp)+" · "+esc(t("used"))+
      sb.used_gb.toFixed(2)+" / "+esc(sb.limit_gb||"∞")+" "+t("gb")+"</div>"+
      (sb.link? "<code>"+esc(sb.link)+"</code>"+
        '<button class="ghost" data-copy-link="'+esc(sb.link)+'">'+esc(t("copyLink"))+'</button>':"")+
      (sb.dns_primary? '<div class="muted">Primary DNS</div><code>'+esc(sb.dns_primary)+"</code>"+
        '<button class="ghost" data-copy-dns="'+esc(sb.dns_primary)+'">'+esc(t("copyPrimary"))+'</button>'+
        '<div class="muted" role="note">'+esc(t("singleDNS"))+'</div>':"")+
      (!S.ip_register_no_password && sb.register_secret? '<div class="muted">'+esc(t("secretLabel"))+'</div><code>'+esc(sb.register_secret)+"</code>"+
        '<button class="ghost" data-copy-secret="'+esc(sb.register_secret)+'">'+esc(t("copySecret"))+'</button>':"")+
      // Lifetime: renewal would cap it — disabled, labelled lifetime.
      ((sb.lifetime || !sb.expires_at)
        ? '<button class="ghost" disabled aria-disabled="true">'+esc(t("lifetime"))+'</button>'
        : dnsOff
        ? '<button class="ghost" disabled aria-disabled="true" data-renew="'+esc(sb.client_id)+'" data-renew-name="'+esc(sb.name||t("sub"))+'">'+esc(t("renew"))+'</button>'+
          '<div class="muted" role="note">'+esc(t("renewOff"))+'</div>'
        : '<button class="ghost" data-renew="'+esc(sb.client_id)+'" data-renew-name="'+esc(sb.name||t("sub"))+'">'+esc(t("renew"))+'</button>')+
      ((sb.registered_ips&&sb.registered_ips.length)? '<div class="muted">'+esc(t("registeredIPs"))+esc(sb.registered_ips.join(", "))+'</div>' : "")+
      '<button class="ghost" data-register-ip="'+esc(sb.client_id)+'"'+(!S.ip_register_no_password && sb.register_secret? ' data-secret="'+esc(sb.register_secret)+'"' : "")+'>'+esc(t("registerIP"))+'</button>'+
      '<div class="muted" role="note">'+esc(t("ipReplaceNote"))+'</div>'+
      (!(sb.lifetime||!sb.expires_at) && (sb.auto_renew || sb.auto_renew_price)
        ? '<button class="ghost" data-auto-renew="'+esc(sb.client_id)+'" data-price="'+esc(sb.auto_renew_price||0)+'" data-on="'+(sb.auto_renew?1:0)+'">'+
          esc(sb.auto_renew ? t("autoRenewOn",{amount:fmt(sb.auto_renew_max_amount)}) : t("autoRenewOff",{amount:fmt(sb.auto_renew_price)}))+'</button>' : "")+
      '</div>';
  }).join("") || '<div class="card muted">'+esc(t("noSubs"))+'</div>';
  document.querySelectorAll("[data-copy-link]").forEach(el=>el.onclick=()=>{
    copyText(el.dataset.copyLink, t("linkCopied"));
  });
  document.querySelectorAll("[data-copy-secret]").forEach(el=>el.onclick=()=>{
    copyText(el.dataset.copySecret, t("secretCopied"));
  });
  document.querySelectorAll("[data-copy-dns]").forEach(el=>el.onclick=()=>{
    copyText(el.dataset.copyDns, t("dnsCopied"));
  });
  document.querySelectorAll("[data-renew]").forEach(el=>el.onclick=()=>{
    if (S.dns_enabled === false){ msg(t("renewOff")); return; }
    renewClient = el.dataset.renew; renewName = el.dataset.renewName||"";
    switchTab("buy"); render();
    // The renew button is now in a hidden tab: land on the first plan.
    const target = document.querySelector("[data-plan]") || $("renewCancel");
    if (target && !target.disabled && !target.closest(".hide")) target.focus({preventScroll:true});
  });
  document.querySelectorAll("[data-register-ip]").forEach(el=>el.onclick=async()=>{
    const payload = {client_id:el.dataset.registerIp};
    if (!S.ip_register_no_password && el.dataset.secret) payload.secret = el.dataset.secret;
    const r = await api("sub/register-ip", payload);
    if (r.ok){ S=r.state; render(); msg(serverMsg(r)||t("ipRegistered"), true);} else msg(serverMsg(r)||t("error"));
  });
  document.querySelectorAll("[data-auto-renew]").forEach(el=>el.onclick=async()=>{
    const on = el.dataset.on==="1", price = +el.dataset.price||0;
    if (!on && !confirm(t("autoRenewConfirm",{amount:fmt(price)}))) return;
    const r = await api("sub/auto-renew", {client_id:el.dataset.autoRenew, enabled:!on, confirm_amount:price});
    if (r.ok){ S=r.state; render(); msg(t("doneDefault"), true);} else msg(serverMsg(r)||t("error"));
  });
  $("orders").innerHTML = (S.orders||[]).map(o=>
    "<div>"+esc(o.code)+" · "+fmt(o.price)+" · "+esc(statusLabel(orderStatus,o.status))+
    (o.wallet_used && o.wallet_used < o.price ?
      " · "+esc(t("walletShare",{amount:fmt(o.wallet_used)}))+" · "+esc(t("remaining",{amount:fmt(o.external_due)})) : "")+
    (o.can_continue_pay? '<button class="ghost" data-continue-pay="'+esc(o.id)+'" data-gw="'+esc(o.online_id||"")+'">'+esc(t("continuePay"))+'</button>' : "")+
    (o.can_resend? '<div class="row"><input id="resend-'+esc(o.id)+'" placeholder="'+esc(t("resendPrompt"))+'"><button data-resend="'+esc(o.id)+'">'+esc(t("resendReceipt"))+'</button></div>' : "")+
    "</div>").join("") || esc(t("noOrders"));
  document.querySelectorAll("[data-continue-pay]").forEach(el=>el.onclick=async()=>{
    const r = await api("orders/continue-payment", {order_id:el.dataset.continuePay, online_id:el.dataset.gw});
    if (r.ok && r.pay_url){ if (r.state) S=r.state; render(); msg(serverMsg(r)||t("onlyLatestLink"), true);
      if (tg && tg.openLink) tg.openLink(r.pay_url); else location.href = r.pay_url; }
    else msg(serverMsg(r)||t("error"));
  });
  document.querySelectorAll("[data-resend]").forEach(el=>el.onclick=async()=>{
    const id = el.dataset.resend, v = $("resend-"+id).value.trim();
    if (v.length < 4){ msg(t("enterReceipt")); return; }
    const r = await api("orders/resend", {order_id:id, receipt:v});
    if (r.ok){ clearDrafts["resend-"+id]=true; S=r.state; render(); msg(t("doneDefault"), true);} else msg(serverMsg(r)||t("error"));
  });
  $("tickets").innerHTML = (S.tickets||[]).map(tk=>
    '<div class="card"><b>'+esc(t("ticket"))+" #"+esc(tk.id)+"</b> <span class='muted'>"+esc(statusLabel(ticketStatus,tk.status))+"</span>"+
    (tk.messages||[]).map(m=>"<div><b>"+esc(m.from==="admin"?t("support"):t("you"))+":</b> "+esc(m.text)+"</div>").join("")+
    (tk.status!=="closed" ? '<div class="row"><input id="reply-'+esc(tk.id)+'" placeholder="'+esc(t("reply"))+'"><button data-reply="'+esc(tk.id)+'">'+esc(t("send"))+'</button></div>' : "")+
    "</div>").join("");
  document.querySelectorAll("[data-reply]").forEach(el=>el.onclick=async()=>{
    const id = el.dataset.reply, text = $("reply-"+id).value.trim();
    if (!text){ msg(t("enterReply")); $("reply-"+id).setAttribute("aria-invalid","true"); $("reply-"+id).focus(); return; }
    $("reply-"+id).removeAttribute("aria-invalid");
    const r = await api("ticket_reply", {ticket_id:+id, text:text});
    if (r.ok){ clearDrafts["reply-"+id]=true; S=r.state; render(); msg(t("replySent"), true);} else msg(serverMsg(r)||t("error"));
  });
  Object.keys(drafts).forEach(id=>{
    const el=$(id);
    if (el && !clearDrafts[id]) el.value=drafts[id];
  });
  clearDrafts={};
  syncTabsPad();
  restoreFocus(focusSel);
}

function bindPay(){
  document.querySelectorAll("[data-pay]").forEach(el=>el.onclick=async()=>{
    const parts = el.dataset.pay.split(":");
    const scope = parts[0], method = parts[1], gw = parts[2]||"";
    if (method==="card" || method==="wallet_card"){
      if (scope==="buy"){
        cardMethod = method;
        const due = selectedDue();
        $("cardAmount").textContent = method==="wallet_card" && due !== null ?
          t("totalAmount",{amount:fmt(due)})+" · "+t("walletShare",{amount:fmt(S.balance)})+
          " · "+t("cardRemainingOnly",{amount:fmt(due - S.balance)}) :
          (due !== null ? t("payableAmount",{amount:fmt(due)}) : "");
      }
      if (scope==="panel"){
        if (!validatePanel()){ msg(t("panelBad",{min:fmt((S.panel||{}).min_charge||0)})); $("panelAmount").setAttribute("aria-invalid","true"); $("panelAmount").focus(); return; }
        cardMethod = method;
        const due = panelDue();
        $("panelCardAmount").textContent = method==="wallet_card" && due !== null ?
          t("totalAmount",{amount:fmt(due)})+" · "+t("walletShare",{amount:fmt(S.balance)})+
          " · "+t("cardRemainingOnly",{amount:fmt(due - S.balance)}) :
          (due !== null ? t("payableAmount",{amount:fmt(due)}) : "");
        $("panelCardBox").classList.remove("hide");
        return;
      }
      if (scope==="topup"){
        const amount = parseAmountFa($("topupAmount").value);
        $("topupCardAmount").textContent = amount > 0 ? t("payableAmount",{amount:fmt(amount)}) : "";
      }
      $(scope==="buy"?"cardBox":"topupCardBox").classList.remove("hide");
      return;
    }
    await doPay(scope, method, gw, "");
  });
}

// Panel charge guard, same shape as the wallet top-up guard: an
// empty or below-minimum amount never reaches a payment button,
// the card box, or doPay — the buyer sees the minimum instead.
function validatePanel(){
  if (!S) return true;
  const P = S.panel||{};
  if (!P.enabled || !P.has_panel || panelRenewMode || P.billing_mode==="manual"){
    $("panelAmount").setAttribute("aria-invalid","false");
    $("panelError").textContent = "";
    return true;
  }
  const v = parseAmountFa($("panelAmount").value);
  const min = P.min_charge || 0;
  const bad = !v || (min > 0 && v < min);
  $("panelAmount").setAttribute("aria-invalid", bad && v ? "true" : "false");
  $("panelError").textContent = bad && v ? t("panelBad",{min:fmt(min)}) : "";
  document.querySelectorAll('[data-pay^="panel:"]').forEach(b=>{ b.disabled = bad; });
  return !bad;
}
function validateTopup(){
  if (!S) return true;
  const v = parseAmountFa($("topupAmount").value);
  const bad = v > 0 && ((S.topup_min && v < S.topup_min) || (S.topup_max && v > S.topup_max));
  $("topupAmount").setAttribute("aria-invalid", bad ? "true" : "false");
  $("topupError").textContent = bad ? t("topupBad",{min:fmt(S.topup_min),max:fmt(S.topup_max)}) : "";
  document.querySelectorAll('[data-pay^="topup:"]').forEach(b=>{ b.disabled = bad || !v; });
  return !bad && v > 0;
}
function confirmRenew(){
  if (!renewClient) return Promise.resolve(true);
  const text = t("renewConfirm",{name:renewName||t("sub")});
  if (tg && tg.showConfirm) return new Promise(res=>tg.showConfirm(text, ok=>res(!!ok)));
  return Promise.resolve(window.confirm(text));
}
async function doPay(scope, method, gw, receipt){
  msg("");
  let r;
  if (scope==="buy"){
    if (S.dns_enabled === false){ msg(t("renewOff")); return; }
    if (!selectedPlan){ msg(t("selectPlan")); return; }
    if (!(await confirmRenew())) return;
    r = await api(renewClient?"renew":"buy", {
      plan_id:selectedPlan, client_id:renewClient,
      coupon_code:$("coupon").value.trim(),
      expected_price:selectedDue(),
      pay_method:method, online_id:gw, receipt:receipt,
      expected_wallet_share: method.indexOf("wallet_")===0 ? S.balance : undefined});
  } else if (scope==="panel"){
    const P = S.panel||{};
    const buying = !P.has_panel || panelRenewMode;
    const product = buying ? selectedPanelProductObj() : null;
    if (buying && !product){ msg(t("panelSelectProduct")); return; }
    const amount = buying ? panelListAmount() : panelDue();
    if (!amount){ msg(P.has_panel && !panelRenewMode ? t("enterPanelAmount") : t("panelAmountUnknown")); return; }
    if (P.has_panel && !panelRenewMode && P.min_charge && amount < P.min_charge){
      msg(t("panelBad",{min:fmt(P.min_charge)})); $("panelAmount").setAttribute("aria-invalid","true"); $("panelAmount").focus(); return;
    }
    r = await api(P.has_panel && !panelRenewMode ? "panel_charge" : "panel_buy", {
      product_id: product ? product.id : "", amount:amount, pay_method:method, online_id:gw, receipt:receipt,
      coupon_code: buying ? $("panelCoupon").value.trim() : "",
      expected_wallet_share: method.indexOf("wallet_")===0 ? S.balance : undefined});
  } else {
    if (!validateTopup()){ msg(t("topupBad",{min:fmt(S.topup_min),max:fmt(S.topup_max)})); return; }
    const amount = parseAmountFa($("topupAmount").value);
    r = await api("topup", {amount:amount, pay_method:method, online_id:gw, receipt:receipt});
  }
  if (!r.ok){
    if (r.state){ S = r.state; currentDue = null; render(); }
    msg(serverMsg(r)||t("payFailed"));
    return;
  }
  if (r.note){
    // Exact payable amount / exact-amount card: show it first;
    // the pay link (when there is one) waits for the buyer's tap.
    if (r.state) S = r.state;
    renewClient = ""; renewName = "";
    render();
    const m = $("msg");
    m.style.color = "var(--ok)";
    m.textContent = r.note;
    if (r.pay_url){
      const a = document.createElement("a");
      a.href = r.pay_url;
      a.textContent = t("payLink");
      a.style.color = "var(--accent-line)";
      a.onclick = e => { if (tg && tg.openLink){ e.preventDefault(); tg.openLink(r.pay_url); } };
      m.appendChild(a);
    }
    return;
  }
  if (r.pay_url && /^https:\/\//.test(r.pay_url)){
    msg(t("redirecting"), true);
    if (tg && tg.openLink) tg.openLink(r.pay_url); else location.href = r.pay_url;
    return;
  }
  if (r.state) S = r.state;
  renewClient = ""; renewName = "";
  render();
  let done = serverMsg(r) || t("doneDefault");
  if (r.wallet_used && r.wallet_used < r.price)
    done += "\n"+t("walletDeducted",{amount:fmt(r.wallet_used)})+" · "+t("remaining",{amount:fmt(r.external_due)});
  msg(done, true);
}

function switchTab(name){
  // Dead-tab guard: while the rules gate (or the pre-load state)
  // hides the app, tab switches must not move selection/focus
  // into panels nobody can see.
  if ($("tabs").classList.contains("hide")) return;
  ["buy","wallet","subs","tickets"].forEach(x=>$("tab-"+x).classList.toggle("hide", x!==name));
  document.querySelectorAll("#tabs button").forEach(b=>{
    b.classList.toggle("on", b.dataset.tab===name);
    b.setAttribute("aria-selected", b.dataset.tab===name ? "true" : "false");
    // Roving tabindex (ARIA tabs pattern): only the selected tab
    // is in the tab order; arrows move between the rest.
    b.tabIndex = b.dataset.tab===name ? 0 : -1;
  });
}
$("renewCancel").onclick = ()=>{ renewClient=""; renewName=""; render();
  const target = document.querySelector('[data-plan="'+CSS.escape(selectedPlan||"")+'"]') ||
    document.querySelector("[data-plan]") || $("tabbtn-buy");
  if (target && !target.disabled && !target.closest(".hide")) target.focus({preventScroll:true});
};
document.querySelectorAll("[data-copy-card]").forEach(b=>b.onclick=()=>{
  if (S && S.card_number) copyText(S.card_number, t("cardCopied"));
});
document.querySelectorAll("#tabs button").forEach(b=>{
  b.onclick=()=>switchTab(b.dataset.tab);
  // Arrow keys move between tabs (round 9): direction follows the
  // page direction, hidden tabs (buy/wallet switched off) are
  // skipped, Home/End jump to the ends, activation is automatic.
  b.onkeydown=e=>{
    if (!["ArrowLeft","ArrowRight","Home","End"].includes(e.key)) return;
    const tabs=[...document.querySelectorAll("#tabs button")].filter(x=>!x.classList.contains("hide"));
    const i=tabs.indexOf(b);
    if (i<0) return;
    e.preventDefault();
    const rtl=document.documentElement.dir==="rtl";
    let next;
    if (e.key==="Home") next=tabs[0];
    else if (e.key==="End") next=tabs[tabs.length-1];
    else {
      const d=(e.key==="ArrowRight") !== rtl ? 1 : -1;
      next=tabs[(i+d+tabs.length)%tabs.length];
    }
    if (next){ switchTab(next.dataset.tab); next.focus({preventScroll:true}); }
  };
});

$("acceptRules").onclick = async()=>{
  const r = await api("accept_rules");
  if (r.ok){ S=r.state; render(); msg(t("rulesAccepted"), true);
    // Land on the tab that is actually selected and visible now:
    // when buy is switched off render() already moved selection
    // to subs, and focusing the hidden buy tab would drop focus
    // to <body> and leave keyboard users nowhere.
    const target = document.querySelector('#tabs button[aria-selected="true"]:not(.hide)') ||
      document.querySelector("#tabs button:not(.hide)");
    if (target) target.focus({preventScroll:true});
  }
  else msg(serverMsg(r) || t("rulesAcceptFailed"));
};
$("couponCheck").onclick = async()=>{
  if (!selectedPlan){ msg(t("selectPlan")); return; }
  if (!$("coupon").value.trim()){ msg(t("enterCoupon")); $("coupon").setAttribute("aria-invalid","true"); $("coupon").focus(); return; }
  $("coupon").removeAttribute("aria-invalid");
  const r = await api("coupon_check", {plan_id:selectedPlan, coupon_code:$("coupon").value.trim()});
  $("cardBox").classList.add("hide"); $("cardAmount").textContent = "";
  if (r.ok){
    currentDue = r.due;
    $("dueLine").textContent=t("discountLine",{discount:fmt(r.discount),due:fmt(r.due)});
    $("payButtons").innerHTML = payButtonsHTML("buy"); bindPay();
    msg(t("couponValid"), true);
  }
  else {
    // A rejected re-check must not keep the previous discount:
    // due, discount line and pay buttons return to the
    // no-coupon (full price) state.
    currentDue = null;
    $("dueLine").textContent = "";
    $("coupon").setAttribute("aria-invalid","true");
    $("payButtons").innerHTML = payButtonsHTML("buy"); bindPay();
    msg(serverMsg(r)||t("couponInvalid"));
  }
};
$("panelCouponCheck").onclick = async()=>{
  const product = selectedPanelProductObj();
  if (!product){ msg(t("panelSelectProduct")); return; }
  if (!$("panelCoupon").value.trim()){ msg(t("enterCoupon")); $("panelCoupon").setAttribute("aria-invalid","true"); $("panelCoupon").focus(); return; }
  $("panelCoupon").removeAttribute("aria-invalid");
  const r = await api("coupon_check", {product_id:product.id, coupon_code:$("panelCoupon").value.trim()});
  $("panelCardBox").classList.add("hide"); $("panelCardAmount").textContent = "";
  if (r.ok){
    panelCouponDue = r.due;
    $("panelDueLine").textContent = t("discountLine",{discount:fmt(r.discount),due:fmt(r.due)});
    $("panelButtons").innerHTML = payButtonsHTML("panel"); bindPay();
    msg(t("couponValid"), true);
  } else {
    panelCouponDue = null;
    $("panelDueLine").textContent = "";
    $("panelCoupon").setAttribute("aria-invalid","true");
    $("panelButtons").innerHTML = payButtonsHTML("panel"); bindPay();
    msg(serverMsg(r)||t("couponInvalid"));
  }
};
$("panelCoupon").addEventListener("input", ()=>{
  $("panelCoupon").removeAttribute("aria-invalid");
  panelCouponDue = null; $("panelDueLine").textContent = "";
  $("panelCardBox").classList.add("hide");
  if (S){ renderPanel(); bindPay(); }
});
$("coupon").addEventListener("input", ()=>{
  $("coupon").removeAttribute("aria-invalid");
  currentDue = null; $("dueLine").textContent = "";
  $("cardBox").classList.add("hide");
  if (S){ $("payButtons").innerHTML = payButtonsHTML("buy"); bindPay(); }
});
function receiptOrWarn(id){
  const el=$(id), v=el.value.trim();
  if (!v){ msg(t("enterReceipt")); el.setAttribute("aria-invalid","true"); el.focus(); return null; }
  el.removeAttribute("aria-invalid"); return v;
}
["receipt","panelReceipt","topupReceipt"].forEach(id=>
  $(id).addEventListener("input", ()=>$(id).removeAttribute("aria-invalid")));
$("cardPay").onclick = ()=>{ const r=receiptOrWarn("receipt"); if (r!==null) doPay("buy",cardMethod,"",r); };
$("panelCardPay").onclick = ()=>{ const r=receiptOrWarn("panelReceipt"); if (r!==null) doPay("panel",cardMethod,"",r); };
$("panelAmount").addEventListener("input", ()=>{
  $("panelCardBox").classList.add("hide"); renderPanel(); bindPay();
});
$("topupAmount").addEventListener("input", ()=>{ $("topupCardBox").classList.add("hide"); validateTopup(); });
$("panelRenewToggle").onclick = ()=>{ panelRenewMode = !panelRenewMode; renderPanel(); };
$("panelTrial").onclick = async()=>{
  const r = await api("panel_trial", {});
  if (!r.ok){ msg(serverMsg(r)||t("panelTrialFailed")); return; }
  if (r.state) S = r.state;
  render();
  msg(serverMsg(r) || t("panelTrialDone"), true);
};
$("topupCardPay").onclick = ()=>{ const r=receiptOrWarn("topupReceipt"); if (r!==null) doPay("topup","card","",r); };
$("giftCode").addEventListener("input", ()=>$("giftCode").removeAttribute("aria-invalid"));
$("giftRedeem").onclick = async()=>{
  if (!$("giftCode").value.trim()){ msg(t("enterGift")); $("giftCode").setAttribute("aria-invalid","true"); $("giftCode").focus(); return; }
  $("giftCode").removeAttribute("aria-invalid");
  const r = await api("gift", {coupon_code:$("giftCode").value.trim()});
  if (r.ok){ S=r.state; render(); msg(t("giftAdded",{amount:fmt(r.amount)}), true); }
  else msg(serverMsg(r)||t("couponInvalid"));
};
$("transferBtn").onclick = async()=>{
  const to = parseInt($("transferTo").value, 10), amount = parseAmountFa($("transferAmount").value);
  if (!to || !amount){ msg(t("error")); return; }
  if (!confirm(t("transferConfirm",{amount:fmt(amount),id:to}))) return;
  const r = await api("wallet/transfer", {target_id:to, amount:amount, confirm:true});
  if (r.ok){ S=r.state; render(); msg(t("transferDone"), true);} else msg(serverMsg(r)||t("error"));
};
$("trialBtn").onclick = async()=>{
  const r = await api("trial", {});
  if (r.ok){ S=r.state; render(); msg(t("trialDone"), true);} else msg(serverMsg(r)||t("error"));
};
$("copyReferral").onclick = ()=>{
  const link = (S.referral||{}).link||"";
  if (!link){ msg(t("noReferralLink")); return; }
  copyText(link, t("referralCopied"));
};
$("ticketText").addEventListener("input", ()=>$("ticketText").removeAttribute("aria-invalid"));
$("ticketCreate").onclick = async()=>{
  const text = $("ticketText").value.trim();
  if (!text){ msg(t("enterTicket")); $("ticketText").setAttribute("aria-invalid","true"); $("ticketText").focus(); return; }
  $("ticketText").removeAttribute("aria-invalid");
  const r = await api("ticket_create", {text:text});
  if (r.ok){ clearDrafts={ticketText:true}; S=r.state; render(); msg(t("ticketCreated",{id:r.ticket_id}), true); }
  else msg(serverMsg(r)||t("error"));
};

(async()=>{
  applyLang();
  if (!initData){ msg(t("openInBot")); return; }
  const r = await api("me");
  if (r.ok){ S=r.state; render(); }
  else msg(serverMsg(r) || t("loginFailed"));
})();
</script>
</body>
</html>`
