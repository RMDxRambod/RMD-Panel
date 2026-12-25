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
:root{--bg:#0b0b0f;--card:#16161e;--line:#262633;--text:#f2f2f5;--muted:#9a9aad;--accent:#7c5cff;--ok:#2ecc71;--bad:#ff5c5c}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:Tahoma,system-ui,sans-serif;padding:calc(14px + env(safe-area-inset-top)) calc(14px + env(safe-area-inset-right)) calc(84px + env(safe-area-inset-bottom)) calc(14px + env(safe-area-inset-left))}
h1{font-size:19px;margin:4px 0 2px}.muted{color:var(--muted);font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px;margin:10px 0}
.plan{display:flex;justify-content:space-between;align-items:center;gap:8px;cursor:pointer}
.plan.sel{border-color:var(--accent)}
button{background:var(--accent);color:#fff;border:0;border-radius:10px;padding:11px 14px;font-size:15px;cursor:pointer;width:100%;margin:6px 0}
button.ghost{background:transparent;border:1px solid var(--line);color:var(--text)}
button:disabled{opacity:.45}
input,textarea,select{width:100%;background:#0f0f16;border:1px solid var(--line);color:var(--text);border-radius:10px;padding:11px;margin:6px 0;font-size:16px}
.row{display:flex;gap:8px}.row>*{flex:1}
.tabs{position:fixed;bottom:0;right:0;left:0;background:#101018;border-top:1px solid var(--line);display:flex;padding:8px calc(8px + env(safe-area-inset-right)) calc(8px + env(safe-area-inset-bottom)) calc(8px + env(safe-area-inset-left))}
.tabs button{background:transparent;color:var(--muted);margin:0;border-radius:8px}
.tabs button.on{color:#fff;background:#1e1e2a}
#msg{white-space:pre-wrap;font-size:14px;margin:10px 0}
.big{font-size:22px;font-weight:bold}
code{direction:ltr;unicode-bidi:embed;word-break:break-all}
.hide{display:none}
.plan{width:100%;text-align:start;color:var(--text);font:inherit}
.plan:focus-visible,button:focus-visible,input:focus-visible,textarea:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
label{display:block;font-size:13px;color:var(--muted);margin-top:8px}
.banner{border:1px solid var(--accent);border-radius:14px;padding:12px;margin:10px 0;background:#1b1830}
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
    <div class="card" id="guideCard"><b data-i18n="guideTitle"></b><ol id="guideSteps" style="margin:8px 0;padding-inline-start:22px"></ol></div>
    <div class="card" id="serversCard"><b data-i18n="servers"></b> <span id="serversStatus"></span></div>
    <div class="banner hide" id="renewBanner"><span id="renewText"></span>
      <button class="ghost" id="renewCancel" data-i18n="cancelRenew"></button></div>
    <div id="plans" role="radiogroup" aria-label="plans"></div>
    <div class="card hide" id="panelCard">
      <div><b data-i18n="panelSale"></b></div>
      <div class="muted" id="panelInfo"></div>
      <label for="panelAmount" data-i18n="panelAmount"></label><input id="panelAmount" inputmode="numeric" class="hide" placeholder="مبلغ شارژ پنل به تومان">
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
      <button class="ghost hide" id="panelTrial" data-i18n="panelTrial">🧪 تست پنل (۱ روز)</button>
    </div>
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
        <div class="muted" data-i18n="cardNumber"></div>
        <code id="topupCardNumber"></code>
        <div class="muted" id="topupCardHolder"></div>
        <button class="ghost" data-copy-card="topup" data-i18n="copyCard"></button>
        <label for="topupReceipt" data-i18n="receipt"></label><textarea id="topupReceipt" rows="2" placeholder="🧾 رسید پرداخت را اینجا بنویسید"></textarea>
        <button id="topupCardPay" data-i18n="submitTopup">ثبت شارژ با رسید</button>
      </div>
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

<nav class="tabs" id="tabs" role="tablist">
  <button role="tab" id="tabbtn-buy" aria-controls="tab-buy" aria-selected="true" data-tab="buy" class="on">🛒 خرید</button>
  <button role="tab" id="tabbtn-wallet" aria-controls="tab-wallet" aria-selected="false" data-tab="wallet">👛 کیف پول</button>
  <button role="tab" id="tabbtn-subs" aria-controls="tab-subs" aria-selected="false" data-tab="subs">📦 اشتراک‌ها</button>
  <button role="tab" id="tabbtn-tickets" aria-controls="tab-tickets" aria-selected="false" data-tab="tickets">🎫 تیکت</button>
</nav>

<script>
const tg = window.Telegram && window.Telegram.WebApp;
if (tg) { tg.ready(); tg.expand(); }
const initData = tg ? tg.initData : "";
let S = null, selectedPlan = null, renewClient = "", renewName = "";
let currentDue = null, cardMethod = "card";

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
// buyers get English + LTR, not a Persian page.
let LANG = "fa";
const STR = {
fa:{shop:"فروشگاه",balance:"موجودی کیف پول: ",guideTitle:"ترتیب خرید",servers:"سرورها:",online:"آنلاین",offline:"آفلاین",
cancelRenew:"لغو تمدید",renewing:"در حال تمدید اشتراک «{name}» — پلن و روش پرداخت را انتخاب کنید؛ این خرید جدید نیست.",
renewConfirm:"تمدید اشتراک «{name}» انجام شود؟",renewOff:"فروش و تمدید اشتراک DNS فعلاً غیرفعال است؛ برای تمدید با پشتیبانی تماس بگیرید.",selectPlan:"اول یک پلن انتخاب کنید.",noPay:"روش پرداختی فعال نیست؛ برای خرید با پشتیبانی تماس بگیرید.",
noPlan:"پلنی برای فروش فعال نیست.",days:"روز",lifetime:"مادام‌العمر",gb:"گیگ",unlimited:"نامحدود",
coupon:"کد تخفیف (اختیاری)",receipt:"رسید پرداخت",panelAmount:"مبلغ شارژ پنل به تومان",topupAmount:"مبلغ شارژ به تومان",
gift:"کد هدیه",ticketText:"متن تیکت",copyCard:"📋 کپی شماره کارت",cardCopied:"شماره کارت کپی شد.",holder:"به نام: ",
active:"فعال",inactive:"غیرفعال",expired:"منقضی شده",quotaDone:"حجم تمام شده",expiry:"انقضا: ",used:"مصرف: ",renew:"♻️ تمدید",copyLink:"📋 کپی لینک اشتراک",
linkCopied:"لینک اشتراک کپی شد.",noSubs:"اشتراکی ندارید.",sub:"اشتراک",
steps:["یک پلن انتخاب کنید.","اگر کد تخفیف دارید وارد و بررسی کنید.","روش پرداخت را انتخاب کنید.","در کارت‌به‌کارت، رسید را بنویسید و ثبت کنید."],
topupRange:"مبلغ شارژ بین {min} و {max} است.",topupBad:"مبلغ باید بین {min} و {max} باشد.",
walletPay:"👛 پرداخت با کیف پول",cardPay:"💳 کارت‌به‌کارت",split:"👛 پرداخت ترکیبی: سهم کیف پول {a} · باقی‌مانده {b}",
acceptRules:"✅ قوانین را می‌پذیرم",panelSale:"🖥 پنل فروش DNS",cardNumber:"شماره کارت:",submitReceipt:"ثبت سفارش با رسید",
panelTrial:"🧪 تست پنل (۱ روز)",checkCoupon:"بررسی کد",walletBalance:"موجودی کیف پول",topupTitle:"➕ شارژ کیف پول",
submitTopup:"ثبت شارژ با رسید",giftTitle:"🎁 کد هدیه",redeemGift:"اعمال کد هدیه",referral:"👥 زیرمجموعه‌گیری",
copyReferral:"📋 کپی لینک دعوت",txns:"تراکنش‌ها",orders:"سفارش‌ها",newTicket:"🎫 تیکت جدید",sendTicket:"ارسال تیکت",buy:"🛒 خرید",wallet:"👛 کیف پول",subs:"📦 اشتراک‌ها",tickets:"🎫 تیکت"},
en:{shop:"Shop",balance:"Wallet balance: ",guideTitle:"How to buy",servers:"Servers:",online:"Online",offline:"Offline",
cancelRenew:"Cancel renewal",renewing:"Renewing subscription “{name}” — pick a plan and payment method; this is not a new purchase.",
renewConfirm:"Renew subscription “{name}”?",renewOff:"DNS subscription sales and renewal are currently unavailable; please contact support to renew.",selectPlan:"Select a plan first.",noPay:"No payment method is available; please contact support to buy.",
noPlan:"No plan is available for sale.",days:"days",lifetime:"Lifetime",gb:"GB",unlimited:"Unlimited",
coupon:"Discount code (optional)",receipt:"Payment receipt",panelAmount:"Panel top-up amount (Toman)",topupAmount:"Top-up amount (Toman)",
gift:"Gift code",ticketText:"Ticket text",copyCard:"📋 Copy card number",cardCopied:"Card number copied.",holder:"Account holder: ",
active:"Active",inactive:"Inactive",expired:"Expired",quotaDone:"Quota used up",expiry:"Expires: ",used:"Used: ",renew:"♻️ Renew",copyLink:"📋 Copy subscription link",
linkCopied:"Subscription link copied.",noSubs:"You have no subscriptions.",sub:"Subscription",
steps:["Select a plan.","Enter and check a discount code if you have one.","Choose a payment method.","For card-to-card, write the receipt and submit."],
topupRange:"Top-up amount must be between {min} and {max}.",topupBad:"Amount must be between {min} and {max}.",
walletPay:"👛 Pay with wallet",cardPay:"💳 Card to card",split:"👛 Split payment: wallet share {a} · remaining {b}",
acceptRules:"✅ I accept the rules",panelSale:"🖥 DNS panel sale",cardNumber:"Card number:",submitReceipt:"Submit order with receipt",
panelTrial:"🧪 Panel trial (1 day)",checkCoupon:"Check code",walletBalance:"Wallet balance",topupTitle:"➕ Top up wallet",
submitTopup:"Submit top-up with receipt",giftTitle:"🎁 Gift code",redeemGift:"Redeem gift code",referral:"👥 Referrals",
copyReferral:"📋 Copy invite link",txns:"Transactions",orders:"Orders",newTicket:"🎫 New ticket",sendTicket:"Send ticket",buy:"🛒 Buy",wallet:"👛 Wallet",subs:"📦 Subscriptions",tickets:"🎫 Tickets"}};
function t(k, vars){ let v=(STR[LANG]&&STR[LANG][k])||STR.fa[k]||k;
  if(vars) Object.keys(vars).forEach(x=>{ v=String(v).replace("{"+x+"}", vars[x]); }); return v; }
function applyLang(){
  LANG = (S && S.lang === "en") ? "en" : "fa";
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
const orderStatusFa = {pending:"در انتظار بررسی", approved:"تأیید شده", rejected:"رد شده",
  cancelled:"لغو شده", canceled:"لغو شده", paid:"پرداخت شده", expired:"منقضی شده"};
const ticketStatusFa = {open:"باز", answered:"پاسخ داده شده", closed:"بسته شده", pending:"در انتظار"};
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
    else msg("کپی خودکار ممکن نشد؛ متن را دستی انتخاب و کپی کنید.");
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
const mutating = {buy:1,renew:1,panel_buy:1,panel_charge:1,panel_trial:1,topup:1,gift:1,ticket_create:1,ticket_reply:1,accept_rules:1};
function newIdemKey(){
  if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
  return "k" + Date.now() + Math.random().toString(16).slice(2);
}
async function api(action, extra){
  if (apiBusy) return {ok:false, message:"در حال انجام درخواست قبلی…"};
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
    catch(e){ return {ok:false, message:"پاسخ سرور خوانا نبود؛ دوباره تلاش کنید."}; }
    if (data.session_token) sessionToken = data.session_token;
    if (data.ok && intentKey) delete pendingKeys[intentKey];
    return data;
  } catch(e) {
    return {ok:false, message:"اتصال برقرار نشد؛ اینترنت را بررسی و دوباره تلاش کنید."};
  } finally {
    apiBusy = false;
    wasDisabled.forEach((d,b)=>{ b.disabled = d; });
    validateTopup();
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
    const split = !P.has_panel && S.wallet_enabled && amount !== null &&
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

function panelDue(){
  const P = S.panel||{};
  if (!P.enabled) return null;
  if (P.has_panel){
    const v = parseAmountFa($("panelAmount").value);
    return v > 0 ? v : null;
  }
  return P.min_balance || null;
}

function renderPanel(){
  const P = S.panel||{};
  $("panelCard").classList.toggle("hide", !P.enabled);
  if (!P.enabled) return;
  if (P.has_panel){
    $("panelInfo").textContent = "نام کاربری پنل: "+(P.username||"")+
      " · موجودی پنل: "+fmt(P.balance)+" · حداقل شارژ: "+fmt(P.min_charge);
    $("panelAmount").classList.remove("hide");
    $("panelTrial").classList.add("hide");
  } else {
    $("panelInfo").textContent = "هزینه: ثابت "+fmt(P.fixed_hourly)+"/ساعت + هر کاربر فعال "+
      fmt(P.user_hourly)+"/ساعت · حداقل موجودی شروع: "+fmt(P.min_balance);
    $("panelAmount").classList.add("hide");
    $("panelTrial").classList.remove("hide");
  }
  $("panelButtons").innerHTML = payButtonsHTML("panel");
  $("panelCardNumber").textContent = S.card_number||"";
}

let clearDrafts = {};
function render(){
  if (!S) return;
  const focusSel = focusIdentity(document.activeElement);
  // Preserve every draft (ticket, replies, coupon, receipts):
  // re-rendering state must not erase what the buyer typed.
  const drafts = {};
  document.querySelectorAll("input[id],textarea[id]").forEach(el=>{ drafts[el.id]=el.value; });
  applyLang();
  $("brand").textContent = S.brand || t("shop");
  if (S.accent) document.documentElement.style.setProperty("--accent", S.accent);
  if (S.logo) { const lg = $("logo"); lg.src = S.logo; lg.style.display = "block"; }
  if (S.trust && S.trust.enabled && S.trust.link && /^https:\/\//.test(S.trust.link)) {
    $("trustBox").classList.remove("hide");
    $("trustBtn").textContent = S.trust.title || "✅ کانال اعتماد";
    $("trustBtn").onclick = () => { if (tg && tg.openLink) tg.openLink(S.trust.link); else location.href = S.trust.link; };
  } else {
    $("trustBox").classList.add("hide");
  }
  $("balanceLine").textContent = t("balance") + fmt(S.balance);
  $("balance").textContent = fmt(S.balance);
  const rules = !S.rules_accepted;
  $("rulesBox").classList.toggle("hide", !rules);
  $("app").classList.toggle("hide", rules);
  if (rules){ $("rulesText").textContent = ((LANG==="en"?(S.rules_en||S.rules_fa):S.rules_fa)||"").replace(/<[^>]+>/g,""); restoreFocus(focusSel); return; }

  $("plans").innerHTML = (S.plans||[]).map(p =>
    '<button type="button" role="radio" aria-checked="'+(selectedPlan===p.id)+'" class="card plan'+(selectedPlan===p.id?" sel":"")+'" data-plan="'+esc(p.id)+'">' +
    "<span><b>"+esc(p.label)+"</b><span class='muted' style='display:block'>"+(p.days?esc(p.days)+" "+t("days"):t("lifetime"))+" · "+
    (p.traffic_gb?esc(p.traffic_gb)+" "+t("gb"):t("unlimited"))+"</span></span><b>"+fmt(p.price)+"</b></button>").join("")
    || '<div class="card muted">'+esc(t("noPlan"))+'</div>';
  document.querySelectorAll("[data-plan]").forEach(el=>{
    el.onclick=()=>{ selectedPlan = el.dataset.plan; currentDue=null; $("dueLine").textContent=""; render(); };
    el.onkeydown=e=>{
      if (!["ArrowDown","ArrowUp","ArrowLeft","ArrowRight"].includes(e.key)) return;
      e.preventDefault();
      const items=[...document.querySelectorAll("[data-plan]")];
      const i=items.indexOf(el), d=(e.key==="ArrowDown"||e.key==="ArrowRight")?1:-1;
      const next=items[(i+d+items.length)%items.length];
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
  $("plans").classList.toggle("hide", dnsOff);
  $("dnsCard").classList.toggle("hide", dnsOff);
  $("guideCard").classList.toggle("hide", dnsOff && !(S.panel&&S.panel.enabled));
  const buyOff = dnsOff && !(S.panel&&S.panel.enabled);
  $("tabbtn-buy").classList.toggle("hide", buyOff);
  $("tabbtn-wallet").classList.toggle("hide", S.wallet_enabled === false);
  if (buyOff && !$("tab-buy").classList.contains("hide")) switchTab("subs");
  if (S.wallet_enabled === false && !$("tab-wallet").classList.contains("hide")) switchTab("subs");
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
  $("referralInfo").textContent = (ref.percent? "پورسانت هر خرید زیرمجموعه: "+ref.percent+"٪ · ":"") +
    "زیرمجموعه: "+(ref.invited||0)+" · پورسانت گرفته‌شده: "+fmt(ref.earned);
  $("referralLink").textContent = ref.link||"";
  $("txns").innerHTML = (S.txns||[]).map(tx=>
    "<div>"+esc(tx.label)+": "+(tx.delta>=0?"+":"−")+fmt(Math.abs(tx.delta))+"</div>").join("") || "تراکنشی نیست.";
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
      // Lifetime: renewal would cap it — disabled, labelled lifetime.
      ((sb.lifetime || !sb.expires_at)
        ? '<button class="ghost" disabled aria-disabled="true">'+esc(t("lifetime"))+'</button>'
        : dnsOff
        ? '<button class="ghost" disabled aria-disabled="true" data-renew="'+esc(sb.client_id)+'" data-renew-name="'+esc(sb.name||t("sub"))+'">'+esc(t("renew"))+'</button>'+
          '<div class="muted" role="note">'+esc(t("renewOff"))+'</div>'
        : '<button class="ghost" data-renew="'+esc(sb.client_id)+'" data-renew-name="'+esc(sb.name||t("sub"))+'">'+esc(t("renew"))+'</button>')+'</div>';
  }).join("") || '<div class="card muted">'+esc(t("noSubs"))+'</div>';
  document.querySelectorAll("[data-copy-link]").forEach(el=>el.onclick=()=>{
    copyText(el.dataset.copyLink, t("linkCopied"));
  });
  document.querySelectorAll("[data-renew]").forEach(el=>el.onclick=()=>{
    if (S.dns_enabled === false){ msg(t("renewOff")); return; }
    renewClient = el.dataset.renew; renewName = el.dataset.renewName||"";
    switchTab("buy"); render();
    // The renew button is now in a hidden tab: land on the first plan.
    const target = document.querySelector("[data-plan]") || $("renewCancel");
    if (target && !target.disabled && !target.closest(".hide")) target.focus({preventScroll:true});
  });
  $("orders").innerHTML = (S.orders||[]).map(o=>
    "<div>"+esc(o.code)+" · "+fmt(o.price)+" · "+esc(orderStatusFa[o.status]||o.status)+
    (o.wallet_used && o.wallet_used < o.price ?
      " · سهم کیف پول "+fmt(o.wallet_used)+" · باقی‌مانده "+fmt(o.external_due) : "")+
    "</div>").join("") || "سفارشی نیست.";
  $("tickets").innerHTML = (S.tickets||[]).map(tk=>
    '<div class="card"><b>تیکت #'+esc(t.id)+"</b> <span class='muted'>"+esc(ticketStatusFa[t.status]||t.status)+"</span>"+
    t.messages.map(m=>"<div><b>"+(m.from==="admin"?"پشتیبانی":"شما")+":</b> "+esc(m.text)+"</div>").join("")+
    (t.status!=="closed" ? '<div class="row"><input id="reply-'+esc(t.id)+'" placeholder="پاسخ"><button data-reply="'+esc(t.id)+'">ارسال</button></div>' : "")+
    "</div>").join("");
  document.querySelectorAll("[data-reply]").forEach(el=>el.onclick=async()=>{
    const id = el.dataset.reply, text = $("reply-"+id).value.trim();
    if (!text) return;
    const r = await api("ticket_reply", {ticket_id:+id, text:text});
    if (r.ok){ clearDrafts["reply-"+id]=true; S=r.state; render(); msg("پاسخ ارسال شد.", true);} else msg(r.message||"خطا");
  });
  Object.keys(drafts).forEach(id=>{
    const el=$(id);
    if (el && !clearDrafts[id]) el.value=drafts[id];
  });
  clearDrafts={};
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
          "مبلغ کل "+fmt(due)+" · سهم کیف پول "+fmt(S.balance)+
          " · فقط باقی‌مانده را کارت‌به‌کارت کنید: "+fmt(due - S.balance) :
          (due !== null ? "مبلغ قابل پرداخت: "+fmt(due) : "");
      }
      if (scope==="panel"){
        cardMethod = method;
        const due = panelDue();
        $("panelCardAmount").textContent = method==="wallet_card" && due !== null ?
          "مبلغ کل "+fmt(due)+" · سهم کیف پول "+fmt(S.balance)+
          " · فقط باقی‌مانده را کارت‌به‌کارت کنید: "+fmt(due - S.balance) :
          (due !== null ? "مبلغ قابل پرداخت: "+fmt(due) : "");
        $("panelCardBox").classList.remove("hide");
        return;
      }
      $(scope==="buy"?"cardBox":"topupCardBox").classList.remove("hide");
      return;
    }
    await doPay(scope, method, gw, "");
  });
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
    const amount = panelDue();
    if (!amount){ msg(P.has_panel ? "مبلغ شارژ پنل را وارد کنید." : "مبلغ پنل مشخص نیست."); return; }
    r = await api(P.has_panel ? "panel_charge" : "panel_buy", {
      amount:amount, pay_method:method, online_id:gw, receipt:receipt,
      expected_wallet_share: method.indexOf("wallet_")===0 ? S.balance : undefined});
  } else {
    if (!validateTopup()){ msg(t("topupBad",{min:fmt(S.topup_min),max:fmt(S.topup_max)})); return; }
    const amount = parseAmountFa($("topupAmount").value);
    r = await api("topup", {amount:amount, pay_method:method, online_id:gw, receipt:receipt});
  }
  if (!r.ok){
    if (r.state){ S = r.state; currentDue = null; render(); }
    msg(r.message||"پرداخت انجام نشد.");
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
      a.textContent = "\n🌐 پرداخت";
      a.style.color = "var(--accent)";
      a.onclick = e => { if (tg && tg.openLink){ e.preventDefault(); tg.openLink(r.pay_url); } };
      m.appendChild(a);
    }
    return;
  }
  if (r.pay_url && /^https:\/\//.test(r.pay_url)){
    msg("در حال انتقال به صفحهٔ پرداخت…", true);
    if (tg && tg.openLink) tg.openLink(r.pay_url); else location.href = r.pay_url;
    return;
  }
  if (r.state) S = r.state;
  renewClient = ""; renewName = "";
  render();
  let done = r.message || "✅ انجام شد. جزئیات در ربات ارسال شد.";
  if (r.wallet_used && r.wallet_used < r.price)
    done += "\nسهم کیف پول "+fmt(r.wallet_used)+" کم شد · باقی‌مانده "+fmt(r.external_due);
  msg(done, true);
}

function switchTab(name){
  ["buy","wallet","subs","tickets"].forEach(x=>$("tab-"+x).classList.toggle("hide", x!==name));
  document.querySelectorAll("#tabs button").forEach(b=>{
    b.classList.toggle("on", b.dataset.tab===name);
    b.setAttribute("aria-selected", b.dataset.tab===name ? "true" : "false");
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
document.querySelectorAll("#tabs button").forEach(b=>b.onclick=()=>switchTab(b.dataset.tab));

$("acceptRules").onclick = async()=>{
  const r = await api("accept_rules");
  if (r.ok){ S=r.state; render(); msg("قوانین پذیرفته شد.", true);
    const target = $("tabbtn-buy");
    if (target && !target.classList.contains("hide")) target.focus({preventScroll:true});
  }
  else msg(r.message || r.message_fa || "پذیرش قوانین ثبت نشد؛ دوباره تلاش کنید.");
};
$("couponCheck").onclick = async()=>{
  if (!selectedPlan){ msg("اول یک پلن انتخاب کنید."); return; }
  const r = await api("coupon_check", {plan_id:selectedPlan, coupon_code:$("coupon").value.trim()});
  if (r.ok){
    currentDue = r.due;
    $("dueLine").textContent="تخفیف: "+fmt(r.discount)+" · قابل پرداخت: "+fmt(r.due);
    $("payButtons").innerHTML = payButtonsHTML("buy"); bindPay();
    msg("کد تخفیف معتبر است.", true);
  }
  else msg(r.message||"کد معتبر نیست.");
};
$("coupon").addEventListener("input", ()=>{
  currentDue = null; $("dueLine").textContent = "";
  $("cardBox").classList.add("hide");
  if (S){ $("payButtons").innerHTML = payButtonsHTML("buy"); bindPay(); }
});
$("cardPay").onclick = ()=>doPay("buy",cardMethod,"",$("receipt").value.trim());
$("panelCardPay").onclick = ()=>doPay("panel",cardMethod,"",$("panelReceipt").value.trim());
$("panelAmount").addEventListener("input", ()=>{
  $("panelCardBox").classList.add("hide"); renderPanel(); bindPay();
});
$("topupAmount").addEventListener("input", ()=>{ $("topupCardBox").classList.add("hide"); validateTopup(); });
$("panelTrial").onclick = async()=>{
  const r = await api("panel_trial", {});
  if (!r.ok){ msg(r.message||"تست پنل ممکن نشد."); return; }
  if (r.state) S = r.state;
  render();
  msg(r.message || "✅ تست پنل فعال شد. جزئیات در ربات ارسال شد.", true);
};
$("topupCardPay").onclick = ()=>doPay("topup","card","",$("topupReceipt").value.trim());
$("giftRedeem").onclick = async()=>{
  const r = await api("gift", {coupon_code:$("giftCode").value.trim()});
  if (r.ok){ S=r.state; render(); msg("🎁 "+fmt(r.amount)+" به کیف پول اضافه شد.", true); }
  else msg(r.message||"کد معتبر نیست.");
};
$("copyReferral").onclick = ()=>{
  const link = (S.referral||{}).link||"";
  if (!link){ msg("لینک دعوتی وجود ندارد."); return; }
  copyText(link, "لینک دعوت کپی شد.");
};
$("ticketCreate").onclick = async()=>{
  const text = $("ticketText").value.trim();
  if (!text){ msg("متن تیکت را بنویسید."); return; }
  const r = await api("ticket_create", {text:text});
  if (r.ok){ clearDrafts={ticketText:true}; S=r.state; render(); msg("🎫 تیکت #"+r.ticket_id+" ثبت شد.", true); }
  else msg(r.message||"خطا");
};

(async()=>{
  if (!initData){ msg("این صفحه را از داخل ربات تلگرام باز کنید."); return; }
  const r = await api("me");
  if (r.ok){ S=r.state; render(); }
  else msg(r.message_fa || "ورود ممکن نشد؛ صفحه را از داخل ربات باز کنید.");
})();
</script>
</body>
</html>`
