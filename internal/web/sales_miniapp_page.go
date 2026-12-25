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
</style>
</head>
<body>
<img id="logo" alt="" style="max-height:56px;max-width:100%;width:auto;height:auto;object-fit:contain;display:none">
<h1 id="brand">فروشگاه</h1>
<div id="trustBox" class="hide"><button class="ghost" id="trustBtn"></button></div>
<div class="muted" id="balanceLine"></div>
<div id="msg"></div>

<section id="rulesBox" class="card hide">
  <div id="rulesText" style="white-space:pre-wrap"></div>
  <button id="acceptRules">✅ قوانین را می‌پذیرم</button>
</section>

<main id="app" class="hide">
  <section id="tab-buy">
    <div id="plans"></div>
    <div class="card hide" id="panelCard">
      <div><b>🖥 پنل فروش DNS</b></div>
      <div class="muted" id="panelInfo"></div>
      <input id="panelAmount" inputmode="numeric" class="hide" placeholder="مبلغ شارژ پنل به تومان">
      <div id="panelButtons"></div>
      <div id="panelCardBox" class="hide">
        <div id="panelCardAmount" class="muted"></div>
        <div class="muted">شماره کارت:</div>
        <code id="panelCardNumber"></code>
        <textarea id="panelReceipt" rows="2" placeholder="🧾 رسید پرداخت را اینجا بنویسید"></textarea>
        <button id="panelCardPay">ثبت سفارش با رسید</button>
      </div>
      <button class="ghost hide" id="panelTrial">🧪 تست پنل (۱ روز)</button>
    </div>
    <div class="card" id="dnsCard">
      <input id="coupon" placeholder="🎟 کد تخفیف (اختیاری)">
      <div class="row">
        <button class="ghost" id="couponCheck">بررسی کد</button>
      </div>
      <div id="dueLine" class="muted"></div>
      <div id="payButtons"></div>
      <div id="cardBox" class="hide">
        <div id="cardAmount" class="muted"></div>
        <div class="muted">شماره کارت:</div>
        <code id="cardNumber"></code>
        <div class="muted" id="cardHolder"></div>
        <textarea id="receipt" rows="2" placeholder="🧾 رسید پرداخت را اینجا بنویسید"></textarea>
        <button id="cardPay">ثبت سفارش با رسید</button>
      </div>
    </div>
  </section>

  <section id="tab-wallet" class="hide">
    <div class="card">
      <div class="muted">موجودی کیف پول</div>
      <div class="big" id="balance"></div>
    </div>
    <div class="card">
      <div><b>➕ شارژ کیف پول</b></div>
      <input id="topupAmount" inputmode="numeric" placeholder="مبلغ به تومان">
      <div id="topupButtons"></div>
      <div id="topupCardBox" class="hide">
        <div class="muted">شماره کارت:</div>
        <code id="topupCardNumber"></code>
        <textarea id="topupReceipt" rows="2" placeholder="🧾 رسید پرداخت را اینجا بنویسید"></textarea>
        <button id="topupCardPay">ثبت شارژ با رسید</button>
      </div>
    </div>
    <div class="card">
      <div><b>🎁 کد هدیه</b></div>
      <input id="giftCode" placeholder="کد هدیه">
      <button id="giftRedeem">اعمال کد هدیه</button>
    </div>
    <div class="card">
      <div><b>👥 زیرمجموعه‌گیری</b></div>
      <div class="muted" id="referralInfo"></div>
      <code id="referralLink"></code>
      <button class="ghost" id="copyReferral">📋 کپی لینک دعوت</button>
    </div>
    <div class="card"><div><b>تراکنش‌ها</b></div><div id="txns" class="muted"></div></div>
  </section>

  <section id="tab-subs" class="hide">
    <div id="subs"></div>
    <div class="card"><div><b>سفارش‌ها</b></div><div id="orders" class="muted"></div></div>
  </section>

  <section id="tab-tickets" class="hide">
    <div class="card">
      <div><b>🎫 تیکت جدید</b></div>
      <textarea id="ticketText" rows="3" placeholder="مشکل یا سؤال‌تان را بنویسید"></textarea>
      <button id="ticketCreate">ارسال تیکت</button>
    </div>
    <div id="tickets"></div>
  </section>
</main>

<nav class="tabs" id="tabs">
  <button data-tab="buy" class="on">🛒 خرید</button>
  <button data-tab="wallet">👛 کیف پول</button>
  <button data-tab="subs">📦 اشتراک‌ها</button>
  <button data-tab="tickets">🎫 تیکت</button>
</nav>

<script>
const tg = window.Telegram && window.Telegram.WebApp;
if (tg) { tg.ready(); tg.expand(); }
const initData = tg ? tg.initData : "";
let S = null, selectedPlan = null, renewClient = "";
let currentDue = null, cardMethod = "card";

const $ = id => document.getElementById(id);
const esc = v => String(v == null ? "" : v).replace(/[&<>"']/g, c =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt = n => (n||0).toLocaleString("fa-IR") + " تومان";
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
function msg(t, ok){ const m=$("msg"); m.textContent=t||""; m.style.color=ok?"var(--ok)":"var(--bad)";
  if (t) m.scrollIntoView({behavior:"smooth", block:"center"}); }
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
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    let done = false;
    try { done = document.execCommand("copy"); } catch(e2) {}
    ta.remove();
    if (done) msg(okMsg, true);
    else msg("کپی خودکار ممکن نشد؛ متن را دستی انتخاب و کپی کنید.");
  }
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
  const btns = document.querySelectorAll("button");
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
    document.querySelectorAll("button").forEach(b=>{ b.disabled = false; });
  }
}

function selectedDue(){
  if (currentDue !== null) return currentDue;
  const p = (S.plans||[]).find(p=>p.id===selectedPlan);
  return p ? p.price : null;
}

function payButtonsHTML(prefix){
  let h = "";
  if (prefix === "panel"){
    const P = S.panel||{}, amount = panelDue();
    const split = !P.has_panel && S.wallet_enabled && amount !== null &&
      S.balance > 0 && S.balance < amount;
    if (S.wallet_enabled && amount !== null && S.balance >= amount)
      h += '<button data-pay="panel:wallet">👛 پرداخت با کیف پول ('+fmt(S.balance)+')</button>';
    if (split)
      h += '<div class="muted">👛 پرداخت ترکیبی: سهم کیف پول '+fmt(S.balance)+
        ' · باقی‌مانده '+fmt(amount - S.balance)+'</div>';
    (S.online||[]).forEach(g=>{
      if (split) h += '<button data-pay="panel:wallet_online:'+esc(g.id)+'">👛+🌐 کیف پول + '+esc(g.label)+
        ' (باقی‌مانده '+fmt(amount - S.balance)+')</button>';
      h += '<button data-pay="panel:online:'+esc(g.id)+'">🌐 '+esc(g.label)+'</button>';
    });
    if (S.card_number){
      if (split) h += '<button data-pay="panel:wallet_card">👛+💳 کیف پول + کارت‌به‌کارت (باقی‌مانده '+
        fmt(amount - S.balance)+')</button>';
      h += '<button class="ghost" data-pay="panel:card">💳 کارت‌به‌کارت</button>';
    }
    return h;
  }
  if (prefix === "topup"){
    // A wallet top-up is never paid from the wallet, split or not.
    (S.online||[]).forEach(g=>{ h += '<button data-pay="topup:online:'+esc(g.id)+'">🌐 '+esc(g.label)+'</button>'; });
    if (S.card_number) h += '<button class="ghost" data-pay="topup:card">💳 کارت‌به‌کارت</button>';
    return h;
  }
  const due = selectedDue();
  const couponUnchecked = $("coupon").value.trim() && currentDue === null;
  const split = S.wallet_enabled && due !== null && S.balance > 0 && S.balance < due && !couponUnchecked;
  if (S.wallet_enabled && (due === null || S.balance >= due))
    h += '<button data-pay="buy:wallet">👛 پرداخت با کیف پول ('+fmt(S.balance)+')</button>';
  if (split)
    h += '<div class="muted">👛 پرداخت ترکیبی: سهم کیف پول '+fmt(S.balance)+
      ' · باقی‌مانده '+fmt(due - S.balance)+'</div>';
  (S.online||[]).forEach(g=>{
    if (split) h += '<button data-pay="buy:wallet_online:'+esc(g.id)+'">👛+🌐 کیف پول + '+esc(g.label)+
      ' (باقی‌مانده '+fmt(due - S.balance)+')</button>';
    h += '<button data-pay="buy:online:'+esc(g.id)+'">🌐 '+esc(g.label)+'</button>';
  });
  if (S.card_number){
    if (split) h += '<button data-pay="buy:wallet_card">👛+💳 کیف پول + کارت‌به‌کارت (باقی‌مانده '+
      fmt(due - S.balance)+')</button>';
    h += '<button class="ghost" data-pay="buy:card">💳 کارت‌به‌کارت</button>';
  }
  return h;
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

function render(){
  if (!S) return;
  $("brand").textContent = S.brand || "فروشگاه";
  if (S.accent) document.documentElement.style.setProperty("--accent", S.accent);
  if (S.logo) { const lg = $("logo"); lg.src = S.logo; lg.style.display = "block"; }
  if (S.trust && S.trust.enabled && S.trust.link && /^https:\/\//.test(S.trust.link)) {
    $("trustBox").classList.remove("hide");
    $("trustBtn").textContent = S.trust.title || "✅ کانال اعتماد";
    $("trustBtn").onclick = () => { location.href = S.trust.link; };
  } else {
    $("trustBox").classList.add("hide");
  }
  $("balanceLine").textContent = "موجودی کیف پول: " + fmt(S.balance);
  $("balance").textContent = fmt(S.balance);
  const rules = !S.rules_accepted;
  $("rulesBox").classList.toggle("hide", !rules);
  $("app").classList.toggle("hide", rules);
  if (rules){ $("rulesText").textContent = (S.rules_fa||"").replace(/<[^>]+>/g,""); return; }

  $("plans").innerHTML = (S.plans||[]).map(p =>
    '<div class="card plan'+(selectedPlan===p.id?" sel":"")+'" data-plan="'+esc(p.id)+'">' +
    "<div><b>"+esc(p.label)+"</b><div class='muted'>"+(p.days?esc(p.days)+" روز":"مادام‌العمر")+" · "+
    (p.traffic_gb?esc(p.traffic_gb)+" گیگ":"نامحدود")+"</div></div><b>"+fmt(p.price)+"</b></div>").join("")
    || '<div class="card muted">پلنی برای فروش فعال نیست.</div>';
  document.querySelectorAll("[data-plan]").forEach(el=>el.onclick=()=>{
    selectedPlan = el.dataset.plan; renewClient=""; currentDue=null; $("dueLine").textContent=""; render();
  });
  const dnsOff = S.dns_enabled === false;
  $("plans").classList.toggle("hide", dnsOff);
  $("dnsCard").classList.toggle("hide", dnsOff);
  renderPanel();
  $("payButtons").innerHTML = payButtonsHTML("buy");
  $("topupButtons").innerHTML = payButtonsHTML("topup");
  bindPay();
  $("cardNumber").textContent = S.card_number||"";
  $("topupCardNumber").textContent = S.card_number||"";
  $("cardHolder").textContent = S.card_holder ? "به نام: "+S.card_holder : "";
  const ref = S.referral||{};
  $("referralInfo").textContent = (ref.percent? "پورسانت هر خرید زیرمجموعه: "+ref.percent+"٪ · ":"") +
    "زیرمجموعه: "+(ref.invited||0)+" · پورسانت گرفته‌شده: "+fmt(ref.earned);
  $("referralLink").textContent = ref.link||"";
  $("txns").innerHTML = (S.txns||[]).map(t=>
    "<div>"+esc(t.label)+": "+(t.delta>=0?"+":"−")+fmt(Math.abs(t.delta))+"</div>").join("") || "تراکنشی نیست.";
  $("subs").innerHTML = (S.subs||[]).map(s=>{
    const exp = s.expires_at ? new Date(s.expires_at*1000).toLocaleDateString("fa-IR",{timeZone:"Asia/Tehran"}) : "—";
    return '<div class="card"><b>'+esc(s.name||"اشتراک")+'</b><div class="muted">انقضا: '+esc(exp)+" · مصرف: "+
      s.used_gb.toFixed(2)+" / "+esc(s.limit_gb||"∞")+" گیگ</div>"+
      (s.link? "<code>"+esc(s.link)+"</code>"+
        '<button class="ghost" data-copy-link="'+esc(s.link)+'">📋 کپی لینک اشتراک</button>':"")+
      '<button class="ghost" data-renew="'+esc(s.client_id)+'">♻️ تمدید</button></div>';
  }).join("") || '<div class="card muted">اشتراکی ندارید.</div>';
  document.querySelectorAll("[data-copy-link]").forEach(el=>el.onclick=()=>{
    copyText(el.dataset.copyLink, "لینک اشتراک کپی شد.");
  });
  document.querySelectorAll("[data-renew]").forEach(el=>el.onclick=()=>{
    renewClient = el.dataset.renew; switchTab("buy");
    msg("پلن تمدید را انتخاب و پرداخت کنید.", true);
  });
  $("orders").innerHTML = (S.orders||[]).map(o=>
    "<div>"+esc(o.code)+" · "+fmt(o.price)+" · "+esc(orderStatusFa[o.status]||o.status)+
    (o.wallet_used && o.wallet_used < o.price ?
      " · سهم کیف پول "+fmt(o.wallet_used)+" · باقی‌مانده "+fmt(o.external_due) : "")+
    "</div>").join("") || "سفارشی نیست.";
  $("tickets").innerHTML = (S.tickets||[]).map(t=>
    '<div class="card"><b>تیکت #'+esc(t.id)+"</b> <span class='muted'>"+esc(ticketStatusFa[t.status]||t.status)+"</span>"+
    t.messages.map(m=>"<div><b>"+(m.from==="admin"?"پشتیبانی":"شما")+":</b> "+esc(m.text)+"</div>").join("")+
    (t.status!=="closed" ? '<div class="row"><input id="reply-'+esc(t.id)+'" placeholder="پاسخ"><button data-reply="'+esc(t.id)+'">ارسال</button></div>' : "")+
    "</div>").join("");
  document.querySelectorAll("[data-reply]").forEach(el=>el.onclick=async()=>{
    const id = el.dataset.reply, text = $("reply-"+id).value.trim();
    if (!text) return;
    const r = await api("ticket_reply", {ticket_id:+id, text:text});
    if (r.ok){ S=r.state; render(); msg("پاسخ ارسال شد.", true);} else msg(r.message||"خطا");
  });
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

async function doPay(scope, method, gw, receipt){
  msg("");
  let r;
  if (scope==="buy"){
    if (!selectedPlan){ msg("اول یک پلن انتخاب کنید."); return; }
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
    renewClient = "";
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
  renewClient = "";
  render();
  let done = r.message || "✅ انجام شد. جزئیات در ربات ارسال شد.";
  if (r.wallet_used && r.wallet_used < r.price)
    done += "\nسهم کیف پول "+fmt(r.wallet_used)+" کم شد · باقی‌مانده "+fmt(r.external_due);
  msg(done, true);
}

function switchTab(name){
  ["buy","wallet","subs","tickets"].forEach(t=>$("tab-"+t).classList.toggle("hide", t!==name));
  document.querySelectorAll("#tabs button").forEach(b=>b.classList.toggle("on", b.dataset.tab===name));
}
document.querySelectorAll("#tabs button").forEach(b=>b.onclick=()=>switchTab(b.dataset.tab));

$("acceptRules").onclick = async()=>{
  const r = await api("accept_rules");
  if (r.ok){ S=r.state; render(); msg("قوانین پذیرفته شد.", true); }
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
$("topupAmount").addEventListener("input", ()=>{ $("topupCardBox").classList.add("hide"); });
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
  if (r.ok){ S=r.state; $("ticketText").value=""; render(); msg("🎫 تیکت #"+r.ticket_id+" ثبت شد.", true); }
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
