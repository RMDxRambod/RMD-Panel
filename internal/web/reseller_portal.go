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
		_, _ = w.Write([]byte(resellerPortalPage))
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

// resellerPortalPage is the whole buyer panel: sign in, wallet
// balance, server status (online/offline only), own users with
// subscription link + registration secret next to each other,
// create user, regenerate a user's secret. Self-contained: no
// external asset, no master brand, no admin path anywhere.
const resellerPortalPage = `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title>ورود به پنل</title>
<style>
body{background:#0a0a0c;color:#f2f2f5;font-family:system-ui,Tahoma,sans-serif;margin:0;padding:20px}
.wrap{max-width:640px;margin:0 auto}
.card{background:#15151a;border:1px solid #26262e;border-radius:14px;padding:18px;margin-bottom:14px}
h1{font-size:1.2rem;margin:0 0 14px} h2{font-size:1rem;margin:0 0 10px}
label{display:block;font-size:.85rem;color:#a7a7b3;margin:10px 0 4px}
input{width:100%;box-sizing:border-box;background:#0f0f13;color:#f2f2f5;border:1px solid #33333d;border-radius:10px;padding:11px}
button{background:#f2f2f5;color:#0a0a0c;border:0;border-radius:10px;padding:11px 18px;font-weight:700;cursor:pointer;margin-top:14px}
button.ghost{background:#22222a;color:#f2f2f5;padding:7px 12px;margin:6px 0 0 6px;font-weight:600}
code{display:block;direction:ltr;text-align:left;background:#0f0f13;border:1px solid #26262e;border-radius:8px;padding:8px;word-break:break-all;margin:4px 0}
.err{color:#ff8a8a;min-height:1.2em} .muted{color:#a7a7b3;font-size:.88rem}
.hide{display:none}
</style>
</head>
<body>
<div class="wrap">
  <div class="card" id="loginCard">
    <h1>ورود به پنل</h1>
    <label for="u">نام کاربری</label><input id="u" dir="ltr" autocomplete="username">
    <label for="pw">رمز عبور</label><input id="pw" type="password" dir="ltr" autocomplete="current-password">
    <div class="err" id="loginErr" role="alert"></div>
    <button id="loginBtn" type="button">ورود</button>
  </div>
  <div id="panel" class="hide">
    <div class="card">
      <h1 id="who">پنل شما</h1>
      <div class="muted" id="walletLine"></div>
      <div class="muted" id="serverLine"></div>
      <button class="ghost" id="refreshBtn" type="button">به‌روزرسانی</button>
      <button class="ghost" id="logoutBtn" type="button">خروج</button>
    </div>
    <div class="card">
      <h2>ساخت کاربر جدید</h2>
      <label for="cname">نام کاربر</label><input id="cname">
      <label for="cdays">مدت (روز)</label><input id="cdays" type="number" min="1" value="30">
      <label for="cgb">حجم (گیگ؛ ۰ یعنی نامحدود)</label><input id="cgb" type="number" min="0" value="0">
      <div class="err" id="createErr" role="alert"></div>
      <button id="createBtn" type="button">ساخت کاربر</button>
      <div id="created"></div>
    </div>
    <div class="card"><h2>کاربران شما</h2><div id="clients"></div></div>
  </div>
</div>
<script>
var token = localStorage.getItem('reseller_token') || '';
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function api(path, opts){
  opts = opts || {}; opts.headers = {'Content-Type':'application/json'};
  if (token) opts.headers['Authorization'] = 'Bearer ' + token;
  return fetch('/reseller/api/' + path, opts).then(function(r){
    return r.json().catch(function(){return {};}).then(function(d){ return {ok:r.ok, status:r.status, data:d}; });
  });
}
function card(c){
  var link = location.origin + '/sub/' + (c.token || '');
  return '<div class="card"><b>' + esc(c.name || '') + '</b>' +
    '<div class="muted">لینک اشتراک:</div><code>' + esc(link) + '</code>' +
    '<button class="ghost" data-copy="' + esc(link) + '">کپی لینک</button>' +
    '<div class="muted">🔑 رمز ثبت آی‌پی (داخل لینک واردش کنید):</div><code>' + esc(c.register_secret || '') + '</code>' +
    '<button class="ghost" data-copy="' + esc(c.register_secret || '') + '">کپی رمز ثبت</button>' +
    '<button class="ghost" data-regen="' + esc(c.id || '') + '">رمز ثبت تازه</button></div>';
}
function bindCopy(root){
  root.querySelectorAll('[data-copy]').forEach(function(b){ b.onclick = function(){
    if (navigator.clipboard) navigator.clipboard.writeText(b.getAttribute('data-copy'));
    b.textContent = 'کپی شد';
  };});
  root.querySelectorAll('[data-regen]').forEach(function(b){ b.onclick = function(){
    if (!confirm('رمز ثبت تازه ساخته شود؟ رمز قبلی از کار می‌افتد.')) return;
    api('clients/' + encodeURIComponent(b.getAttribute('data-regen')) + '/regenerate-register-secret', {method:'POST', body:'{}'})
      .then(function(r){ if (r.ok) load(); else alert('ساخت رمز تازه انجام نشد؛ دوباره تلاش کنید.'); });
  };});
}
function load(){
  api('me').then(function(r){
    if (!r.ok) { token=''; localStorage.removeItem('reseller_token'); showLogin(); return; }
    document.getElementById('loginCard').classList.add('hide');
    document.getElementById('panel').classList.remove('hide');
    var res = r.data.reseller || {};
    document.getElementById('who').textContent = 'پنل شما' + (res.username ? ' — ' + res.username : '');
    var nodes = r.data.nodes || [];
    var online = nodes.some(function(n){ return n && n.online === true; });
    document.getElementById('serverLine').textContent = 'سرورها: ' + (online || !nodes.length ? 'آنلاین' : 'آفلاین');
  });
  api('wallet').then(function(r){
    if (r.ok && r.data && typeof r.data.balance_toman !== 'undefined')
      document.getElementById('walletLine').textContent = 'موجودی کیف پول: ' + r.data.balance_toman + ' تومان';
  });
  api('clients').then(function(r){
    var box = document.getElementById('clients');
    var list = (r.data && r.data.clients) || [];
    box.innerHTML = list.length ? list.map(card).join('') : '<div class="muted">هنوز کاربری ندارید.</div>';
    bindCopy(box);
  });
}
function showLogin(){
  document.getElementById('loginCard').classList.remove('hide');
  document.getElementById('panel').classList.add('hide');
}
document.getElementById('loginBtn').onclick = function(){
  var err = document.getElementById('loginErr'); err.textContent = '';
  api('login', {method:'POST', body: JSON.stringify({
    username: document.getElementById('u').value.trim(),
    password: document.getElementById('pw').value
  })}).then(function(r){
    if (!r.ok || !r.data.token) { err.textContent = 'نام کاربری یا رمز عبور اشتباه است.'; return; }
    token = r.data.token; localStorage.setItem('reseller_token', token); load();
  }).catch(function(){ err.textContent = 'ارتباط برقرار نشد؛ دوباره تلاش کنید.'; });
};
document.getElementById('createBtn').onclick = function(){
  var err = document.getElementById('createErr'); err.textContent = '';
  api('clients', {method:'POST', body: JSON.stringify({
    name: document.getElementById('cname').value.trim(),
    days: Number(document.getElementById('cdays').value) || 0,
    traffic_limit_gb: Number(document.getElementById('cgb').value) || 0
  })}).then(function(r){
    if (!r.ok) { err.textContent = (r.data && r.data.error) || 'ساخت کاربر انجام نشد.'; return; }
    var box = document.getElementById('created');
    box.innerHTML = '<div class="muted">کاربر ساخته شد؛ لینک و رمز ثبت را به خریدار بدهید:</div>' + card(r.data);
    bindCopy(box); load();
  }).catch(function(){ err.textContent = 'ارتباط برقرار نشد؛ دوباره تلاش کنید.'; });
};
document.getElementById('refreshBtn').onclick = load;
document.getElementById('logoutBtn').onclick = function(){
  token=''; localStorage.removeItem('reseller_token'); showLogin();
};
if (token) load();
</script>
</body>
</html>`
