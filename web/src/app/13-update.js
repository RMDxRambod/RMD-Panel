// Update notification and one-click self-update.
//
// The daemon checks GitHub releases on its own; this file only reads the cached
// result from /api/update/status, shows the banner, and asks the server to start
// the updater. The server runs scripts/update.sh (backup, health check, rollback),
// restarts the service and wipes sessions, so after "Update now" the panel waits
// for the daemon to go away and come back, then reloads to the login page.

let updateTimer = null;
let updateBusy = false;
let latestUpdateStatus = null;

async function fetchUpdateStatus(force) {
  try {
    const res = await fetch(api('/api/update/status'), {
      method: force ? 'POST' : 'GET',
      headers: { 'Authorization': `Bearer ${authToken}` }
    });
    if (!res.ok) return null;
    return await res.json();
  } catch (e) {
    return null;
  }
}

function renderUpdateBanner(st) {
  const banner = document.getElementById('update-banner');
  if (!banner) return;
  latestUpdateStatus = st;
  let dismissed = false;
  try { dismissed = !!st && sessionStorage.getItem('wpdns_update_dismissed') === st.latest; } catch (e) { /* storage blocked */ }
  const show = !!st && st.available && !dismissed;
  banner.classList.toggle('hidden', !show);
  if (!show) return;
  document.getElementById('update-versions').textContent = `${st.current} → ${st.latest}`;
  const link = document.getElementById('update-notes-link');
  if (link) {
    link.classList.toggle('hidden', !st.url);
    if (st.url) link.href = st.url;
  }
  const btn = document.getElementById('update-now-btn');
  if (btn) {
    btn.disabled = updateBusy || st.in_progress;
    // An install that cannot update itself (Docker, non-standard path) still gets
    // the notification; the button explains why instead of silently doing nothing.
    btn.title = st.can_apply ? '' : (st.blocked_reason || '');
  }
}

async function refreshUpdateStatus(force) {
  const st = await fetchUpdateStatus(force);
  if (st) renderUpdateBanner(st);
  return st;
}

function initUpdateCheck() {
  if (updateTimer) clearInterval(updateTimer);
  refreshUpdateStatus(false);
  // The server re-checks GitHub every 6 hours; this only re-reads its answer.
  updateTimer = setInterval(() => { if (!updateBusy) refreshUpdateStatus(false); }, 10 * 60 * 1000);
}

async function startUpdate() {
  const st = latestUpdateStatus;
  if (!st || !st.available || updateBusy) return;
  if (!st.can_apply) {
    showToast(st.blocked_reason || 'This install cannot update itself', 'error');
    return;
  }
  const password = await promptForValue({
    title: 'Update RMD PANEL',
    label: 'Current password',
    message: 'The service restarts and the panel is unavailable for about a minute. A backup is taken first and restored automatically if the update fails. Enter your current password to continue.',
    confirmText: 'UPDATE',
    mask: true
  });
  if (!password) return;
  let code = '';
  if (currentConfig?.auth?.totp_enabled) {
    code = await promptForValue({
      title: 'Two-factor code',
      label: 'Two-factor code',
      confirmText: 'UPDATE',
      inputMode: 'numeric',
      maxlength: 6
    });
    if (!code) return;
  }

  setUpdateBusy(true, 'Starting update…');
  try {
    const res = await fetch(api('/api/update/apply'), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${authToken}` },
      body: JSON.stringify({ version: st.latest, current_password: password, code })
    });
    if (!res.ok) {
      setUpdateBusy(false);
      showToast(await errorMessage(res, 'Update could not be started'), 'error');
      return;
    }
  } catch (e) {
    setUpdateBusy(false);
    showToast('Network error starting the update', 'error');
    return;
  }
  setUpdateBusy(true, 'Updating — the panel will reload when it is back');
  waitForUpdateRestart();
}

function setUpdateBusy(busy, text) {
  updateBusy = busy;
  const title = document.getElementById('update-banner-title');
  if (title) title.textContent = busy ? text : 'Update available';
  const now = document.getElementById('update-now-btn');
  const later = document.getElementById('update-later-btn');
  if (now) now.disabled = busy;
  if (later) later.disabled = busy;
}

// Poll until the daemon has gone down and come back. After a restart every session
// is gone, so the first answer is a 401 (or a 200 if the poll raced the restart);
// either way the page must reload to reach the login screen on the new version.
function waitForUpdateRestart() {
  const started = Date.now();
  let sawDown = false;
  const tick = async () => {
    let up = false;
    try {
      const res = await fetch(api('/api/update/status'), { headers: { 'Authorization': `Bearer ${authToken}` } });
      up = res.status > 0;
    } catch (e) {
      sawDown = true;
    }
    if (up && sawDown) {
      location.reload();
      return;
    }
    const elapsed = Date.now() - started;
    // Never went down: the updater failed before touching the service.
    if (!sawDown && elapsed > 120000) {
      setUpdateBusy(false);
      refreshUpdateStatus(false);
      showToast('The update did not start. Check: journalctl -u whiteprivatedns-update', 'error');
      return;
    }
    if (elapsed > 600000) {
      setUpdateBusy(false);
      showToast('The update is taking longer than expected. Check: journalctl -u whiteprivatedns-update', 'error');
      return;
    }
    setTimeout(tick, 3000);
  };
  setTimeout(tick, 3000);
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('update-now-btn')?.addEventListener('click', startUpdate);
  document.getElementById('update-later-btn')?.addEventListener('click', () => {
    try { sessionStorage.setItem('wpdns_update_dismissed', latestUpdateStatus?.latest || ''); } catch (e) { /* storage blocked */ }
    renderUpdateBanner(latestUpdateStatus);
  });
});

function initPanelExtras() {
  loadBotSettings();
  loadSubscriptionLogo();
}

function panelT(s) {
  return (window.HyperI18N && window.HyperI18N.t) ? window.HyperI18N.t(s) : s;
}
function formatPanelDate(value) {
  const d = new Date(typeof value === 'number' ? value * 1000 : value);
  if (Number.isNaN(d.getTime())) return String(value || '');
  return d.toLocaleString();
}

// =======================================================
// SUBSCRIPTION BRAND LOGO + SALES BOT SETTINGS
// =======================================================
async function brandBotRequest(path, options) {
  const res = await fetch(api(path), {
    method: (options && options.method) || 'GET',
    headers: { 'Authorization': `Bearer ${authToken}`, ...(options && options.json ? { 'Content-Type': 'application/json' } : {}) },
    body: options ? options.body : undefined
  });
  let data = null;
  try { data = await res.clone().json(); } catch (e) { /* not JSON */ }
  if (!res.ok) return { ok: false, error: (data && data.error) || await errorMessage(res, 'Request failed'), data };
  return { ok: true, data };
}

async function loadSubscriptionLogo() {
  const img = document.getElementById('sub-logo-preview');
  const fallback = document.getElementById('sub-logo-fallback');
  if (!img) return;
  try {
    const res = await fetch(api('/api/settings/subscription/logo'), { headers: { 'Authorization': `Bearer ${authToken}` } });
    if (!res.ok) throw new Error('no logo');
    const blob = await res.blob();
    if (img.dataset.objectUrl) URL.revokeObjectURL(img.dataset.objectUrl);
    img.dataset.objectUrl = URL.createObjectURL(blob);
    img.src = img.dataset.objectUrl;
    img.classList.remove('hidden');
    if (fallback) fallback.style.display = 'none';
  } catch (e) {
    img.classList.add('hidden');
    if (fallback) fallback.style.display = 'flex';
  }
}

async function uploadSubscriptionLogo() {
  const input = document.getElementById('sub-logo-input');
  const status = document.getElementById('sub-logo-status');
  const file = input && input.files && input.files[0];
  if (!file) { if (status) status.textContent = panelT('Choose a PNG, JPG or WebP logo first.'); return; }
  if (file.size > 512 * 1024) { if (status) status.textContent = panelT('Logo is too large (max 512 KiB).'); return; }
  const form = new FormData();
  form.append('logo', file);
  const result = await brandBotRequest('/api/settings/subscription/logo', { method: 'POST', body: form });
  if (status) status.textContent = result.ok ? panelT('Logo saved.') : result.error;
  if (result.ok) { if (input) input.value = ''; loadSubscriptionLogo(); }
}

async function deleteSubscriptionLogo() {
  const status = document.getElementById('sub-logo-status');
  const result = await brandBotRequest('/api/settings/subscription/logo', { method: 'DELETE' });
  if (status) status.textContent = result.ok ? panelT('Logo removed.') : result.error;
  if (result.ok) loadSubscriptionLogo();
}

function renderBotSettings(st) {
  if (!st) return;
  const enabled = document.getElementById('bot-enabled-input');
  if (enabled) enabled.checked = !!st.enabled;
  const token = document.getElementById('bot-token-input');
  if (token) {
    token.value = '';
    token.placeholder = st.has_token
      ? `${st.token_masked || '••••••••'} — ${panelT('leave empty to keep saved token')}`
      : panelT('Telegram bot token');
  }
  const managerState = document.getElementById('bot-manager-state');
  if (managerState) managerState.textContent = st.manager_connected
    ? `وصل است${st.manager_username ? `: ${st.manager_username}` : ''} — تأیید سفارش، هشدار، یادآوری و بکاپ به همین حساب می‌رود.`
    : 'هنوز وصل نیست؛ با دکمهٔ اتصال و کد یک‌بارمصرف وصل کنید، آیدی عددی لازم نیست.';
  const channel = document.getElementById('bot-channel-id-input');
  if (channel) channel.value = st.channel_id || '';
  const status = document.getElementById('bot-status');
  if (status) {
    const parts = [];
    if (st.bot_username) parts.push(`@${st.bot_username}`);
    if (st.last_test_at) parts.push(`${panelT('Last test')}: ${formatPanelDate(st.last_test_at)} — ${st.last_test_ok ? 'OK' : (st.last_error || 'failed')}`);
    else if (st.has_token) parts.push(panelT('Token saved, not tested yet.'));
    status.textContent = parts.join(' · ');
  }
  const guide = document.getElementById('bot-api-guide');
  if (guide && st.api_guide_fa) guide.textContent = st.api_guide_fa;
}

async function loadBotSettings() {
  const result = await brandBotRequest('/api/settings/bot');
  if (result.ok) renderBotSettings(result.data);
}

async function saveBotSettings(clearToken) {
  const body = {
    enabled: !!document.getElementById('bot-enabled-input')?.checked,
    token: document.getElementById('bot-token-input')?.value.trim() || '',
    channel_id: document.getElementById('bot-channel-id-input')?.value.trim() || '',
    clear_token: !!clearToken
  };
  if (clearToken) body.enabled = false;
  const result = await brandBotRequest('/api/settings/bot', { method: 'POST', json: true, body: JSON.stringify(body) });
  if (!result.ok) { showToast(result.error, 'error'); return; }
  renderBotSettings(result.data);
  showToast('Bot settings saved', 'success');
}

async function testBotConnection() {
  const result = await brandBotRequest('/api/settings/bot/test', { method: 'POST', json: true, body: '{}' });
  if (!result.ok) { showToast(result.error, 'error'); loadBotSettings(); return; }
  const bot = result.data && result.data.bot ? result.data.bot : result.data;
  renderBotSettings(bot);
  showToast(bot && bot.bot_username ? `@${bot.bot_username}` : 'Bot connected', 'success');
}

document.addEventListener('DOMContentLoaded', () => {
  // Brand logo fallback: if the SVG asset is missing from the build, the
  // R mark stands in (no inline handlers — CSP forbids them).
  document.querySelectorAll('img[src="/brand/rmd-panel.svg"]').forEach((img) => {
    img.addEventListener('error', () => img.replaceWith(document.createTextNode('R')));
    if (img.complete && img.naturalWidth === 0) img.replaceWith(document.createTextNode('R'));
  });
  document.getElementById('sub-logo-upload-btn')?.addEventListener('click', uploadSubscriptionLogo);
  document.getElementById('sub-logo-delete-btn')?.addEventListener('click', deleteSubscriptionLogo);
  document.getElementById('bot-save-btn')?.addEventListener('click', () => saveBotSettings(false));
  document.getElementById('bot-clear-token-btn')?.addEventListener('click', () => saveBotSettings(true));
  document.getElementById('bot-test-btn')?.addEventListener('click', testBotConnection);
  document.getElementById('bot-connect-manager-btn')?.addEventListener('click', async () => {
    const result = await brandBotRequest('/api/settings/bot/connect-code', { method: 'POST', json: true, body: '{}' });
    const box = document.getElementById('bot-connect-code');
    if (!result.ok) { showToast(result.error, 'error'); return; }
    if (box) box.textContent = result.data.command || '';
    showToast('ربات را باز کنید، /start بزنید و کد را بفرستید', 'success');
  });
});


// =======================================================
// PANEL BRANDING, STAFF, BACKUP, UPDATE MODE
// =======================================================
let panelBrand = null;
function applyPanelBrand(b) {
  if (!b) return;
  panelBrand = b;
  if (b.neon_color) {
    document.documentElement.style.setProperty('--neon', b.neon_color);
    document.documentElement.style.setProperty('--accent-cyan', b.neon_color);
  }
  const slogan = document.getElementById('panel-slogan');
  if (slogan) slogan.textContent = b.slogan || '';
  // Profile selects offer gaming only.
  const allowed = ['gaming'];
  ['client-profile-input', 'edit-client-profile'].forEach((id) => {
    const sel = document.getElementById(id);
    if (!sel || !allowed.length) return;
    Array.prototype.forEach.call(sel.options, (o) => { o.disabled = !allowed.includes(o.value); });
    if (!allowed.includes(sel.value)) sel.value = allowed[0];
  });
}
async function loadPanelBrand() {
  try {
    const res = await fetch('/brand/panel.json');
    if (res.ok) applyPanelBrand(await res.json());
  } catch (e) { /* branding is cosmetic; defaults stay */ }
}

function panelCardHTML() {
  return `
  <div class="glass-panel p-5 sm:p-6 space-y-4" data-panel-settings-card="1">
    <h3 class="text-sm font-bold text-white font-heading">Panel &amp; bots</h3>
    <div class="flex flex-wrap gap-2">
      <label class="text-[11px] text-slate-400">Neon colour<br>
        <input type="color" id="panel-neon" value="#22d3ee" style="width:64px;height:36px" class="bg-slate-950 border border-slate-700 rounded-lg"></label>
      <input type="text" id="panel-slogan-input" maxlength="120" placeholder="Slogan under RMD PANEL"
        style="min-width:200px" class="flex-1 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
      <select id="panel-language" class="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
        <option value="en">English</option><option value="fa">فارسی</option>
      </select>
      <button type="button" id="panel-brand-save" class="px-4 py-2 bg-cyan-500 text-slate-950 font-bold rounded-lg text-xs">Save branding</button>
    </div>
    <div>
      <div class="text-xs font-bold text-white mb-2">Staff accounts</div>
      <div id="panel-admins-list" class="text-xs text-slate-300 space-y-1"></div>
      <div class="flex flex-wrap gap-2" style="margin-top:8px">
        <input id="panel-admin-user" placeholder="Username" class="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
        <input id="panel-admin-pass" type="password" placeholder="Password" class="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
        <select id="panel-admin-role" class="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
          <option value="admin">admin</option><option value="operator" selected>operator</option><option value="viewer">viewer</option>
        </select>
        <button type="button" id="panel-admin-add" class="px-4 py-2 bg-cyan-500 text-slate-950 font-bold rounded-lg text-xs">Add</button>
      </div>
    </div>
    <div>
      <div class="text-xs font-bold text-white mb-2">Encrypted backup</div>
      <div class="flex flex-wrap gap-2">
        <input id="panel-backup-pass" type="password" placeholder="Backup passphrase (min 10 chars)"
          class="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
        <button type="button" id="panel-backup-export" class="px-4 py-2 bg-slate-800 text-slate-200 font-bold rounded-lg text-xs border border-slate-700">Download backup</button>
        <input id="panel-restore-file" type="file" accept=".enc,.json" class="text-xs text-slate-400">
        <button type="button" id="panel-backup-send" class="px-4 py-2 bg-slate-800 text-slate-200 font-bold rounded-lg text-xs border border-slate-700">Send backup via bot</button>
      </div>
      <div id="panel-backup-bot-state" class="text-[11px] text-slate-400 mt-1"></div>
    </div>
    <div class="flex flex-wrap items-center gap-2">
      <label class="text-xs text-slate-300 flex items-center gap-2">
        <input type="checkbox" id="panel-auto-update" checked> Automatic updates (with rollback)
      </label>
      <button type="button" id="panel-rollback" class="px-4 py-2 bg-red-500/20 text-red-300 font-bold rounded-lg text-xs border border-red-500/40 hidden">Rollback to previous version</button>
    </div>
  </div>`;
}

async function panelRequest(path, method, body) {
  const res = await fetch(api(path), {
    method: method || 'GET',
    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${authToken}` },
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  if (!res.ok) throw new Error(await errorMessage(res, 'Request failed'));
  return res.json().catch(() => ({}));
}

async function loadPanelSettings() {
  const tab = document.getElementById('tab-rules');
  if (!tab || document.querySelector('[data-panel-settings-card]')) return;
  tab.insertAdjacentHTML('beforeend', panelCardHTML());
  const $ = (id) => document.getElementById(id);
  try {
    const b = await panelRequest('/api/settings/panel');
    applyPanelBrand(b);
    if (b.customer_neon_color || b.neon_color) $('panel-neon').value = b.customer_neon_color || b.neon_color;
    $('panel-slogan-input').value = b.slogan || '';
    $('panel-language').value = b.language === 'fa' ? 'fa' : 'en';
  } catch (e) { /* read-only or older backend */ }
  $('panel-brand-save').onclick = async () => {
    try {
      const b = await panelRequest('/api/settings/panel', 'POST', {
        neon_color: $('panel-neon').value,
        slogan: $('panel-slogan-input').value,
        language: $('panel-language').value
      });
      applyPanelBrand(b);
      showToast('Panel branding saved', 'success');
    } catch (e) { showToast(e.message, 'error'); }
  };
  const renderAdmins = async () => {
    try {
      const data = await panelRequest('/api/admins');
      $('panel-admins-list').innerHTML = (data.admins || []).map((a) =>
        `<div>${escapeHTML(a.username)} · ${escapeHTML(a.role)}${a.primary ? ' · primary' : ''} · ${a.enabled ? 'enabled' : 'disabled'}` +
        (a.primary ? '' : ` <button type="button" class="text-red-400" data-panel-admin-del="1" data-user="${escapeHTML(a.username)}">delete</button>`) +
        '</div>').join('');
      document.querySelectorAll('[data-panel-admin-del]').forEach((btn) => {
        btn.onclick = async () => {
          try { await panelRequest('/api/admins/' + encodeURIComponent(btn.dataset.user), 'DELETE'); renderAdmins(); }
          catch (e) { showToast(e.message, 'error'); }
        };
      });
    } catch (e) { $('panel-admins-list').textContent = ''; }
  };
  renderAdmins();
  $('panel-admin-add').onclick = async () => {
    try {
      await panelRequest('/api/admins', 'POST', {
        username: $('panel-admin-user').value.trim(),
        password: $('panel-admin-pass').value,
        role: $('panel-admin-role').value
      });
      $('panel-admin-pass').value = '';
      renderAdmins();
      showToast('Staff account saved', 'success');
    } catch (e) { showToast(e.message, 'error'); }
  };
  $('panel-backup-export').onclick = async () => {
    try {
      const res = await fetch(api('/api/settings/backup/export'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${authToken}` },
        body: JSON.stringify({ passphrase: $('panel-backup-pass').value })
      });
      if (!res.ok) throw new Error(await errorMessage(res, 'Backup failed'));
      const blob = await res.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'rmd-panel-backup.enc';
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e) { showToast(e.message, 'error'); }
  };
  $('panel-restore-file').onchange = async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const archive = JSON.parse(await file.text());
      const out = await panelRequest('/api/settings/backup/restore', 'POST', {
        passphrase: $('panel-backup-pass').value, archive
      });
      showToast(out.note || 'Backup restored', 'success');
    } catch (err) { showToast(err.message, 'error'); }
  };
  try {
    const bb = await panelRequest('/api/settings/backup-bot');
    $('panel-backup-bot-state').textContent =
      `Backup bot: ${bb.enabled ? 'scheduled' : 'manual'} · ${bb.has_token ? bb.token_masked : 'no token'} · every ${bb.interval_hours}h` +
      (bb.last_error ? ` · ${bb.last_error}` : '');
  } catch (e) { /* ignore */ }
  $('panel-backup-send').onclick = async () => {
    try {
      await panelRequest('/api/settings/backup-bot/send', 'POST', {});
      showToast('Encrypted backup sent', 'success');
    } catch (e) { showToast(e.message, 'error'); }
  };
  try {
    const us = await panelRequest('/api/update/settings');
    $('panel-auto-update').checked = us.auto_update !== false;
    if (us.rollback_available) $('panel-rollback').classList.remove('hidden');
  } catch (e) { /* ignore */ }
  $('panel-auto-update').onchange = async (e) => {
    try { await panelRequest('/api/update/settings', 'POST', { auto_update: e.target.checked }); }
    catch (err) { showToast(err.message, 'error'); }
  };
  $('panel-rollback').onclick = async () => {
    // In-app masked prompt, never the native one: browsers can suppress
    // it (returning null without asking) and it would show the password
    // in clear text (see 12-final.js).
    const password = await promptForValue({
      title: 'Roll back RMD PANEL',
      label: 'Current password',
      message: 'The panel rolls back to the previous version and restarts. Enter your current password to continue.',
      confirmText: 'ROLL BACK',
      mask: true
    });
    if (!password) return;
    try {
      await panelRequest('/api/update/rollback', 'POST', { current_password: password });
      showToast('Rollback started', 'success');
    } catch (e) { showToast(e.message, 'error'); }
  };
}

document.addEventListener('DOMContentLoaded', () => {
  loadPanelBrand();
  loadPanelSettings();
});

// =======================================================
// MASTER: NODES + RESELLERS (classic equivalent of React pages)
// =======================================================
async function masterJSON(path, options = {}) {
  const res = await fetch(api(path), {
    ...options,
    headers: { 'Authorization': `Bearer ${authToken}`, 'Content-Type': 'application/json', ...(options.headers || {}) }
  });
  if (res.status === 401) { showLoginModal(); throw new Error('unauthorized'); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'request failed');
  return data;
}

async function loadGateways() {
  const box = document.getElementById('gateways-list');
  if (!box || !authToken) return;
  try {
    const data = await masterJSON('/api/nodes/gateways');
    const rows = (data.gateways || []).map(g => {
      const status = g.approval_status === 'pending_approval' ? 'در انتظار تأیید'
        : !g.enabled ? 'غیرفعال' : g.online ? 'آنلاین' : 'آفلاین';
      const nodes = (g.nodes || []).map(n => `<span class="badge">${escapeHTML(n.name)}</span>`).join(' ');
      const approve = g.approval_status === 'pending_approval'
        ? `<button data-gw-action="approve" data-gw="${escapeHTML(g.id)}" class="px-2 py-1 bg-emerald-500 text-slate-950 rounded font-bold">تأیید</button>
           <button data-gw-action="reject" data-gw="${escapeHTML(g.id)}" class="px-2 py-1 bg-rose-500 text-white rounded font-bold">رد</button>` : '';
      return `<div class="flex flex-wrap items-center gap-2 border border-slate-800 rounded-lg p-3">
        <strong class="text-white">${escapeHTML(g.name)}</strong><span>${status}</span>
        <span dir="ltr">${escapeHTML(g.domain || g.server_ip || '')}</span>${nodes}
        <span class="ms-auto flex gap-1">${approve}
        <button data-gw-action="join-code" data-gw="${escapeHTML(g.id)}" class="px-2 py-1 bg-slate-700 text-white rounded">کد اتصال</button>
        <button data-gw-action="rotate-credential" data-gw="${escapeHTML(g.id)}" class="px-2 py-1 bg-slate-700 text-white rounded">چرخش کلید</button>
        <button data-gw-action="cache-flush" data-gw="${escapeHTML(g.id)}" class="px-2 py-1 bg-slate-700 text-white rounded">پاک‌کردن کش</button>
        <button data-gw-action="${escapeHTML(g.enabled ? 'disable' : 'enable')}" data-gw="${escapeHTML(g.id)}" class="px-2 py-1 bg-slate-700 text-white rounded">${g.enabled ? 'غیرفعال' : 'فعال'}</button>
        <button data-gw-delete="${escapeHTML(g.id)}" class="px-2 py-1 bg-rose-600 text-white rounded">حذف</button></span></div>`;
    });
    box.innerHTML = rows.length ? rows.join('') : 'هنوز سرور نودی نیست.';
    box.querySelectorAll('[data-gw-action]').forEach(btn => btn.addEventListener('click', async () => {
      try {
        const out = await masterJSON(`/api/nodes/gateways/${btn.dataset.gw}/action`, {
          method: 'POST', body: JSON.stringify({ action: btn.dataset.gwAction })
        });
        if (out.join_code) showJoinCode(out.join_code);
        loadGateways();
      } catch (e) { alert(e.message); }
    }));
    box.querySelectorAll('[data-gw-delete]').forEach(btn => btn.addEventListener('click', async () => {
      if (!confirm('حذف سرور نود و کاربرانش؟')) return;
      try { await masterJSON(`/api/nodes/gateways/${btn.dataset.gwDelete}`, { method: 'DELETE' }); loadGateways(); }
      catch (e) { alert(e.message); }
    }));
  } catch (e) {
    box.textContent = e.message;
  }
}

function showJoinCode(code) {
  const box = document.getElementById('gateway-join-code');
  if (!box) return;
  box.classList.remove('hidden');
  box.textContent = 'کد اتصال (فقط همین یک بار، ۳۰ دقیقه): ' + code;
}

async function loadResellers() {
  const box = document.getElementById('resellers-list');
  if (!box || !authToken) return;
  try {
    const data = await masterJSON('/api/resellers');
    const payg = data.payg || {};
    const setVal = (id, v) => { const el = document.getElementById(id); if (el && v !== undefined) el.value = v; };
    setVal('payg-fixed', payg.fixed_hourly); setVal('payg-user', payg.user_hourly);
    setVal('payg-min-charge', payg.min_charge); setVal('payg-min-balance', payg.panel_min_balance);
    setVal('payg-node-mode', payg.panel_default_node_mode || 'own');
    setVal('payg-sell-mode', payg.sell_mode || 'both');
    const rows = (data.resellers || []).map(r => {
      const w = r.wallet || {};
      const status = !r.enabled ? 'غیرفعال' : r.service_active ? 'فعال' : 'تعلیق';
      return `<div class="flex flex-wrap items-center gap-2 border border-slate-800 rounded-lg p-3">
        <strong class="text-white" dir="ltr">${escapeHTML(r.username)}</strong>
        <span>${escapeHTML(r.brand_name || r.name || '')}</span>
        <span>${r.node_mode === 'master' ? 'نودهای مستر' : 'نود خودش'}</span>
        <span>${escapeHTML(w.billing_mode || 'legacy')}</span>
        <span>موجودی پنل: ${escapeHTML(w.balance_toman || '0')} تومان</span>
        <span>کاربران: ${r.users || 0}</span><span>${status}</span>
        <span class="ms-auto flex gap-1">
        <button data-rs-credit="${escapeHTML(r.id)}" class="px-2 py-1 bg-emerald-500 text-slate-950 rounded font-bold">شارژ پنل</button>
        <button data-rs-delete="${escapeHTML(r.id)}" class="px-2 py-1 bg-rose-600 text-white rounded">حذف</button></span></div>`;
    });
    box.innerHTML = rows.length ? rows.join('') : 'هنوز نماینده‌ای نیست.';
    box.querySelectorAll('[data-rs-credit]').forEach(btn => btn.addEventListener('click', async () => {
      const amount = Number(prompt('مبلغ شارژ پنل (تومان):', '10000'));
      if (!amount || amount <= 0) return;
      try {
        await masterJSON(`/api/resellers/${btn.dataset.rsCredit}/wallet`, {
          method: 'POST',
          body: JSON.stringify({ action: 'credit', kind: 'admin', amount, order_id: 'classic-' + Date.now() })
        });
        loadResellers();
      } catch (e) { alert(e.message); }
    }));
    box.querySelectorAll('[data-rs-delete]').forEach(btn => btn.addEventListener('click', async () => {
      if (!confirm('حذف نماینده و کاربرانش؟')) return;
      try { await masterJSON(`/api/resellers/${btn.dataset.rsDelete}`, { method: 'DELETE' }); loadResellers(); }
      catch (e) { alert(e.message); }
    }));
  } catch (e) {
    box.textContent = e.message;
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const gwForm = document.getElementById('gateway-create-form');
  if (gwForm) gwForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const out = await masterJSON('/api/nodes/gateways', {
        method: 'POST',
        body: JSON.stringify({
          name: document.getElementById('gateway-name').value,
          domain: document.getElementById('gateway-domain').value
        })
      });
      if (out.join_code) showJoinCode(out.join_code);
      gwForm.reset();
      loadGateways();
    } catch (e) { alert(e.message); }
  });
  const rsForm = document.getElementById('reseller-create-form');
  if (rsForm) rsForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await masterJSON('/api/resellers', {
        method: 'POST',
        body: JSON.stringify({
          username: document.getElementById('reseller-username').value,
          password: document.getElementById('reseller-password').value,
          brand_name: document.getElementById('reseller-brand').value,
          node_mode: document.getElementById('reseller-node-mode').value,
          billing_mode: document.getElementById('reseller-billing-mode').value,
          enabled: true
        })
      });
      rsForm.reset();
      loadResellers();
    } catch (e) { alert(e.message); }
  });
  const paygForm = document.getElementById('payg-settings-form');
  if (paygForm) paygForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const num = (id) => Number(document.getElementById(id).value || 0);
    try {
      await masterJSON('/api/payg/settings', {
        method: 'POST',
        body: JSON.stringify({
          fixed_hourly: num('payg-fixed'), user_hourly: num('payg-user'),
          min_charge: num('payg-min-charge'), panel_min_balance: num('payg-min-balance'),
          panel_default_node_mode: document.getElementById('payg-node-mode').value,
          sell_mode: document.getElementById('payg-sell-mode').value
        })
      });
      loadResellers();
    } catch (e) { alert(e.message); }
  });
});
