// Subscriber portal behaviour.
//
// This file exists because the portal's script used to be an inline <script> block
// inside a Go string constant in internal/web/portal.go, and its handlers were
// onclick attributes on fifteen elements. Both are the reason script-src still has
// to allow 'unsafe-inline' — and a policy that permits inline script permits
// whatever inline script an injection manages to place, which is most of what the
// CSP is there to stop. Served from /js/portal.js it is 'self', cacheable, gzipped,
// and shared by every subscriber visit instead of re-sent inside every page.
//
// Everything is delegated from document, so the markup only has to declare intent:
// data-copy on anything copyable, data-sync on the sync button, data-expires
// on the countdown. The device guide is a native <details> accordion and
// needs no script.
//
// It also shows no string of its own. One file is served to a Persian and an English
// reader alike and it cannot ask the server which one is reading it, so every message
// it displays is rendered onto a data- attribute by the template and read back from
// there. That is not only about translation: two of them are glued to a number this
// file recomputes after a sync, and reading the same bundle field Go used for the
// first paint is what stops the wording shifting under the subscriber when they
// press the button.

(function () {
  'use strict';

  var toastTimer = null;

  // The three tones are CSS state classes, not glyphs in the string. The toast's text is
  // written with textContent because it interpolates data-copied out of the markup, and
  // prepending an emoji would mean building HTML out of an attribute value on the one
  // page whose URL is itself a bearer token. A masked ::before draws the same icon with
  // nothing parsed.
  var TONES = ['is-ok', 'is-warn', 'is-bad'];

  function toastEl() {
    return document.getElementById('toast');
  }

  // msg('sync-ok') reads data-msg-sync-ok. Returns '' for a name the markup does not
  // carry, and showToast then declines to open an empty bar.
  function msg(name) {
    var el = toastEl();
    return (el && el.getAttribute('data-msg-' + name)) || '';
  }

  function showToast(text, tone) {
    var el = toastEl();
    if (!el || !text) return;
    el.textContent = text;
    TONES.forEach(function (c) {
      el.classList.toggle(c, c === tone);
    });
    el.classList.add('is-shown');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      el.classList.remove('is-shown');
    }, 1800);
  }

  // The clipboard, with a fallback that is not optional here.
  //
  // navigator.clipboard only exists in a secure context, and this portal is
  // normally served over plain http on a VPS address — so on the page where the
  // whole point is copying a DNS address, the async API is absent for most
  // subscribers. The previous code called navigator.clipboard.writeText without
  // awaiting it or checking for it, then showed "کپی شد!" unconditionally: the
  // subscriber was told the copy succeeded and their clipboard was untouched.
  // Nothing here reports success it did not get.
  function writeClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(
        function () {
          return true;
        },
        function () {
          return legacyCopy(text);
        }
      );
    }
    return Promise.resolve(legacyCopy(text));
  }

  // execCommand('copy') is deprecated and is also the only thing that works over
  // http. The textarea is positioned off-screen rather than hidden because a
  // display:none or visibility:hidden element cannot be selected.
  function legacyCopy(text) {
    // The throwaway textarea steals focus (and the text selection)
    // from whatever the subscriber was on; removing it dropped
    // focus to <body>. Remember and restore both.
    var prev = document.activeElement;
    var selStart = null;
    var selEnd = null;
    if (prev && (prev.tagName === 'INPUT' || prev.tagName === 'TEXTAREA')) {
      try {
        selStart = prev.selectionStart;
        selEnd = prev.selectionEnd;
      } catch (e) { /* some input types have no selection */ }
    }
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-1000px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    var ok = false;
    try {
      ta.select();
      ta.setSelectionRange(0, ta.value.length);
      ok = document.execCommand('copy');
    } catch (e) {
      ok = false;
    }
    document.body.removeChild(ta);
    if (prev && prev !== document.body && document.contains(prev) && prev.focus) {
      prev.focus({ preventScroll: true });
      if (selStart !== null && prev.setSelectionRange) {
        try { prev.setSelectionRange(selStart, selEnd); } catch (e) { /* ignore */ }
      }
    }
    return ok;
  }

  // Register failures also land in a persistent line under the
  // form: a toast alone disappears before it is read.
  function registerError(text) {
    var el = document.getElementById('register-error');
    if (!el) return;
    el.textContent = text || '';
    el.classList.toggle('is-gone', !text);
  }

  function copyFrom(host) {
    var text = host.getAttribute('data-copy') || '';
    if (!text) return;
    // Each copyable element names its own confirmation — "Primary DNS copied", not a
    // generic one — because four of them sit next to each other and the subscriber's
    // question is which of the four they just got.
    var done = host.getAttribute('data-copied') || msg('copied');
    writeClipboard(text).then(function (ok) {
      if (ok) showToast(done, 'is-ok');
      else showToast(msg('copy-fail'), 'is-warn');
    });
  }

  document.addEventListener('click', function (e) {
    if (!e.target.closest) return;
    var copy = e.target.closest('[data-copy]');
    if (copy) {
      copyFrom(copy);
      return;
    }
    var reg = e.target.closest('[data-reg]');
    if (reg) { runRegister(reg); return; }
    var test = e.target.closest('[data-test]');
    if (test) runDNSTest(test);
  });

  /* --- Expiry countdown ----------------------------------------------------- */

  // The three boxes used to be server-rendered numbers with ids that promised a
  // countdown and never moved: a subscriber who left the tab open watched "0 روز
  // 4 ساعت" stay at four hours past midnight. data-expires is a unix second, 0 for
  // a lifetime plan (in which case the markup renders a single ∞ cell instead and
  // there is nothing here to update).
  var expiryTimer = null;

  // An open tab must stop looking active the moment the plan ends:
  // the pill flips to expired and IP registration is disabled, not
  // left clickable until the server refuses it. Restoring (a renewal
  // landing through registration) only undoes what this applied, so
  // a suspended account's inactive pill is never repainted active.
  function applyExpiryState(expired) {
    var pill = document.getElementById('active-pill');
    var btn = document.getElementById('register-btn');
    var secret = document.getElementById('register-secret');
    if (expired) {
      if (pill) {
        pill.className = 'pill pill-bad';
        pill.textContent = pill.getAttribute('data-expired') || pill.textContent;
        pill.setAttribute('data-expired-applied', '1');
      }
      if (btn) btn.disabled = true;
      if (secret) secret.disabled = true;
      registerError(msg('reason-expired'));
    } else if (pill && pill.getAttribute('data-expired-applied') === '1') {
      pill.className = 'pill pill-ok';
      pill.textContent = pill.getAttribute('data-active') || pill.textContent;
      pill.removeAttribute('data-expired-applied');
      if (btn) btn.disabled = false;
      if (secret) secret.disabled = false;
      registerError('');
    }
  }

  function tickCountdown() {
    var host = document.querySelector('[data-expires]');
    if (!host) return;
    var at = parseInt(host.getAttribute('data-expires'), 10);
    if (!at) return;

    var left = at - Math.floor(Date.now() / 1000);
    applyExpiryState(left <= 0);
    if (left > 0 && left <= 35 && !expiryTimer) {
      // Land on the expiry second itself, not up to 30s after it.
      expiryTimer = setTimeout(function () {
        expiryTimer = null;
        tickCountdown();
      }, left * 1000 + 250);
    }
    if (left < 0) left = 0;
    var parts = {
      'cd-days': Math.floor(left / 86400),
      'cd-hours': Math.floor(left / 3600) % 24,
      'cd-mins': Math.floor(left / 60) % 60,
    };
    Object.keys(parts).forEach(function (id) {
      var el = document.getElementById(id);
      if (el) el.textContent = String(parts[id]);
    });
  }

  /* --- Quota display, shared by first paint and every sync ------------------ */

  var MB = 1024 * 1024;

  // Mirrors renderIPResultPage's formatting exactly. Two places format the same
  // figures because one of them has to run before any script does; if they drift,
  // the numbers appear to change when the subscriber presses sync.
  //
  // `exceeded` is the daemon's own verdict, passed in rather than derived from the
  // two numbers above. Deriving it here would put the enforcement rule in a second
  // place, and the copy that runs on the subscriber's phone is the one that would be
  // wrong about a limit large enough to lose precision.
  // Mirror of Go formatBytesUnit (jalali.go).
  function formatBytesUnit(bytes) {
    var unit = 1024;
    if (bytes < unit) return bytes + ' B';
    var div = unit;
    var exp = 0;
    for (var n = bytes / unit; n >= unit; n /= unit) {
      div *= unit;
      exp++;
    }
    return (bytes / div).toFixed(2) + ' ' + 'KMGTPE'[exp] + 'B';
  }

  function renderQuota(usedBytes, limitGB, exceeded) {
    var display = document.getElementById('traffic-display');
    var fill = document.getElementById('traffic-fill');
    var left = document.getElementById('traffic-remaining');
    var pill = document.getElementById('quota-pill');
    var usedMB = usedBytes / MB;
    var usedGB = usedMB / 1024;

    if (pill) pill.classList.toggle('is-gone', !exceeded);
    var meter = document.getElementById('traffic-meter');

    if (!limitGB || limitGB <= 0) {
      // Same localized word Go painted first (data-unlimited), and
      // the same scaled unit (formatBytesUnit), so sync never flips
      // a Persian page to "MB / Unlimited".
      var unlimited = (left && left.getAttribute('data-unlimited')) || 'Unlimited';
      if (display) display.textContent = formatBytesUnit(usedBytes) + ' / ' + unlimited;
      if (left) left.textContent = left.getAttribute('data-unlimited') || '';
      if (fill) fill.style.width = '0%';
      // Unlimited is not 0%: drop the numeric value and announce
      // the same localized word the Go paint used (round 16).
      if (meter) {
        meter.removeAttribute('aria-valuenow');
        meter.setAttribute('aria-valuetext', unlimited);
      }
      return;
    }

    var percent = (usedGB / limitGB) * 100;
    if (percent > 100) percent = 100;
    var remaining = limitGB - usedGB;
    if (remaining < 0) remaining = 0;

    if (display) display.textContent = usedGB.toFixed(2) + ' GB / ' + limitGB.toFixed(1) + ' GB';
    // "%.2f GB %s" in Go, the same three pieces in the same order here.
    if (left) left.textContent = remaining.toFixed(2) + ' GB ' + (left.getAttribute('data-word') || '');
    if (fill) fill.style.width = percent.toFixed(1) + '%';
    if (meter) {
      meter.removeAttribute('aria-valuetext');
      meter.setAttribute('aria-valuenow', percent.toFixed(1));
    }
  }

  /* --- The sync button ------------------------------------------------------- */

  // /api/sub/<token>/sync re-binds the caller's current address to the subscription
  // and answers with the whole record. The old handler read one field of that
  // answer — detected_ip — and left the quota bar and the countdown showing what
  // the page had been rendered with, so a subscriber who pressed sync to check
  // their usage was shown a stale figure by the very action meant to refresh it.
  function runRegister(btn) {
    var url = btn.getAttribute('data-reg');
    if (!url || btn.getAttribute('aria-busy') === 'true' || btn.disabled) return;
    var secretEl = document.getElementById('register-secret');
    var secret = secretEl ? secretEl.value.trim() : '';
    if (!secret) {
      // Empty field: say where the secret comes from (delivery card /
      // seller), never the ambiguous generic failure.
      registerError(msg('secret-empty'));
      showToast(msg('secret-empty'), 'is-bad');
      if (secretEl) secretEl.focus();
      return;
    }
    btn.setAttribute('aria-busy', 'true');
    btn.disabled = true;
    if (secretEl) secretEl.disabled = true;

    // The one write the portal offers: the out-of-band secret is what stands
    // between a leaked link and the subscription's binding (Mantis C-03).
    // Without an explicit ip field the server binds the address it sees this
    // request from — the 1-click flow.
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var abortTimer = ctrl
      ? setTimeout(function () {
          ctrl.abort();
        }, 15000)
      : null;
    fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
      credentials: 'same-origin',
      signal: ctrl ? ctrl.signal : undefined,
      body: JSON.stringify({ secret: secret, ip: (document.getElementById('manual-ip')||{}).value ? document.getElementById('manual-ip').value.trim() : '' })
    })
      .then(function (res) {
        return res.json().catch(function () { return {}; }).then(function (data) {
          return { ok: res.ok, data: data };
        });
      })
      .then(function (r) {
        if (!r.ok) {
          // The API answers with a machine-readable reason beside its English
          // text; this file renders the subscriber's own language from it. A
          // single generic "wrong secret" for every refusal is what made a
          // lapsed plan, a spent allowance, or an address held by another
          // subscription all read as a typo — and sent the subscriber to fix
          // the one thing that was never wrong.
          //
          // The named calls are deliberate rather than a loop over the reason:
          // each one is a literal the consistency test can find, so a renamed
          // bundle field or a dropped attribute is caught here instead of
          // showing up as a silently empty toast.
          var reason = (r.data && r.data.reason) || '';
          if (reason === 'suspended') {
            registerError(msg('reason-suspended')); showToast(msg('reason-suspended'), 'is-bad');
          } else if (reason === 'expired') {
            registerError(msg('reason-expired')); showToast(msg('reason-expired'), 'is-bad');
          } else if (reason === 'quota') {
            registerError(msg('reason-quota')); showToast(msg('reason-quota'), 'is-bad');
          } else if (reason === 'conflict') {
            registerError(msg('reason-conflict')); showToast(msg('reason-conflict'), 'is-bad');
          } else if (reason === 'secret_empty') {
            registerError(msg('reason-secret-empty')); showToast(msg('reason-secret-empty'), 'is-bad');
          } else if (reason === 'secret_not_issued') {
            registerError(msg('reason-secret-not-issued')); showToast(msg('reason-secret-not-issued'), 'is-bad');
          } else if (reason === 'invalid') {
            registerError(msg('reason-invalid')); showToast(msg('reason-invalid'), 'is-bad');
          } else {
            registerError(msg('register-denied')); showToast(msg('register-denied'), 'is-bad');
          }
          return;
        }
        var ip = document.getElementById('detected-ip');
        // The label says "detected IP": show the detected address,
        // not the bound one overwriting it.
        if (ip && (r.data.detected_ip || r.data.bound_ip)) ip.textContent = r.data.detected_ip || r.data.bound_ip;
        // Refresh the countdown from the returned record so a
        // renewal that landed with the registration shows at once.
        var exp = r.data.client && r.data.client.expires_at;
        var host = document.querySelector('[data-expires]');
        if (host && exp) {
          var unix = Math.floor(Date.parse(exp) / 1000);
          if (unix > 0) {
            host.setAttribute('data-expires', String(unix));
            tickCountdown();
          }
        }
        renderQuota(
          Number(r.data.traffic_used_bytes) || 0,
          Number(r.data.traffic_limit_gb) || 0,
          r.data.quota_exceeded === true
        );
        registerError('');
        var pill = document.getElementById('bound-pill');
        if (pill) {
          pill.className = 'pill pill-ok';
          pill.textContent = pill.getAttribute('data-bound') || pill.textContent;
        }
        showToast(msg('register-ok'), 'is-ok');
        if (secretEl) secretEl.value = '';
      })
      .catch(function () {
        registerError(msg('register-fail'));
        showToast(msg('register-fail'), 'is-bad');
      })
      .then(function () {
        if (abortTimer) clearTimeout(abortTimer);
        btn.removeAttribute('aria-busy');
        btn.disabled = false;
        if (secretEl) secretEl.disabled = false;
        // Expired while the request was in flight: stay disabled.
        tickCountdown();
      });
  }

  // Enter in the secret field registers, like pressing the button.
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Enter') return;
    if (!e.target || e.target.id !== 'register-secret') return;
    e.preventDefault();
    var btn = document.getElementById('register-btn');
    if (btn) runRegister(btn);
  });

  /* --- DNS connection test ---------------------------------------------------- */

  // Refreshes the honest last-query evidence from /api/sub/<token>
  // (dns_test). It never claims all traffic passes here; the scope
  // note is server-rendered next to the button.
  function runDNSTest(btn) {
    var url = btn.getAttribute('data-test');
    if (!url || btn.disabled) return;
    btn.disabled = true;
    fetch(url, { headers: { Accept: 'application/json' } })
      .then(function (res) { return res.json(); })
      .then(function (data) {
        var t = (data && data.dns_test) || {};
        var seen = document.getElementById('dns-test-seen');
        if (seen) seen.textContent = t.seen ? seen.getAttribute('data-seen') : seen.getAttribute('data-notseen');
        var last = document.getElementById('dns-test-last');
        if (last) last.textContent = t.last_seen_at ? new Date(t.last_seen_at).toLocaleString() : '';
        var proto = document.getElementById('dns-test-protocol');
        if (proto) proto.textContent = t.protocol || '';
        var ip = document.getElementById('dns-test-ip');
        if (ip) ip.textContent = t.current_ip || '';
        var reg = document.getElementById('dns-test-registered');
        if (reg) reg.textContent = t.ip_registered ? reg.getAttribute('data-registered') : reg.getAttribute('data-unregistered');
        var tr = document.getElementById('dns-test-transports');
        if (tr) tr.textContent = 'DoT: ' + (t.dot_ready ? '✓' : '—') + ' · DoH: ' + (t.doh_ready ? '✓' : '—');
      })
      .catch(function () { /* keep the server-rendered values */ })
      .then(function () { btn.disabled = false; });
  }

  /* --- Boot ------------------------------------------------------------------ */

  // The script tag is at the end of <body>, so the document is parsed by now and
  // there is no DOMContentLoaded to wait for. The countdown is refreshed on a
  // 30-second interval rather than a 1-second one: the smallest unit shown is a
  // minute, so a second-by-second timer would wake the phone sixty times to write
  // the same three numbers.
  tickCountdown();
  // Tick on the minute boundary (the smallest unit shown), then
  // every 30s, so the minute flips when it should instead of up to
  // half a minute late.
  setTimeout(function () {
    tickCountdown();
    setInterval(tickCountdown, 30000);
  }, 60000 - (Date.now() % 60000) + 250);

  // A phone suspends timers while the tab is in the background; the countdown is
  // stale the moment the subscriber comes back to it.
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) tickCountdown();
  });
})();
