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

  // Round 20: strings the server bundle does not carry yet (invalid
  // manual IP, rate limit, stale DNS-test evidence, theme-locked
  // toggle). The page language is on <html lang>, so the script can
  // pick its own line instead of showing the generic failure for a
  // cause the subscriber can fix. When the Go bundle grows these
  // fields, data-msg-* should take over and this table shrink.
  var FA = (document.documentElement.getAttribute('lang') || '').indexOf('fa') === 0;
  var STR = FA
    ? {
        invalidIp: 'آدرس IP دستی معتبر نیست؛ یک IPv4 یا IPv6 درست وارد کنید یا فیلد را خالی بگذارید تا IP همین دستگاه ثبت شود.',
        rateLimited: 'تلاش‌های ناموفق زیاد شده است؛ چند دقیقه صبر کنید و بعد دوباره تلاش کنید. IP هنوز ثبت نشده است.',
        secretWrong: 'رمز ثبت اشتباه است؛ رمز روی کارت تحویل اشتراک است.',
        boundOther: 'IP دستی ثبت شد، اما IP فعلی این دستگاه ثبت نیست؛ این دستگاه هنوز با DNS کار نمی‌کند.',
        boundOtherPill: 'IP این دستگاه ثبت نیست',
        manualLabel: 'IP دستی (اختیاری) — فقط وقتی دستگاه بازی IP دیگری دارد',
        manualPlaceholder: 'IP دستی (اختیاری)',
        themeLocked: 'تم فعال فروشنده ظاهر صفحه را تعیین می‌کند؛ روشن/تیره در این تم اثری ندارد.',
        dnsTestFail: 'تست اتصال DNS انجام نشد؛ نتیجهٔ زیر قدیمی است و تازه نیست. اتصال اینترنت را بررسی و دوباره تست کنید.',
        dnsStale: 'قدیمی',
        dnsAgeMin: 'دقیقه پیش',
        dnsAgeHour: 'ساعت پیش',
        dnsAgeDay: 'روز پیش',
        dnsJustNow: 'همین حالا',
        dnsSeenStale: 'آخرین کوئری دیده‌شده قدیمی است؛ برای اطمینان دوباره تست کنید.',
      }
    : {
        invalidIp: 'That manual IP is not valid; enter a correct IPv4 or IPv6 address, or leave it empty to register this device’s IP.',
        rateLimited: 'Too many failed attempts; wait a few minutes and try again. Your IP is not registered yet.',
        secretWrong: 'The registration secret is wrong; it is on your subscription delivery card.',
        boundOther: 'The manual IP was registered, but this device’s current IP is not; this device will not work with the DNS yet.',
        boundOtherPill: 'This device’s IP is not registered',
        manualLabel: 'Manual IP (optional) — only when the gaming device has a different IP',
        manualPlaceholder: 'Manual IP (optional)',
        themeLocked: 'The seller’s active theme sets this page’s look; light/dark has no effect under it.',
        dnsTestFail: 'The DNS connection test failed; the result below is old, not fresh. Check your connection and test again.',
        dnsStale: 'stale',
        dnsAgeMin: 'min ago',
        dnsAgeHour: 'h ago',
        dnsAgeDay: 'd ago',
        dnsJustNow: 'just now',
        dnsSeenStale: 'The last seen query is old; test again to be sure.',
      };

  function isValidIP(v) {
    if (/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(v)) {
      return v.split('.').every(function (p) {
        return String(Number(p)) === p && Number(p) <= 255;
      });
    }
    // IPv6: hex groups with at most one :: compression.
    // Round 58: ":", ":::", ":1" and 9-group forms passed.
    if (v.indexOf(':') === -1) return false;
    if ((v.match(/::/g) || []).length > 1) return false;
    var parts = v.split(':');
    if (!parts.every(function (p) {
      return p === '' || /^[0-9a-fA-F]{1,4}$/.test(p);
    })) return false;
    if (v.indexOf('::') !== -1) {
      // Compression must stand for >=1 group; total <= 8.
      var filled = parts.filter(function (p) {
        return p !== '';
      }).length;
      return filled <= 7;
    }
    return parts.length === 8 &&
      parts.every(function (p) { return p !== ''; });
  }

  function canonIP(v) {
    var s = String(v || '').trim().toLowerCase();
    // v4-mapped v6 == the v4 form the server binds.
    var m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(s);
    if (m) return m[1];
    if (s.indexOf(':') === -1) return s;
    var halves = s.split('::');
    var groups;
    if (halves.length === 2) {
      var left = halves[0] ? halves[0].split(':') : [];
      var right = halves[1] ? halves[1].split(':') : [];
      var missing = 8 - left.length - right.length;
      if (missing < 0) return s;
      groups = left.concat(
        Array(missing).fill('0'), right);
    } else {
      groups = s.split(':');
    }
    if (groups.length !== 8) return s;
    return groups.map(function (g) {
      return parseInt(g || '0', 16).toString(16);
    }).join(':');
  }

  function sameIP(a, b) {
    if (!a || !b) return false;
    return canonIP(a) === canonIP(b);
  }

  function showToast(text, tone, ms) {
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
    }, ms || 1800);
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
    var manual = document.getElementById('manual-ip');
    if (expired) {
      if (pill) {
        pill.className = 'pill pill-bad';
        pill.textContent = pill.getAttribute('data-expired') || pill.textContent;
        pill.setAttribute('data-expired-applied', '1');
      }
      if (btn) btn.disabled = true;
      if (secret) secret.disabled = true;
      if (manual) manual.disabled = true;
      registerError(msg('reason-expired'));
    } else if (pill && pill.getAttribute('data-expired-applied') === '1') {
      pill.className = 'pill pill-ok';
      pill.textContent = pill.getAttribute('data-active') || pill.textContent;
      pill.removeAttribute('data-expired-applied');
      if (btn) btn.disabled = false;
      if (secret) secret.disabled = false;
      if (manual) manual.disabled = false;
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
    // No secret field at all = the master opt-in no-password
    // mode: register with the token alone, never ask for one.
    if (secretEl && !secret) {
      // Empty field: say where the secret comes from (delivery card /
      // seller), never the ambiguous generic failure.
      registerError(msg('secret-empty'));
      showToast(msg('secret-empty'), 'is-bad');
      if (secretEl) secretEl.focus();
      return;
    }
    var manualEl = document.getElementById('manual-ip');
    var manualIP = manualEl ? manualEl.value.trim() : '';
    if (manualIP && !isValidIP(manualIP)) {
      // Client-side first: a typo'd manual IP must not spend a
      // registration attempt or read as a wrong secret.
      registerError(STR.invalidIp);
      showToast(STR.invalidIp, 'is-bad');
      if (manualEl) manualEl.focus();
      return;
    }
    btn.setAttribute('aria-busy', 'true');
    btn.disabled = true;
    if (secretEl) secretEl.disabled = true;
    if (manualEl) manualEl.disabled = true;

    // The one write the portal offers. In password mode the
    // out-of-band secret is what stands between a leaked link
    // and the subscription's binding (Mantis C-03); in
    // no-password mode there is no field and no secret is sent.
    // Without an explicit ip field the server binds the address
    // it sees this request from — the 1-click flow.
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
      body: JSON.stringify(secretEl ? { secret: secret, ip: manualIP } : { ip: manualIP })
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
          } else if (reason === 'secret_empty' && secretEl) {
            registerError(msg('reason-secret-empty')); showToast(msg('reason-secret-empty'), 'is-bad');
          } else if (reason === 'secret_not_issued' && secretEl) {
            registerError(msg('reason-secret-not-issued')); showToast(msg('reason-secret-not-issued'), 'is-bad');
          } else if (reason === 'invalid') {
            // data-msg-reason-invalid currently aliases the generic
            // failure line; the manual-IP cause needs its own words.
            registerError(STR.invalidIp); showToast(STR.invalidIp, 'is-bad');
            var badManual = document.getElementById('manual-ip');
            if (badManual) badManual.focus();
          } else if (reason === 'rate_limited') {
            registerError(STR.rateLimited); showToast(STR.rateLimited, 'is-bad');
          } else if (reason === 'secret' && secretEl) {
            registerError(msg('reason-secret') || STR.secretWrong);
            showToast(msg('reason-secret') || STR.secretWrong, 'is-bad');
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
        // The green pill means THIS device's detected IP is bound.
        // A manual IP for another device binds that address only;
        // painting this device green was the false success.
        var boundHere = sameIP(r.data.bound_ip, r.data.detected_ip);
        var pill = document.getElementById('bound-pill');
        if (pill) {
          if (boundHere) {
            pill.className = 'pill pill-ok';
            pill.textContent = pill.getAttribute('data-bound') || pill.textContent;
          } else {
            pill.className = 'pill';
            pill.classList.add('pill-warn');
            pill.textContent = STR.boundOtherPill;
          }
        }
        // Clear registered/replaced/already notice: a new IP at a
        // full device cap replaced the oldest one automatically —
        // there is no delete-IP step for the buyer to do first.
        var okMsg = r.data.ip_replaced ? msg('register-replaced')
          : (r.data.already_bound ? msg('register-already') : msg('register-ok'));
        if (boundHere) showToast(okMsg || msg('register-ok'), 'is-ok', 4500);
        else {
          registerError(STR.boundOther);
          showToast(r.data.ip_replaced && okMsg ? okMsg : STR.boundOther, 'is-warn', 4500);
        }
        if (secretEl) secretEl.value = '';
        // Fresh evidence, not the pre-registration snapshot.
        var testBtn = document.getElementById('dns-test-btn');
        if (testBtn) runDNSTest(testBtn, true);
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
        var manualDone = document.getElementById('manual-ip');
        if (manualDone) manualDone.disabled = false;
        // Expired while the request was in flight: stay disabled.
        tickCountdown();
      });
  }

  // Enter in the secret or manual-IP field registers, like the button.
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Enter') return;
    if (!e.target || (e.target.id !== 'register-secret' && e.target.id !== 'manual-ip')) return;
    e.preventDefault();
    var btn = document.getElementById('register-btn');
    if (btn) runRegister(btn);
  });

  /* --- DNS connection test ---------------------------------------------------- */

  // Refreshes the honest last-query evidence from /api/sub/<token>
  // (dns_test). It never claims all traffic passes here; the scope
  // note is server-rendered next to the button.
  var DNS_STALE_MS = 10 * 60 * 1000;

  function dnsAgeText(atMs) {
    var age = Date.now() - atMs;
    if (age < 60 * 1000) return STR.dnsJustNow;
    var mins = Math.floor(age / 60000);
    if (mins < 60) return mins + ' ' + STR.dnsAgeMin;
    var hours = Math.floor(mins / 60);
    if (hours < 48) return hours + ' ' + STR.dnsAgeHour;
    return Math.floor(hours / 24) + ' ' + STR.dnsAgeDay;
  }

  // Persistent failure line inside the test card: a failed fetch
  // must not leave the old evidence looking fresh.
  function dnsTestError(text) {
    var card = document.getElementById('dns-test-card');
    if (!card) return;
    var el = document.getElementById('dns-test-error');
    if (!el) {
      el = document.createElement('div');
      el.id = 'dns-test-error';
      el.className = 'form-error';
      el.setAttribute('role', 'alert');
      card.appendChild(el);
    }
    el.textContent = text || '';
    el.classList.toggle('is-gone', !text);
  }

  function runDNSTest(btn, quiet) {
    var url = btn.getAttribute('data-test');
    if (url) url += (url.indexOf('?') >= 0 ? '&' : '?') + 'lang=' + (FA ? 'fa' : 'en');
    if (!url || btn.disabled || btn.getAttribute('aria-busy') === 'true') return;
    var card = document.getElementById('dns-test-card');
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
    if (card) card.setAttribute('aria-busy', 'true');
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var abortTimer = ctrl ? setTimeout(function () { ctrl.abort(); }, 15000) : null;
    fetch(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin', signal: ctrl ? ctrl.signal : undefined })
      .then(function (res) {
        if (!res.ok) throw new Error('dns test ' + res.status);
        return res.json();
      })
      .then(function (data) {
        var t = (data && data.dns_test) || {};
        var atMs = t.last_seen_at ? Date.parse(t.last_seen_at) : NaN;
        var stale = t.seen && (!isFinite(atMs) || Date.now() - atMs > DNS_STALE_MS);
        var seen = document.getElementById('dns-test-seen');
        if (seen) {
          seen.setAttribute('aria-live', 'polite');
          seen.textContent = t.seen
            ? seen.getAttribute('data-seen') + (stale ? ' (' + STR.dnsStale + ' — ' + STR.dnsSeenStale + ')' : '')
            : seen.getAttribute('data-notseen');
        }
        var last = document.getElementById('dns-test-last');
        if (last) {
          last.textContent = isFinite(atMs)
            ? new Date(atMs).toLocaleString(FA ? 'fa-IR' : undefined) + ' (' + dnsAgeText(atMs) + (stale ? ' · ' + STR.dnsStale : '') + ')'
            : '';
        }
        var proto = document.getElementById('dns-test-protocol');
        if (proto) proto.textContent = t.protocol || '';
        var ip = document.getElementById('dns-test-ip');
        if (ip) ip.textContent = t.current_ip || '';
        var reg = document.getElementById('dns-test-registered');
        if (reg) {
          reg.setAttribute('aria-live', 'polite');
          reg.textContent = t.ip_registered ? reg.getAttribute('data-registered') : reg.getAttribute('data-unregistered');
        }
        var tr = document.getElementById('dns-test-transports');
        if (tr) tr.textContent = 'DoT: ' + (t.dot_ready ? '✓' : '—') + ' · DoH: ' + (t.doh_ready ? '✓' : '—') + ' · DNS Changer: ' + (t.plain_dns_verified ? '✓' : '—');
        var diag = document.getElementById('dns-test-diagnosis');
        if (diag) diag.textContent = t.diagnosis || '';
        var next = document.getElementById('dns-test-next');
        if (next) {
          next.textContent = '';
          (t.next_steps || []).forEach(function (step) {
            var li = document.createElement('li');
            li.textContent = step;
            next.appendChild(li);
          });
        }
        dnsTestError('');
        // Clear verdict popup/toast: silently updating the card
        // left the buyer unsure whether the test passed at all.
        if (seen && !quiet) {
          if (t.seen && !stale) showToast(seen.getAttribute('data-seen'), 'is-ok', 6000);
          else if (t.seen) showToast(STR.dnsSeenStale, 'is-warn', 6000);
          else showToast(seen.getAttribute('data-notseen'), 'is-warn', 6000);
        }
      })
      .catch(function () {
        // Keep the old values, but say plainly they are old.
        dnsTestError(STR.dnsTestFail);
        showToast(STR.dnsTestFail, 'is-bad');
      })
      .then(function () {
        if (abortTimer) clearTimeout(abortTimer);
        btn.disabled = false;
        btn.removeAttribute('aria-busy');
        if (card) card.removeAttribute('aria-busy');
      });
  }

  /* --- Boot ------------------------------------------------------------------ */

  // The script tag is at the end of <body>, so the document is parsed by now and
  // there is no DOMContentLoaded to wait for. The countdown is refreshed on a
  // 30-second interval rather than a 1-second one: the smallest unit shown is a
  // minute, so a second-by-second timer would wake the phone sixty times to write
  // the same three numbers.
  // Round 20 boot wiring the markup does not carry yet: a real
  // translated label for the manual-IP field, and an honest
  // light/dark toggle. An active seller theme injects unscoped
  // :root variables after portal.css, so ?theme= changes nothing;
  // disable the toggle with the reason instead of a dead button.
  (function bootRound20() {
    var manual = document.getElementById('manual-ip');
    if (manual) {
      manual.setAttribute('aria-label', STR.manualLabel);
      manual.setAttribute('placeholder', STR.manualPlaceholder);
      var row = manual.closest ? manual.closest('.reg-row') : null;
      if (row && row.parentNode && !document.getElementById('manual-ip-label')) {
        var lab = document.createElement('label');
        lab.id = 'manual-ip-label';
        lab.className = 'label';
        lab.setAttribute('for', 'manual-ip');
        lab.textContent = STR.manualLabel;
        row.parentNode.insertBefore(lab, row);
      }
    }
    var themeActive = false;
    var styles = document.head ? document.head.querySelectorAll('style') : [];
    for (var i = 0; i < styles.length; i++) {
      if ((styles[i].textContent || '').indexOf('--bg') !== -1) themeActive = true;
    }
    if (themeActive) {
      var links = document.querySelectorAll('a[href*="theme="]');
      for (var j = 0; j < links.length; j++) {
        links[j].classList.add('is-disabled');
        links[j].setAttribute('aria-disabled', 'true');
        links[j].setAttribute('title', STR.themeLocked);
        links[j].setAttribute('aria-label', STR.themeLocked);
        links[j].removeAttribute('href');
      }
    }
  })();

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
