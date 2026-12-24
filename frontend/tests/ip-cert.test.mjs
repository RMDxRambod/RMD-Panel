// IP certificate status card contract (1.0.39): the Certificates tab
// shows ip_cert from GET /api/tls/acme/status only in IP mode, with
// FA/EN strings, a clear failure warning, and page-style polling.
//
// Run: node --test tests/ip-cert.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const tab = read('src/pages/settings/CertificatesTab.tsx')
const types = read('src/api/types.ts')
const i18n = read('src/i18n/panelPages.ts')

test('ip_cert contract fields are typed on the ACME status', () => {
  for (const field of [
    'enabled', 'ip', 'state', 'https', 'not_after',
    'last_attempt_at', 'last_error_fa', 'next_retry_at', 'telegram_note_fa',
  ]) {
    assert.match(types, new RegExp(`\\b${field}:`), `IpCertStatus missing ${field}`)
  }
  assert.match(types, /'valid' \| 'pending' \| 'failed' \| 'disabled'/)
  assert.match(types, /ip_cert\?: IpCertStatus/)
})

test('card renders only in IP mode and polls like the rest of the page', () => {
  assert.match(tab, /if \(!cert\?\.enabled\) return null/)
  assert.match(tab, /queryKey: \['acme-status', 'ip-cert'\]/)
  assert.match(tab, /'\/api\/tls\/acme\/status'/)
  // Fast while issuing (same 700 ms as the issuance cards), slow after.
  assert.match(tab, /state === 'pending' \? 700 : 15_000/)
  // Existing issuance cards are untouched.
  for (const purpose of ['dot', 'subscription', 'panel']) {
    assert.match(tab, new RegExp(`<CertCard purpose="${purpose}"`))
  }
})

test('card shows state, expiry with days left, attempts, error and telegram note', () => {
  for (const key of [
    'ipTitle', 'ipHelp', 'ipStatus', 'ipStateValid', 'ipStatePending',
    'ipStateFailed', 'ipStateDisabled', 'ipAddress', 'ipHttps',
    'ipExpiry', 'ipDaysLeft', 'ipLastAttempt', 'ipNextRetry',
    'ipFailedTitle', 'ipFailedHelp', 'ipTelegramNote',
  ]) {
    assert.ok(tab.includes(`settings.certs.${key}`), `tab missing ${key}`)
    // Both locales define the string (enPages + faPages).
    assert.equal(i18n.split(`${key}:`).length - 1, 2, `${key} must exist in EN and FA`)
  }
  assert.match(tab, /cert\.last_error_fa/)
  assert.match(tab, /cert\.telegram_note_fa/)
  assert.match(tab, /cert\.state === 'failed'/)
  assert.match(tab, /type="error"/)
})

test('persian strings cover the four states and the port-80 note', () => {
  for (const s of ['گواهی IP', 'معتبر', 'در حال صدور', 'ناموفق', 'غیرفعال', 'روز مانده', 'آخرین تلاش', 'تلاش بعدی', 'یادداشت تلگرام', 'پورت ۸۰', 'حدود ۶ روز']) {
    assert.ok(i18n.includes(s), `FA string missing: ${s}`)
  }
  for (const s of ['IP certificate', 'Valid', 'Issuing', 'Failed', 'Disabled', 'Port 80', 'about 6 days']) {
    assert.ok(i18n.includes(s), `EN string missing: ${s}`)
  }
})
