// Round-ten frontend/miniapp regressions (static pins, same style as round9).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readGo = (p) => readFileSync(join(root, '..', p), 'utf8')

test('app layout: forced password change repeats the new password', () => {
  const src = read('src/layout/AppLayout.tsx')
  assert.match(src, /name="admin_password_confirm"/)
  assert.match(src, /label=\{fa \? 'تکرار رمز جدید' : 'Confirm new password'\}/)
  assert.match(src, /dependencies=\{\['admin_password'\]\}/)
  assert.match(src, /getFieldValue\('admin_password'\) === value/)
  assert.match(src, /رمزها یکسان نیستند/)
  // The confirmation never rides to the backend.
  assert.match(src, /const \{ admin_password_confirm: _confirm, \.\.\.payload \} = v/)
  assert.match(src, /post<\{ token\?: string \}>\('\/api\/config\/server', payload\)/)
})

test('app layout: long username truncates in the desktop header', () => {
  const src = read('src/layout/AppLayout.tsx')
  assert.match(src, /maxWidth: mobile \? undefined : 240/)
  assert.match(src, /maxWidth: 170, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap'/)
  assert.match(src, /title=\{username\}/)
})

test('miniapp page: order statuses, empty coupon/reply, trial days, top balance', () => {
  const mini = readGo('internal/web/sales_miniapp_page.go')
  // awaiting_payment / provisioning are localized, never raw.
  for (const frag of [
    'awaiting_payment:"در انتظار پرداخت آنلاین"',
    'provisioning:"در حال آماده‌سازی"',
    'awaiting_payment:"Awaiting online payment"',
    'provisioning:"Being prepared"',
    // Empty coupon check / empty ticket reply say so, not silence.
    'if (!$("coupon").value.trim()){ msg(t("enterCoupon")); $("coupon").setAttribute("aria-invalid","true"); $("coupon").focus(); return; }',
    'if (!text){ msg(t("enterReply")); $("reply-"+id).setAttribute("aria-invalid","true"); $("reply-"+id).focus(); return; }',
    // Trial label comes from the backend trial_days setting.
    'panelTrial:"🧪 تست پنل ({days} روز)"',
    'panelTrial:"🧪 Panel trial ({days} day(s))"',
    'const trialDays = P.trial_days > 0 ? P.trial_days : 1;',
    '$("panelTrial").textContent = t("panelTrial"',
    // Top balance hidden when the wallet is off / rules pending.
    'const showBalance = S.wallet_enabled !== false && S.rules_accepted;',
    '$("balanceLine").classList.toggle("hide", !showBalance);',
  ]) {
    assert.ok(mini.includes(frag), `miniapp missing ${frag}`)
  }
  for (const frag of ['تست پنل (۱ روز)', 'Panel trial (1 day)', 'if (!text) return;']) {
    assert.ok(!mini.includes(frag), `miniapp still has ${frag}`)
  }
})

test('miniapp api: servers expose only any_online', () => {
  const api = readGo('internal/web/sales_miniapp.go')
  assert.match(api, /return map\[string\]any\{"any_online": anyOnline\}/)
  assert.doesNotMatch(api, /"online": online, "total": total/)
  assert.match(api, /panel\["trial_days"\] = rt\.panelTrialDays\(\)/)
})
