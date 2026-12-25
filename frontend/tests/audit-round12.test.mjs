// Round-twelve frontend/miniapp/portal regressions (static pins,
// same style as round11).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readGo = (p) => readFileSync(join(root, '..', p), 'utf8')

test('bot panel: order_decide checks the returned status, never a fake Saved', () => {
  const panel = read('src/pages/BotWebPanel.tsx')
  assert.match(panel, /vars\.action === 'order_decide'/)
  assert.match(panel, /const want = \(vars\.data as \{ action\?: string \} \| undefined\)\?\.action === 'reject' \? 'rejected' : 'approved'/)
  assert.match(panel, /const status = String\(r\.result\?\.status \?\? ''\)/)
  assert.match(panel, /if \(status === want\)/)
  assert.ok(panel.includes('سفارش رد شد'))
  assert.ok(panel.includes('سفارش تأیید شد'))
  // Provisioning / still-pending outcomes warn honestly.
  assert.ok(panel.includes('انجام نشد — سفارش در حال ساخت است و رد آن ممکن نیست'))
  assert.match(panel, /statusLabel\(true, status\)/)
})

test('bot panel: provisioning orders have no dead Reject button', () => {
  const panel = read('src/pages/BotWebPanel.tsx')
  assert.match(panel, /o\.status === 'provisioning' \? \(/)
  assert.ok(panel.includes('در حال ساخت — رد ممکن نیست؛ برای تکمیل تأیید کنید'))
  // Reject confirm only renders in the non-provisioning branch.
  const prov = panel.indexOf("o.status === 'provisioning' ? (")
  const reject = panel.indexOf("title={L('Reject this order?'")
  assert.ok(prov >= 0 && reject > prov)
})

test('policies: server-locked known presets get no live switch', () => {
  const policies = read('src/pages/Policies.tsx')
  const i18n = read('src/i18n/policies.ts')
  // The synced catalog lock is read for known presets too.
  assert.match(policies, /locked: catalog\.get\(key\)\?\.locked === true/)
  assert.match(policies, /disabled=\{readOnly \|\| busy \|\| p\.locked \|\| !catalogReady\}/)
  assert.match(policies, /checked=\{on && !p\.locked\}/)
  assert.match(policies, /t\('policies\.locked'\)/)
  assert.match(policies, /t\('policies\.lockedHint'\)/)
  assert.ok(i18n.includes("locked: 'قفل‌شده'"))
  assert.ok(i18n.includes('از طرف سرور قفل شده است'))
  // Locked keys are excluded from on-counts, totals and saves.
  assert.match(policies, /const isOn = \(k: string\) => !NON_GAMING_KEYS\.has\(k\) && !lockedKeys\.has\(k\)/)
  assert.match(policies, /const totalUnlocked = allItems\.filter\(\(p\) => !p\.locked\)\.length/)
  assert.match(policies, /rawKeys\.filter\(\(k\) => !NON_GAMING_KEYS\.has\(k\) && !lockedKeys\.has\(k\)\)/)
  // Unknown lock state (catalog not loaded) disables switches.
  assert.match(policies, /const catalogReady = Array\.isArray\(cat\.data\?\.catalog\)/)
  assert.match(policies, /t\('policies\.catalogUnknown'\)/)
})

test('policies: profile toast is honest about locked skips', () => {
  const policies = read('src/pages/Policies.tsx')
  const i18n = read('src/i18n/policies.ts')
  assert.match(policies, /done\?\.\(keys\.length, skipped\)/)
  assert.match(policies, /profileNoneApplied/)
  assert.match(policies, /profileAppliedSkipped/)
  assert.match(policies, /disabled=\{readOnly \|\| !catalogReady \|\| allLocked/)
  assert.ok(i18n.includes('دسته‌های قفل‌شده رد شدند و خاموش می‌مانند'))
  assert.ok(i18n.includes('همهٔ دسته‌های آن قفل‌شده‌اند'))
})

test('portal: IPv6 / long names wrap inside .value-lg cards', () => {
  const css = readGo('web/css/portal.css')
  assert.match(css, /\.value-lg \{[^}]*overflow-wrap: anywhere;[^}]*min-width: 0;/s)
  assert.match(css, /\.grid2 > \.card \{\n  min-width: 0;\n\}/)
})

test('miniapp: no dead tabs over the rules gate; focus lands on the selected visible tab', () => {
  const mini = readGo('internal/web/sales_miniapp_page.go')
  // Tab bar starts hidden and render() keeps it hidden until the
  // rules are accepted.
  assert.ok(mini.includes('<nav class="tabs hide" id="tabs" role="tablist">'))
  assert.ok(mini.includes('.tabs.hide{display:none}'))
  assert.ok(mini.includes('$("tabs").classList.toggle("hide", rules);'))
  // switchTab itself refuses while the bar is hidden.
  assert.match(mini, /function switchTab\(name\)\{[\s\S]*?if \(\$\("tabs"\)\.classList\.contains\("hide"\)\) return;/)
  // A selected-but-hidden tab (buy/wallet switched off) moves
  // selection to subs instead of staying dead.
  assert.ok(mini.includes('const selTab = document.querySelector(\'#tabs button[aria-selected="true"]\');'))
  assert.ok(mini.includes('if (!selTab || selTab.classList.contains("hide")) switchTab("subs");'))
  // Accepting the rules focuses the selected visible tab, not
  // blindly the (possibly hidden) buy tab.
  assert.ok(mini.includes('document.querySelector(\'#tabs button[aria-selected="true"]:not(.hide)\')'))
  assert.ok(!mini.includes('const target = $("tabbtn-buy");\n    if (target && !target.classList.contains("hide")) target.focus'))
})
