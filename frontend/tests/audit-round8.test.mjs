// Round-eight frontend regressions (static pins, same style as round7).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readWeb = (p) => readFileSync(join(root, '..', 'web', p), 'utf8')
const readGo = (p) => readFileSync(join(root, '..', p), 'utf8')

test('clients: lifetime renew disabled with lifetime label; copy uses backend owner links', () => {
  const src = read('src/pages/Clients.tsx')
  // Lifetime (zero expiry): no +30d offer, disabled item says lifetime.
  assert.match(src, /expiryDate\(c\)\s*\?\s*\{ key: 'renew'/)
  assert.match(src, /\{ key: 'renew', icon: <FieldTimeOutlined \/>, label: t\('clients\.lifetime'\), disabled: true \}/)
  assert.match(src, /if \(act\.isPending \|\| !expiryDate\(c\)\) return/)
  // Copy portal/reg/card fetch the per-client backend links; an
  // owned client with no backend link copies nothing (no master
  // domain fallback).
  assert.match(src, /fetch\(`\/api\/sub\/\$\{encodeURIComponent\(c\.token\)\}`, \{/)
  assert.match(src, /subscription_link/)
  assert.match(src, /if \(c\.owner_reseller_id && !backend\?\.portal\)/)
  assert.doesNotMatch(src, /a\.copy\(l\.(portal|reg)\)/)
  const helpers = read('src/pages/clients/helpers.ts')
  assert.match(helpers, /backend\?\.portal \|\|/)
  assert.match(helpers, /backend \? backend\.doh \?\? '' : dohUrl/)
})

test('copy fallback restores focus and selection (panel, helpers, portal, miniapp)', () => {
  for (const src of [read('src/lib/panel.ts'), read('src/pages/clients/helpers.ts')]) {
    assert.match(src, /const prev = document\.activeElement/)
    assert.match(src, /prev\.focus\(\{ preventScroll: true \}\)/)
    assert.match(src, /setSelectionRange\(sel\.start, sel\.end\)/)
  }
  const portal = readWeb('js/portal.js')
  assert.match(portal, /var prev = document\.activeElement;/)
  assert.match(portal, /prev\.focus\(\{ preventScroll: true \}\);/)
  assert.match(portal, /prev\.setSelectionRange\(selStart, selEnd\)/)
  const mini = readGo('internal/web/sales_miniapp_page.go')
  assert.match(mini, /const prev = document\.activeElement;/)
  assert.match(mini, /prev\.focus\(\{preventScroll:true\}\);/)
  assert.match(mini, /prev\.setSelectionRange\(selStart, selEnd\)/)
})

test('header language change does not move focus to main; route change does', () => {
  const src = read('src/layout/AppLayout.tsx')
  // Focus effect depends on pathname only.
  assert.match(src, /prevPathname\.current === pathname/)
  assert.match(src, /document\.getElementById\('main-content'\)\?\.focus\(\{ preventScroll: true \}\)\n  \}, \[pathname\]\)/)
  assert.doesNotMatch(src, /firstNav/)
})

test('miniapp page: effective status labels and lifetime renew disabled', () => {
  const mini = readGo('internal/web/sales_miniapp_page.go')
  assert.match(mini, /const st = sb\.status \|\|/)
  assert.match(mini, /st==="expired" \? t\("expired"\)/)
  assert.match(mini, /st==="quota_exceeded" \? t\("quotaDone"\)/)
  assert.match(mini, /expired:"منقضی شده",quotaDone:"حجم تمام شده"/)
  assert.match(mini, /\(sb\.lifetime \|\| !sb\.expires_at\)/)
  assert.match(mini, /disabled aria-disabled="true">'\+esc\(t\("lifetime"\)\)/)
  assert.doesNotMatch(mini, /sb\.enabled\?t\("active"\)/)
})
