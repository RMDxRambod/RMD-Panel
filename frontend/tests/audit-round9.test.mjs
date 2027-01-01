// Round-nine frontend regressions (static pins, same style as round8).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readGo = (p) => readFileSync(join(root, '..', p), 'utf8')

test('clients copy: owner session rides along so expired/portal-off cards still copy', () => {
  const src = read('src/pages/Clients.tsx')
  assert.match(src, /import \{ getToken, post, request \} from '\.\.\/api\/client'/)
  assert.match(src, /fetch\(`\/api\/sub\/\$\{encodeURIComponent\(c\.token\)\}`, \{\s*headers: \{ Authorization: `Bearer \$\{getToken\(\)\}` \},\s*\}\)/)
  // Owned client with no backend link still copies nothing; the
  // answered-but-empty case names the missing reseller domain.
  assert.match(src, /if \(c\.owner_reseller_id && !backend\?\.portal\)/)
  assert.match(src, /دامنهٔ اشتراک تنظیم نشده است/)
  assert.match(src, /no subscription domain set/)
})

test('app layout: drawer current-item close restores focus; header clear clears /clients?q=', () => {
  const src = read('src/layout/AppLayout.tsx')
  // Menu and brand close through the helper; same-pathname targets
  // land focus on the header menu button instead of <body>.
  assert.match(src, /const closeDrawerForNav = \(target: string\) => \{/)
  assert.match(src, /if \(target\.split\('\?'\)\[0\] === pathname\) \{\s*requestAnimationFrame\(\(\) => document\.getElementById\('header-menu-btn'\)\?\.focus\(\)\)/)
  assert.match(src, /nav\(key\)\s*closeDrawerForNav\(key\)/)
  assert.match(src, /nav\('\/overview'\)\s*closeDrawerForNav\('\/overview'\)/)
  assert.doesNotMatch(src, /nav\(key\)\s*setDrawer\(false\)/)
  // Header search clear also clears the clients filter.
  assert.match(src, /if \(e\.target\.value === '' && query !== '' && pathname\.startsWith\('\/clients'\)\) \{\s*nav\('\/clients\?q=', \{ replace: true \}\)/)
})

test('miniapp page: dynamic sections localized, tabs answer arrow keys', () => {
  const mini = readGo('internal/web/sales_miniapp_page.go')
  for (const frag of [
    't("panelUser"', 't("panelCost"', 't("referralPercent"',
    't("noTxns")', 't("noOrders")', 'statusLabel(orderStatus',
    'statusLabel(ticketStatus', 't("ticketCreated"', 't("openInBot"',
    't("connFailed")', 'serverMsg(r)', 'esc(tk.id)',
    '"ArrowLeft","ArrowRight","Home","End"',
    'b.tabIndex = b.dataset.tab===name ? 0 : -1',
  ]) {
    assert.ok(mini.includes(frag), `miniapp missing ${frag}`)
  }
  for (const frag of ['orderStatusFa', 'ticketStatusFa', 'esc(t.id)']) {
    assert.ok(!mini.includes(frag), `miniapp still hardcodes ${frag}`)
  }
  assert.doesNotMatch(mini, /msg\("[^"]*[\u0600-\u06ff]/)
})

test('game downloads: switch alone keeps inheritance (matcher), bot buyer default open', () => {
  const matcher = readGo('internal/core/matcher/matcher.go')
  // Downloads-only selection is not an explicit category list;
  // neither is the round-84 PS bulk opt-in switch.
  assert.match(matcher, /p == "enable_downloads" \|\| p == RuleDownloads \|\|\s*p == PolicyPSBulkDownloads/)
  // Round 61 + 84 shape: enable_downloads lifts the veto except
  // on the PlayStation bulk trees (it defaults ON); only the
  // separate explicit PolicyPSBulkDownloads opt-in (never
  // defaulted on) lifts those trees.
  assert.match(matcher, /lift := policyAllows\(policies, RuleDownloads\) &&\s*!isPlayStationBulkName\(d\)/)
  assert.match(matcher, /if isPlayStationBulkName\(d\) &&\s*hasPSBulkDownloadOptIn\(policies\) \{\s*lift = true\s*\}\s*if lift \{/)
  assert.doesNotMatch(matcher, /f\.perClient && policyAllows\(policies, RuleDownloads\)/)
  const svc = readGo('internal/service/client_service.go')
  assert.match(svc, /withBotGameDownloadsDefault\(req\.Note, policies\)/)
  assert.match(svc, /strings\.HasPrefix\(field, "tg-order:"\)/)
  // The form switch itself is unchanged: picker excludes the key,
  // saving adds/removes exactly it.
  const form = read('src/pages/clients/ClientFormModal.tsx')
  assert.match(form, /custom_policies: v\.game_downloads \? \[\.\.\.selectedPolicies, GAME_DOWNLOADS_POLICY\] : selectedPolicies/)
})
