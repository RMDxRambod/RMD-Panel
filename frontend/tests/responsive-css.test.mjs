// Mobile responsive regression tests for the customer (RMD) panel.
// Pins the CSS/template contract that keeps 320-430px layouts inside
// the viewport in RTL and LTR. Visual audit (Playwright, widths
// 320/360/390/430, fa+en, mocked API) is run manually.
//
// Run: node --test tests/responsive-css.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const css = read('src/styles.css')
const layout = read('src/layout/AppLayout.tsx')
const admins = read('src/pages/settings/panelSections/AdminsSection.tsx')
const clients = read('src/pages/Clients.tsx')
const unified = read('src/pages/Unified.tsx')
const apiGateway = read('src/pages/ApiGateway.tsx')

test('no horizontal page scroll, sticky header preserved', () => {
  assert.match(css, /overflow-x:\s*clip/)
})

test('svg icons are not stretched by max-width', () => {
  // max-width:100% on svg blew antd InputNumber stepper icons up to
  // 760px wide; icons are sized by font/CSS instead.
  assert.doesNotMatch(css, /img,\s*svg,/)
})

test('topbar search fits on mobile next to language and profile', () => {
  // Search must render on mobile too (not hidden behind !mobile) and
  // be allowed to shrink instead of pushing actions off-screen.
  assert.doesNotMatch(layout, /\{!mobile && \(\s*<Input/)
  assert.match(layout, /flex: '1 1 auto', minWidth: 0/)
  assert.match(css, /\.ant-layout-header \.ant-input-affix-wrapper \{[^}]*min-width: 0/)
})

test('modals and dropdowns stay inside the viewport', () => {
  assert.match(css, /\.ant-modal \{\s*max-width: calc\(100vw - 24px\)/)
  assert.match(css, /max-height: calc\(100dvh - 32px\)/)
  assert.match(css, /\.ant-dropdown \.ant-dropdown-menu \{\s*max-width: calc\(100vw - 24px\)/)
  assert.match(css, /\.ant-drawer-content-wrapper \{\s*max-width: 88vw/)
})

test('tables fit instead of scrolling sideways', () => {
  assert.match(css, /\.ant-table-wrapper \.ant-table-cell \{\s*overflow-wrap: anywhere/)
  assert.match(css, /@media \(max-width: 767px\)/)
  // Staff-accounts table uses fixed layout with mobile column widths
  // (scroll={{x:true}} forced a 314px table into a 266px card).
  assert.match(admins, /tableLayout="fixed"/)
  assert.doesNotMatch(admins, /scroll=\{\{ x: true \}\}/)
  // Resellers + nested recent-queries (Unified) and keys/webhooks/
  // deliveries (ApiGateway) hide secondary columns below md instead of
  // scrolling sideways; the Actions column is never hidden, so it
  // stays reachable at 390px. (The gateways table itself keeps its
  // pinned horizontal scroll — see node-approve.test.mjs — with the
  // same actions repeated in the banner and expanded row.)
  // Round 16: panel type / user cap / expiry stay visible on mobile.
  assert.ok(unified.split("responsive: ['md']").length - 1 >= 7)
  assert.ok(apiGateway.split("responsive: ['md']").length - 1 >= 7)
  assert.doesNotMatch(apiGateway, /scroll=\{\{ x:/)
  for (const src of [unified, apiGateway]) {
    for (const line of src.split('\n')) {
      if (/Actions|عملیات/.test(line) && /title:/.test(line)) {
        assert.doesNotMatch(line, /responsive/)
      }
    }
  }
})

test('clients filter row wraps full-width on mobile', () => {
  assert.match(clients, /flex: mobile \? '1 1 150px'/)
})

test('form text is 16px on mobile (no iOS focus zoom)', () => {
  assert.match(css, /textarea\.ant-input \{\s*font-size: 16px/)
})

test('sidebar unified with host: headings, settings accordion, bot panel last, Version footer', () => {
  const settings = read('src/pages/Settings.tsx')
  const i18n = read('src/i18n/index.ts')
  const app = read('src/App.tsx')
  // Section headings + management entries, in order.
  for (const key of ['nav.mainMenu', 'nav.management', 'nav.configuration']) {
    assert.match(layout, new RegExp(key.replace('.', '\\.')))
  }
  assert.match(i18n, /mainMenu: 'منوی اصلی'/)
  assert.match(i18n, /management: 'مدیریت'/)
  assert.match(i18n, /configuration: 'پیکربندی'/)
  assert.match(i18n, /servers: 'نودها'/)
  assert.match(i18n, /botWebPanel: 'پنل تحت وب ربات'/)
  // Settings accordion children map to the real Settings tabs, same order.
  const tabs = [...layout.matchAll(/tab: '(\w+)'/g)].map((m) => m[1])
  assert.deepEqual(tabs, ['general', 'bot', 'backup', 'appearance', 'update', 'advanced'])
  assert.match(settings, /const TABS = \['general', 'bot', 'backup', 'appearance', 'update', 'advanced'\]/)
  // Bot web panel is the last sidebar item and a real route, not a redirect.
  assert.ok(layout.indexOf("key: 'themes'") > layout.indexOf("key: 'settings'"))
  assert.ok(layout.indexOf("key: 'sales'") > layout.indexOf("key: 'themes'"))
  assert.match(app, /<AdminRoute page="themes" \/>/)
  assert.match(app, /path="themes" element=\{<Themes \/>\}/)
  assert.match(app, /<AdminRoute page="sales" \/>/)
  assert.match(app, /path="sales" element=\{<BotWebPanel \/>\}/)
  // Brand mark + Version footer in sider and drawer.
  assert.match(layout, /\/brand\/rmd-panel-mark\.svg/)
  assert.match(layout, /fa \? 'نسخه' : 'Version'/)
  assert.match(layout, /cfg\?\.version\?\.display/)
  assert.match(layout, /title=\{brand\(false\)\}/)
})
