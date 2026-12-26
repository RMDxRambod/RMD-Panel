// Round-six frontend regressions (static pins, same style as round5).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readWeb = (p) => readFileSync(join(root, '..', 'web', p), 'utf8')

test('h1, dynamic title, skip link, focus, menu label', () => {
  assert.match(read('src/components/ui.tsx'), /level=\{1\}/)
  const layout = read('src/layout/AppLayout.tsx')
  assert.match(layout, /document\.title = key/)
  assert.match(layout, /skip-link/)
  assert.match(layout, /main-content.*focus|getElementById\('main-content'\)/)
  assert.match(layout, /aria-label=\{fa \? 'منوی اصلی'/)
  assert.match(layout, /type="search"/)
  assert.doesNotMatch(layout, /DownOutlined/)
  assert.match(layout, /theme:\$\{mode\}/)
})

test('no href-less anchors; Field label; row names; confirms', () => {
  for (const f of ['src/pages/Guide.tsx','src/pages/Overview.tsx','src/pages/settings/NetworkTab.tsx','src/pages/BotWebPanel.tsx','src/pages/ApiGateway.tsx'])
    assert.doesNotMatch(read(f), /<a onClick/, f)
  const bot = read('src/pages/BotWebPanel.tsx')
  // Round 13: htmlFor pointed at the antd wrapper div; the label
  // now reaches the control itself via aria-labelledby.
  assert.match(bot, /'aria-labelledby': id/)
  assert.doesNotMatch(bot, /<label htmlFor=\{id\}>/)
  assert.match(bot, /aria-pressed=\{range === k\}/)
  assert.match(bot, /Enable gateway/)
  assert.doesNotMatch(bot, /'✅' : '❌'/)
  const clients = read('src/pages/Clients.tsx')
  assert.match(clients, /colActions.*c\.name/)
  assert.match(clients, /modal\.confirm\(\{\s*\n\s*title: `\$\{t\('clients\.renew'\)\}/)
  assert.match(clients, /KNOWN\.has\(k\) && !NON_GAMING_KEYS\.has\(k\)/)
  assert.match(read('src/pages/Policies.tsx'), /Popconfirm key="rm"/)
})

test('logs tooltip, table region, recent user, chart summary', () => {
  const logs = read('src/pages/Logs.tsx')
  assert.match(logs, /trigger=\{\['hover', 'focus', 'click'\]\}/)
  assert.match(logs, /aria-label=\{t\('logs\.search'\)\}/)
  assert.match(read('src/layout/AppLayout.tsx'), /ant-table-content/)
  const ov = read('src/pages/Overview.tsx')
  assert.match(ov, /clients\?q=\$\{encodeURIComponent\(c\.name\)\}/)
  assert.match(ov, /role="img"/)
  assert.match(ov, /webhook_connected/)
})

test('contrast derived from neon; copy live region', () => {
  const theme = read('src/theme.tsx')
  // Round 19: light-solid stays white (tooltip); on-accent moved
  // to the neon-fill components (Button primaryColor).
  assert.match(theme, /colorTextLightSolid: '#ffffff'/)
  assert.match(theme, /primaryColor: onNeon/)
  assert.match(theme, /linkColorFor\(mode, neon\)/)
  assert.match(read('src/pages/settings/panelSections/BrandSection.tsx'), /contrastRatio\(neon/)
  const copy = read('src/components/CopyButton.tsx')
  assert.match(copy, /aria-live="polite"/)
  assert.match(copy, /dest/)
})

test('login totp/show/required/autofocus; portal css', () => {
  const login = readWeb('login.html')
  assert.match(login, /errCodeWrong/)
  assert.match(login, /toggle-password/)
  assert.doesNotMatch(login, /novalidate/)
  assert.match(login, /pointer: fine/)
  const css = readWeb('css/portal.css')
  assert.match(css, /\.reg-input \{[^}]*font-size: 16px/s)
  assert.match(css, /\.copy-btn \{[^}]*min-height: 40px/s)
  assert.match(readWeb('js/portal.js'), /registerError/)
})

test('themes preview vars, confirm, aria, labels', () => {
  const th = read('src/pages/Themes.tsx')
  assert.match(th, /previewVars/)
  assert.match(th, /aria-hidden="true"/)
  assert.doesNotMatch(th, />RMD PANEL</)
  assert.match(th, /Popconfirm title=\{L\(`Activate theme/)
  assert.match(th, /active_id === t\.id/)
  assert.match(th, /htmlFor="theme-import-name"/)
  assert.match(th, /Theme for reseller/)
})
