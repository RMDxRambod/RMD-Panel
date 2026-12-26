// Round-nineteen UI regressions (server panel frontend): tooltip
// text token, active tab/pager/radio/menu text not raw neon, dead
// dark menu tokens, menu group title + brand slogan contrast/wrap,
// light subtitles >=4.5:1, role paths unified with the host panel,
// live-queries wording unified.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const theme = read('src/theme.tsx')
const styles = read('src/styles.css')
const layout = read('src/layout/AppLayout.tsx')
const app = read('src/App.tsx')
const panel = read('src/lib/panel.ts')

function lum(hex) {
  const rgb = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
  return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2]
}
const contrast = (a, b) => {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

test('26 tooltip: colorTextLightSolid stays white, neon fills opt in', () => {
  assert.ok(theme.includes("colorTextLightSolid: '#ffffff'"))
  assert.ok(!theme.includes('colorTextLightSolid: onAccentText'))
  // Primary button + solid radio are the neon fills that need it.
  assert.ok(theme.includes('Button: { primaryColor: onNeon'))
  assert.ok(theme.includes('Radio: { buttonSolidCheckedColor: onNeon'))
})

test('29 active tab/pager/radio/segmented/menu text is clamped, menu tokens live', () => {
  for (const want of [
    'Tabs: { itemSelectedColor: text',
    'Pagination: { itemActiveColor: text',
    'Segmented: { itemSelectedColor: text',
    'itemSelectedColor: text',
    'groupTitleColor:',
  ]) assert.ok(theme.includes(want), want)
  // Menu never gets theme="dark", so dark-item tokens were dead.
  assert.ok(!/darkItem\w+:/.test(theme))
  assert.ok(!layout.includes('theme="dark"'))
  // Non-solid radio + switch inner text via CSS variables.
  assert.ok(styles.includes('.ant-radio-group:not(.ant-radio-group-solid) .ant-radio-button-wrapper-checked'))
  assert.ok(styles.includes('color: var(--neon-text'))
  assert.ok(styles.includes('.ant-switch-checked .ant-switch-inner'))
  assert.ok(styles.includes('color: var(--on-neon'))
})

test('30/31 group title not faded, slogan wraps instead of overflowing', () => {
  const group = styles.slice(styles.indexOf('.ant-menu .ant-menu-item-group-title'))
  assert.ok(!group.slice(0, 300).includes('opacity:'))
  const brand = styles.slice(styles.indexOf('.rmd-side-brand {'), styles.indexOf('.rmd-side-brand-name'))
  assert.ok(!brand.includes('white-space: nowrap'))
  const sub = styles.slice(styles.indexOf('.rmd-side-brand-sub {'), styles.indexOf('.ant-menu .ant-menu-item-group-title'))
  assert.ok(sub.includes('white-space: normal'))
  assert.ok(!sub.includes('opacity: 0.55'))
})

test('37 light subtitles/secondary text reach 4.5:1 on white', () => {
  for (const hex of ['#46566e', '#526075']) {
    assert.ok(theme.includes(hex), hex)
    assert.ok(contrast(hex, '#ffffff') >= 4.5, `${hex} ${contrast(hex, '#ffffff')}`)
  }
  assert.ok(theme.includes("colorTextSecondary: '#46566e'"))
  assert.ok(theme.includes("colorTextDescription: '#46566e'"))
})

test('37 role paths match the host panel matrix', () => {
  // One matrix in lib/panel: operator closed out of settings/logs/api.
  assert.ok(panel.includes("const OPERATOR_CLOSED: PanelPage[] = ['settings', 'logs', 'api']"))
  assert.ok(panel.includes('export const roleCanView'))
  assert.ok(panel.includes('export const roleCanMutatePage'))
  // Nav: settings/logs/api admin+viewer; themes/sales/resellers all roles.
  assert.ok(layout.includes('const canAdminPages = isAdmin || me?.role === \'viewer\''))
  assert.ok(layout.includes("...(canAdminPages ? [{ key: '/logs'"))
  assert.ok(layout.includes("{ key: '/resellers'"))
  assert.ok(!layout.includes("...(isAdmin ? [{ key: '/resellers'"))
  // Routes: guard only the operator-closed pages; the rest read-only.
  assert.ok(app.includes('<AdminRoute page="logs" />'))
  assert.ok(app.includes('<AdminRoute page="settings" />'))
  assert.ok(app.includes('<ReadOnlyPage page="themes">'))
  assert.ok(app.includes('<ReadOnlyPage page="sales">'))
  assert.ok(app.includes('<fieldset disabled'))
})

test('37 live-queries wording unified, no live-log leftovers', () => {
  const overview = read('src/pages/Overview.tsx')
  const unified = read('src/pages/Unified.tsx')
  for (const src of [overview, unified]) {
    assert.ok(!src.includes('Live log') && !src.includes('لاگ زنده'))
    assert.ok(src.includes('Live queries') && src.includes('کوئری‌های زنده'))
  }
  // Import theme wording (host now matches this).
  const i18n = read('src/i18n/index.ts')
  assert.ok(i18n.includes("themeImport: 'Import theme'"))
})
