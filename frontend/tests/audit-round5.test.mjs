// Round-five frontend regressions: Persian UI shows Persian digits,
// Jalali/Tehran dates and Persian statuses; English guide exists;
// datetime-local follows the theme color-scheme; mobile clients are
// paginated; portal Unlimited is localized and unit-scaled.
// Static source pins, same style as audit-round4.
//
// Run: node --test tests/audit-round5.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readWeb = (p) => readFileSync(join(root, '..', 'web', p), 'utf8')

const locale = read('src/lib/locale.ts')
const botPanel = read('src/pages/BotWebPanel.tsx')
const salesBot = read('src/pages/settings/panelSections/SalesBotSection.tsx')
const helpers = read('src/pages/clients/helpers.ts')
const clients = read('src/pages/Clients.tsx')
const theme = read('src/theme.tsx')
const css = read('src/styles.css')
const guide = read('src/pages/Guide.tsx')
const guideEn = readWeb('guide-en.html')
const portalJs = readWeb('js/portal.js')

test('1. locale helper: fa-IR Jalali in Tehran, status labels', () => {
  assert.match(locale, /fa-IR/)
  assert.match(locale, /Asia\/Tehran/)
  assert.match(locale, /statusLabel/)
  assert.match(locale, /پرداخت‌شده|تأییدشده|در انتظار/)
})

test('2. BotWebPanel + SalesBotSection use locale helpers', () => {
  assert.match(botPanel, /from '..\/lib\/locale'/)
  assert.match(botPanel, /statusLabel\(ctx\.fa/)
  assert.match(botPanel, /معادل شمسی/)
  assert.match(salesBot, /statusLabel\(fa/)
  assert.match(salesBot, /fmtUnixDateTime\(fa/)
  assert.doesNotMatch(salesBot, /errText\(e, 'Failed'\)/)
})

test('3. telegram card: Jalali date, Persian fallbacks', () => {
  assert.match(helpers, /Asia\/Tehran/)
  assert.match(helpers, /آدرس سرور تنظیم نشده است/)
  assert.doesNotMatch(helpers, /server address not configured/)
  assert.doesNotMatch(helpers, /no secret on file/)
})

test('4. english guide wired by language', () => {
  assert.match(guide, /guide-\$\{i18n\.language === 'fa' \? 'fa' : 'en'\}\.html/)
  assert.match(guideEn, /<html lang="en"/)
  assert.match(guideEn, /subscription_url/)
  assert.match(guideEn, /client_limit/)
})

test('5. color-scheme follows theme for native pickers', () => {
  assert.match(theme, /colorScheme/)
  assert.match(css, /color-scheme: dark/)
  assert.match(css, /datetime-local/)
})

test('6. mobile clients paginated at 20 with clamped page', () => {
  assert.match(clients, /Pagination/)
  assert.match(clients, /mobilePage/)
  assert.match(clients, /Math\.min\(mobilePage/)
})

test('7. portal Unlimited localized + unit-scaled', () => {
  assert.match(portalJs, /data-unlimited/)
  assert.match(portalJs, /formatBytesUnit/)
  assert.doesNotMatch(portalJs, /textContent =[^;]*MB \/ Unlimited/)
})
