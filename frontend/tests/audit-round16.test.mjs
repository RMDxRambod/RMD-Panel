// Round-sixteen UI regressions: panel-product contract crash
// (title/hourly fields the Go backend never had, omitempty
// traffic_cap_gb), product/reseller form states the backend
// rejects, dishonest buyer preview + partial save, dangerous
// unlimited defaults, Persian-digit input, cap clear/toggle
// resurrection, focus loss, mobile columns/grid overflow,
// delivery address after create, and session-reauth for webhook
// management + API-key revoke/rate (round 15 backend).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  capStored, capToggle, capType, initCap, newPanelProduct,
  normalizePanelProduct, normalizePanelProducts, panelProductPreview,
  panelProductValid, resellerTerm, serializePanelProduct,
} from '../src/lib/panelModels.ts'
import { parseLocaleNumber } from '../src/lib/locale.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')

test('1 server product rows normalize: name, omitempty zeros, no crash', () => {
  // Exactly what Go sends for a stored PAYG product (no title, no
  // hourly fields, traffic_cap_gb/price omitted at 0).
  const payg = normalizePanelProduct({
    id: 'legacy-payg', billing_mode: 'payg', enabled: true,
    duration_days: 0, max_users: 0,
  })
  assert.equal(payg.name, '')
  assert.equal(payg.traffic_cap_gb, 0)
  assert.equal(payg.price, 0)
  assert.equal(panelProductValid(payg), true)
  const preview = panelProductPreview(payg, true, { fixed_hourly: 70, user_hourly: 70, panel_min_balance: 10000 })
  assert.ok(!preview.includes('NaN'), preview)
  assert.ok(preview.includes('حجم نامحدود'), preview)
  // Manual with unlimited volume: traffic_cap_gb absent = 0.
  const manual = normalizePanelProduct({
    id: 'm1', name: 'Pro', billing_mode: 'manual', enabled: true,
    duration_days: 30, max_users: 50, price: 500000,
  })
  assert.equal(manual.traffic_cap_gb, 0)
  assert.ok(panelProductPreview(manual, true).includes('حجم نامحدود'))
  assert.deepEqual(normalizePanelProducts(undefined), [])
  assert.deepEqual(normalizePanelProducts(null), [])
  // Serialize sends only backend fields.
  assert.deepEqual(Object.keys(serializePanelProduct(manual)).sort(), [
    'billing_mode', 'duration_days', 'duration_months', 'enabled', 'id',
    'max_users', 'name', 'price', 'price_per_user_month', 'traffic_cap_gb',
  ])
  const bot = read('src/pages/BotWebPanel.tsx')
  assert.ok(!bot.includes('x.title'))
  assert.ok(!bot.includes('fixed_hourly: x') && !bot.includes('x.fixed_hourly'))
  assert.ok(bot.includes('normalizePanelProducts(p.panel_products)'))
  assert.ok(bot.includes('panel_products_set: true'))
})

test('2 product validation mirrors the backend gate', () => {
  const manual = { ...newPanelProduct('manual'), price: 1000, max_users: 10, traffic_cap_gb: 0 }
  assert.equal(panelProductValid(manual), true)
  assert.equal(panelProductValid({ ...manual, duration_days: 0 }), false) // manual unlimited rejected
  assert.equal(panelProductValid({ ...manual, duration_days: null }), false)
  assert.equal(panelProductValid({ ...manual, max_users: 1000001 }), false)
  assert.equal(panelProductValid({ ...manual, max_users: null }), false)
  assert.equal(panelProductValid({ ...manual, name: 'x'.repeat(81) }), false)
  assert.equal(panelProductValid({ ...manual, name: 'x'.repeat(80) }), true)
  assert.equal(panelProductValid({ ...manual, price: 0 }), false)
  assert.equal(panelProductValid({ ...manual, price: 1000000000001 }), false)
  const payg = { ...newPanelProduct('payg'), duration_days: 0, max_users: 5 }
  assert.equal(panelProductValid(payg), true)
  assert.equal(panelProductValid({ ...payg, traffic_cap_gb: 10 }), false) // PAYG traffic cap rejected
  assert.equal(panelProductValid({ ...payg, price: 10 }), false)
  const bot = read('src/pages/BotWebPanel.tsx')
  assert.ok(bot.includes('maxLength={PANEL_PRODUCT_LIMITS.nameRunes}'))
  assert.ok(bot.includes('allowUnlimited={false}'))
})

test('3 reseller form sends the real contract, no dropped price', () => {
  const unified = read('src/pages/Unified.tsx')
  assert.ok(!unified.includes('name="manual_price"'))
  assert.ok(!unified.includes('manual_duration_days'))
  assert.ok(unified.includes('payload.duration_days = days'))
  assert.ok(unified.includes('payload.panel_offer_expires_at = offerEnd'))
  assert.ok(unified.includes('panel_offer_expires_at: unixToLocalInput(r.panel_offer_expires_at)'))
  // Conversion follows the selected model, clearing the other's draft.
  assert.ok(unified.includes('const formMode = edit ? (watchedMode ?? editMode) : createMode'))
  assert.ok(unified.includes("if (mode === 'manual') form.setFieldsValue({ expires_at: '' })"))
  assert.ok(unified.includes('انقضای واقعی این پنل دستی'))
})

test('4 buyer preview and partial save are honest', () => {
  const bot = read('src/pages/BotWebPanel.tsx')
  assert.ok(bot.includes('هیچ محصول پنلی برای فروش نیست'))
  assert.ok(!bot.includes('همان پیشنهاد Pay as you go زیر به خریدار می‌رسد'))
  assert.ok(bot.includes('افزودن به پیش‌نویس (هنوز ذخیره نشده)'))
  assert.ok(bot.includes('تغییرات محصول ذخیره نشده‌اند'))
  assert.ok(bot.includes('تنظیمات فروشگاه ذخیره شد، ولی تنظیمات/محصول‌های پنل ذخیره نشد'))
  assert.ok(bot.includes('چیزی ذخیره نشد'))
})

test('5 fresh product/reseller caps are not silently unlimited', () => {
  assert.equal(newPanelProduct('manual').max_users, null)
  assert.equal(newPanelProduct('manual').traffic_cap_gb, null)
  assert.equal(newPanelProduct('payg').max_users, null)
  assert.equal(newPanelProduct('payg').duration_days, null)
  const unified = read('src/pages/Unified.tsx')
  assert.ok(unified.includes("initialValues={{ node_mode: 'own', enabled: true, duration_days: 30 }}"))
  assert.ok(!unified.includes('max_users: 0, traffic_cap_gb: 0'))
  assert.ok(unified.includes('پیش‌فرض نامحدود نیست'))
  // Cancelled/hidden drafts do not resurface.
  assert.ok(unified.includes('key={formKey}'))
  assert.ok(unified.includes('setFormKey((k) => k + 1)'))
})

test('6 expired manual never reads lifetime/while-balance', () => {
  const now = 2000000000
  assert.equal(resellerTerm('manual', now - 10, 0, now).kind, 'expired')
  assert.equal(resellerTerm('manual', 0, 0, now).kind, 'expired')
  assert.equal(resellerTerm('manual', now + 10, 0, now).kind, 'date')
  assert.equal(resellerTerm('payg', 0, 0, now).kind, 'balance')
  assert.equal(resellerTerm('payg', now - 10, 0, now).kind, 'expired')
  // Manual preview with no term is a dash, not "no time limit".
  const manual = { ...newPanelProduct('manual'), duration_days: 0, price: 1, max_users: 0, traffic_cap_gb: 0 }
  assert.ok(!panelProductPreview(manual, true).includes('بدون محدودیت زمان'))
  const unified = read('src/pages/Unified.tsx')
  assert.ok(unified.includes('مدت و حجم پنل دستی'))
  assert.ok(unified.includes('پنل دستی کیف پول Pay as you go ندارد'))
})

test('7 Persian digits parse; clearing a price is not free', () => {
  assert.equal(parseLocaleNumber('۱۲۳۴۵'), 12345)
  assert.equal(parseLocaleNumber('١٢٣'), 123)
  assert.equal(parseLocaleNumber('۱۵۰٬۰۰۰'), 150000)
  assert.equal(parseLocaleNumber(''), null)
  assert.equal(parseLocaleNumber(undefined), null)
  const sales = read('src/pages/settings/panelSections/SalesBotSection.tsx')
  assert.ok(sales.includes('localeNumberProps(fa)'))
  assert.ok(sales.includes("p.price === null ? '—'"))
  assert.ok(!sales.includes("L('free', 'رایگان')"))
  const cap = read('src/components/CapInput.tsx')
  assert.ok(cap.includes('localeNumberProps(fa)'))
})

test('8 clear + toggle does not resurrect; label and error affordances', () => {
  let draft = initCap(100)
  draft = capType(draft, null) // clear
  draft = capToggle(draft, true) // unlimited on
  draft = capToggle(draft, false) // off again
  assert.equal(draft.value, null)
  assert.equal(capStored(draft), null)
  const cap = read('src/components/CapInput.tsx')
  assert.ok(cap.includes('aria-invalid={invalid || undefined}'))
  assert.ok(cap.includes('aria-describedby={invalid ? errorId : undefined}'))
  assert.ok(cap.includes('role="alert"'))
  assert.ok(cap.includes('onClick={() => apply(capToggle(draft, !draft.unlimited))}'))
})

test('9 focus survives type choice and delete; unique labels', () => {
  const bot = read('src/pages/BotWebPanel.tsx')
  assert.ok(bot.includes('productRefs.current[created.id]'))
  assert.ok(bot.includes('focusSoon(focusTarget ? productRefs.current[focusTarget.id] : addButtonRef.current)'))
  assert.ok(bot.includes('aria-label={`${L(\'Delete product\', \'حذف محصول\')}: ${productLabel(x)}`}'))
  assert.ok(bot.includes('title={L(`Delete product'))
  const unified = read('src/pages/Unified.tsx')
  assert.ok(unified.includes('focusSoon(chooserRef.current)'))
})

test('10 mobile columns, grid overflow, delivery address', () => {
  const unified = read('src/pages/Unified.tsx')
  assert.ok(unified.includes("{ title: L(f, 'نوع پنل', 'Panel type'), render:"))
  assert.ok(unified.includes("{ title: L(f, 'کاربران', 'Users'), render:"))
  assert.ok(unified.includes('/reseller/login'))
  assert.ok(unified.includes('نماینده ساخته شد — اطلاعات تحویل'))
  const bot = read('src/pages/BotWebPanel.tsx')
  assert.ok(bot.includes('minmax(min(220px, 100%), 1fr)'))
  const sales = read('src/pages/settings/panelSections/SalesBotSection.tsx')
  assert.ok(sales.includes('minmax(min(170px, 100%), 1fr)'))
  // Disabled incomplete product: named in the error, deletable.
  assert.ok(bot.includes('سرور محصول غیرفعال را هم بررسی می‌کند'))
})

test('11 webhook + key revoke/rate session reauth', () => {
  const api = read('src/pages/ApiGateway.tsx')
  // Keys: create/rotate/revoke always; update on sensitive scope or rate raise.
  assert.ok(api.includes("{ kind: 'revoke'; key: ScopedKey }"))
  assert.ok(api.includes('effectiveRate(editRate) > effectiveRate(editing.rate_per_min || 0)'))
  assert.ok(api.includes("setReauthFor({ kind: 'create' })"))
  assert.ok(api.includes("setReauthFor({ kind: 'revoke', key: k })"))
  assert.ok(api.includes('max={10000}'))
  assert.ok(!api.includes('max={100000}'))
  // Webhooks: every management action through ReauthModal; test ping free.
  for (const kind of ["kind: 'create'", "kind: 'update'", "kind: 'toggle'", "kind: 'delete'", "kind: 'rotate'"])
    assert.ok(api.includes(kind), kind)
  assert.ok(api.includes('mutationFn: (r: Reauth)'))
  assert.ok(api.includes("if (v.kind === 'test') return post<any>"))
  assert.ok(api.includes('body: JSON.stringify({ ...(v.reauth ?? {}) })'))
})
