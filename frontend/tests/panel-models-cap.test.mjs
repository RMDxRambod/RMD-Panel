// Regression: (1) the sale-package volume cap field — clearing the
// number flipped "Unlimited" on, disabled the field and made a real
// cap untypable; (2) the two reseller-panel models, Pay as you go
// and دستی/Manual, chosen with no default in panel create and in
// bot-web-panel panel products.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  capStored, capToggle, capType, capValid, initCap,
  newPanelProduct, panelModelLabel, panelProductPreview, panelProductValid,
} from '../src/lib/panelModels.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readRepo = (p) => readFileSync(join(root, '..', p), 'utf8')

test('clearing the volume never turns unlimited on and never restores 100', () => {
  // Stored 100 GB, admin clears the field to type a new cap.
  let draft = initCap(100)
  assert.deepEqual(draft, { unlimited: false, value: 100, lastValue: 100 })
  draft = capType(draft, null)
  assert.equal(draft.unlimited, false)
  assert.equal(draft.value, null)
  assert.equal(capStored(draft), null) // incomplete: blocks save
  assert.equal(capValid(draft), false)
  // Typing the fresh number stores exactly that number.
  draft = capType(draft, 250)
  assert.equal(draft.unlimited, false)
  assert.equal(capStored(draft), 250)
})

test('typing a number turns the unlimited switch off', () => {
  let draft = initCap(0) // stored unlimited
  assert.equal(draft.unlimited, true)
  assert.equal(capStored(draft), 0)
  draft = capType(draft, 50)
  assert.equal(draft.unlimited, false)
  assert.equal(capStored(draft), 50)
  // A typed 0 with the switch off is invalid, never silent unlimited.
  assert.equal(capStored(capType(draft, 0)), null)
})

test('unlimited switch on hides the value, off brings back the last typed value', () => {
  let draft = initCap(100)
  draft = capToggle(draft, true)
  assert.equal(draft.unlimited, true)
  assert.equal(capStored(draft), 0)
  draft = capToggle(draft, false)
  assert.equal(draft.unlimited, false)
  assert.equal(draft.value, 100)
  assert.equal(capStored(draft), 100)
  // Never typed anything: switching off gives an empty editable field.
  const fresh = capToggle(initCap(0), false)
  assert.equal(fresh.unlimited, false)
  assert.equal(fresh.value, null)
  assert.equal(capStored(fresh), null)
})

test('package form uses CapInput for volume and duration, null blocks save', () => {
  const sales = read('src/pages/settings/panelSections/SalesBotSection.tsx')
  assert.ok(sales.includes("import CapInput from '../../../components/CapInput'"))
  assert.ok(sales.includes("ariaLabel={L('Volume (GB)', 'حجم (گیگ)')}"))
  assert.ok(sales.includes('x.days === null || x.traffic_gb === null'))
  // The old broken wiring is gone.
  assert.ok(!sales.includes('checked={p.traffic_gb <= 0}'))
  assert.ok(!sales.includes('traffic_gb: v ? 0 : 100'))
  assert.ok(!sales.includes('onChange={(v) => upd({ traffic_gb: v ?? 0 })}'))
  // Buyer preview/title show the typed cap; null is a dash, not unlimited.
  assert.ok(sales.includes("p.traffic_gb === null ? '—'"))
  const cap = read('src/components/CapInput.tsx')
  assert.ok(cap.includes('{!draft.unlimited && ('))
  assert.ok(cap.includes('capType(draft,'))
  assert.ok(cap.includes('capToggle(draft, v)'))
})

test('model names are Pay as you go and دستی/Manual, never پلنی/سنتی', () => {
  assert.equal(panelModelLabel('payg', true), 'Pay as you go')
  assert.equal(panelModelLabel('manual', true), 'دستی')
  assert.equal(panelModelLabel('manual', false), 'Manual')
  for (const f of ['src/pages/Unified.tsx', 'src/pages/BotWebPanel.tsx', 'src/lib/panelModels.ts']) {
    const src = read(f)
    assert.ok(!src.includes('پلنی'), f)
    assert.ok(!src.includes('سنتی'), f)
  }
})

test('panel create starts with the type choice and no default', () => {
  const unified = read('src/pages/Unified.tsx')
  assert.ok(unified.includes('useState<PanelBillingMode | null>(null)'))
  assert.ok(!unified.includes("billing_mode: 'payg', enabled: true"))
  assert.ok(unified.includes("L(f, 'نوع پنل نمایندگی را انتخاب کنید', 'Choose the reseller panel type')"))
  assert.ok(unified.includes("pickCreateMode('payg')"))
  assert.ok(unified.includes("pickCreateMode('manual')"))
  assert.ok(unified.includes("billing_mode: billingMode"))
  // Manual form: fixed positive duration (duration_days on the
  // wire, no unlimited switch, no price field the backend drops);
  // caps in both models.
  assert.ok(unified.includes('name="duration_days"'))
  assert.ok(!unified.includes('name="manual_price"'))
  assert.ok(!unified.includes('name="manual_duration_days"'))
  assert.ok(unified.includes("L(f, 'سقف کاربر', 'User cap')"))
  // Edit shows the model type.
  assert.ok(unified.includes('panelModelLabel(editMode, f)'))
  assert.ok(unified.includes("{ value: 'manual', label: L(f, 'دستی', 'Manual') }"))
})

test('adding a bot panel product starts with the type choice and no default', () => {
  const bot = read('src/pages/BotWebPanel.tsx')
  assert.ok(bot.includes('useState<PanelBillingMode | null>(null)'))
  assert.ok(bot.includes("L('Choose the panel product type', 'نوع محصول پنل را انتخاب کنید')"))
  assert.ok(bot.includes("setNewProductMode('payg')"))
  assert.ok(bot.includes("setNewProductMode('manual')"))
  assert.ok(bot.includes('panel_products'))
  assert.ok(bot.includes('panelProductPreview(x, ctx.fa, prices)'))
  assert.ok(bot.includes("L('Add panel product', 'افزودن محصول پنل')"))
})

test('manual and payg products validate and preview their caps', () => {
  const manual = { ...newPanelProduct('manual'), name: 'Pro', price: 500000, duration_days: 30, max_users: 50, traffic_cap_gb: 200 }
  assert.equal(panelProductValid(manual), true)
  const faPreview = panelProductPreview(manual, true)
  assert.ok(faPreview.includes('دستی'))
  assert.ok(faPreview.includes('۵۰ کاربر') || faPreview.includes('50'))
  assert.ok(panelProductPreview(manual, false).includes('Manual'))
  // Cleared cap (null) is invalid and previews as a dash, not unlimited.
  const cleared = { ...manual, traffic_cap_gb: null }
  assert.equal(panelProductValid(cleared), false)
  assert.ok(!panelProductPreview(cleared, true).includes('حجم نامحدود'))
  // Unlimited caps preview as unlimited only when stored 0.
  const unlimited = { ...manual, max_users: 0, traffic_cap_gb: 0 }
  assert.equal(panelProductValid(unlimited), true)
  assert.ok(panelProductPreview(unlimited, true).includes('نامحدود'))
  // PAYG carries no own hourly price/traffic cap: global wallet
  // prices render in the preview, and a fresh product is an
  // incomplete draft until duration + user cap are chosen.
  const fresh = newPanelProduct('payg')
  assert.equal(panelProductValid(fresh), false)
  const payg = { ...fresh, duration_days: 0, max_users: 0 }
  assert.equal(panelProductValid(payg), true)
  const paygPreview = panelProductPreview(payg, true, { fixed_hourly: 70, user_hourly: 70, panel_min_balance: 10000 })
  assert.ok(paygPreview.includes('Pay as you go'))
  assert.ok(paygPreview.includes('حجم نامحدود'))
  assert.equal(panelProductValid({ ...payg, traffic_cap_gb: 100 }), false)
})

test('fa/en docs document both models and the frozen node command stays', () => {
  const fa = readRepo('docs/API-FA.md')
  const en = readRepo('docs/API-EN.md')
  assert.ok(fa.includes('`manual` یعنی'))
  assert.ok(fa.includes('**دستی**'))
  assert.ok(fa.includes('هیچ‌کدام\n  پیش‌فرض انتخاب نیست') || fa.includes('پیش‌فرض انتخاب نیست'))
  assert.ok(fa.includes('تا تمدید غیرفعال می‌شوند و داده‌ای پاک نمی‌شود'))
  assert.ok(en.includes('`manual` = **Manual**'))
  assert.ok(en.includes('neither is pre-selected'))
  assert.ok(en.includes('pause\n  until renewal and no data is deleted') || en.includes('no data is deleted'))
  assert.ok(readRepo('docs/QUICKSTART-FA.md').includes(
    'curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- install'))
})
