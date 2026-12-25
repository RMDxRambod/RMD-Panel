// Round-seventeen UI regressions (server panel frontend): PAYG
// reseller initial balance + honest delivery, product/PAYG draft
// surviving tab switches, reinstall modal never showing the
// previous request's outcome, honest ACME/update-directive
// messages, master-node validation + Own-mode selector off +
// gateway status in options, decimal amounts/sales-cap rejected
// with precision + inline price error, node status/reinstall in
// the mobile first viewport, switch captions not a second
// stateless button, raw neon not used for chart/avatar text.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  isFreshReinstallView, nodeReinstallView,
} from '../src/lib/nodeReinstall.ts'
import { newPanelProduct, panelProductValid } from '../src/lib/panelModels.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const unified = read('src/pages/Unified.tsx')
const bot = read('src/pages/BotWebPanel.tsx')

test('1 PAYG reseller: initial balance field, default min charge, credited at create', () => {
  assert.ok(unified.includes('name="initial_balance"'))
  assert.ok(unified.includes('موجودی اولیهٔ کیف پول پنل (تومان)'))
  // Default = minimum charge, like the host panel.
  assert.ok(unified.includes("initial_balance: mode === 'payg' ? (data.data?.payg?.min_charge ?? 0) : null"))
  // Backend create has no balance field: credit via admin wallet,
  // idempotent order id, only for a positive PAYG initial balance.
  assert.ok(unified.includes("billingMode === 'payg' && typeof initialBalance === 'number' && initialBalance > 0"))
  assert.ok(unified.includes('`/api/resellers/${row.id}/wallet`'))
  assert.ok(unified.includes("kind: 'panel_create'"))
  assert.ok(unified.includes('order_id: `admin-create:${row.id}`'))
  // Decimal/negative initial balance blocked before any request.
  assert.ok(unified.includes('Number.isInteger(initialBalance)'))
})

test('1b delivery card states balance outcome and next charge step', () => {
  // Credited.
  assert.ok(unified.includes('موجودی اولیهٔ ${fmtNum(f, created.initialBalance)} تومان به کیف پول پنل شارژ شد'))
  // Zero: honest zero + paused + next step with min charge.
  assert.ok(unified.includes('موجودی اولیه صفر است؛ پنل تا شارژ کیف پول متوقف می‌ماند'))
  assert.ok(unified.includes('قدم بعدی: پیش از فرستادن اطلاعات ورود، کیف پول پنل را دست‌کم'))
  // Credit failed after create: reseller exists, balance zero.
  assert.ok(unified.includes('نماینده ساخته شد، ولی شارژ موجودی اولیهٔ'))
  assert.ok(unified.includes('موجودی فعلی صفر است'))
  // Next-step button opens the wallet charge for that reseller.
  assert.ok(unified.includes('قدم بعدی: شارژ کیف پول پنل'))
  assert.ok(unified.includes('setWalletFor(created.row)'))
})

test('2 product/PAYG draft survives tab switches', () => {
  // Draft state is page-level, not inside a tab component.
  assert.ok(bot.includes('const [paygDraft, setPaygDraft] = useState<any>(null)'))
  assert.ok(bot.includes('const [paygDirty, setPaygDirty] = useState(false)'))
  assert.ok(bot.includes('if (panel.data && !paygDirty) setPaygDraft(panel.data.payg ?? null)'))
  // usePayg no longer owns/reseeds local state.
  assert.ok(!bot.includes('const [payg, setPaygState] = useState<any>(null)'))
  assert.ok(bot.includes('const p = ctx.paygDraft ?? ctx.d.payg ?? {}'))
  // Only a successful save clears the draft.
  assert.ok(bot.includes('ctx.clearPaygDraft(r.panel?.payg ?? payload)'))
  // Unsaved warning is derived, so it reappears on return to the tab.
  assert.ok(bot.includes('const productsDirty ='))
  assert.ok(bot.includes('JSON.stringify(normalizePanelProducts(ctx.d.payg?.panel_products).map(serializePanelProduct))'))
  assert.ok(!bot.includes('setProductsDirty'))
  assert.ok(bot.includes('با جابه‌جایی تب هم نگه داشته می‌شوند'))
})

test('3 reinstall modal never shows previous request outcome', () => {
  const prev = nodeReinstallView({
    reinstall_status: 'succeeded', reinstall_message: 'done',
    reinstall_requested_at: 100, reinstall_updated_at: 200,
  })
  // Identical cached view = stale previous outcome, not fresh.
  assert.equal(isFreshReinstallView(prev, prev), false)
  assert.equal(isFreshReinstallView({ ...prev }, prev), false)
  // New request stamp / update stamp / phase change = fresh.
  assert.equal(isFreshReinstallView({ ...prev, phase: 'pending', requestedAt: 300 }, prev), true)
  assert.equal(isFreshReinstallView({ ...prev, updatedAt: 201 }, prev), true)
  assert.equal(isFreshReinstallView({ ...prev, phase: 'pending', message: '' }, prev), true)
  assert.equal(isFreshReinstallView(prev, null), true)
  // Wiring: baseline frozen at submit, waiting state until fresh.
  assert.ok(unified.includes('setReinstallBaseline(nodeReinstallView(reinstallLive ?? reinstallFor))'))
  assert.ok(unified.includes('isFreshReinstallView(nodeReinstallView(reinstallLive), reinstallBaseline)'))
  assert.ok(unified.includes('درخواست ثبت شد؛ منتظر وضعیت تازه از سرور…'))
  assert.ok(unified.includes('وضعیت درخواست قبلی اینجا نشان داده نمی‌شود'))
})

test('4 ACME and update directive: recorded, applies next heartbeat', () => {
  assert.ok(unified.includes("vars.action === 'acme-set'"))
  assert.ok(unified.includes('درخواست گواهی ثبت شد؛ صدور/تمدید در heartbeat بعدی روی خود نود انجام می‌شود'))
  assert.ok(unified.includes("vars.action === 'update-directive'"))
  assert.ok(unified.includes('دستور آپدیت ثبت شد؛ نود در heartbeat بعدی آن را می‌گیرد'))
  // Neither falls through to the generic done toast: both branches
  // precede it in the same chain.
  const acme = unified.indexOf("vars.action === 'acme-set'")
  const done = unified.indexOf("else message.success(L(f, 'انجام شد', 'Done'))")
  assert.ok(acme > 0 && done > acme)
})

test('5 master reseller needs allowed nodes; Own selector off; status in options', () => {
  assert.ok(unified.includes("values.node_mode === 'master' && allowedNodeIds.length === 0"))
  assert.ok(unified.includes('حالت «نودهای مستر» دست‌کم یک نود مجاز می‌خواهد'))
  assert.ok(unified.includes("disabled={watchedNodeMode !== 'master'}"))
  assert.ok(unified.includes("allowed_node_ids: values.node_mode === 'master' ? allowedNodeIds : []"))
  // Gateway status rides in every option label.
  assert.ok(unified.includes('gatewayStatusText(g)'))
  assert.ok(unified.includes("label: `${g.name} / ${n.name}"))
  for (const t of ['در انتظار تأیید', 'رد شده', 'غیرفعال', 'آنلاین', 'آفلاین']) {
    assert.ok(unified.includes(t), t)
  }
})

test('6 decimal amounts and sales cap rejected; inline decimal price error', () => {
  // Product price validity is integer-only in the model…
  const manual = { ...newPanelProduct('manual'), duration_days: 30, max_users: 5, traffic_cap_gb: 0, price: 1500.5 }
  assert.equal(panelProductValid(manual), false)
  assert.equal(panelProductValid({ ...manual, price: 1500 }), true)
  // …with precision on the field and an inline error beside it.
  assert.ok(bot.includes('قیمت باید عدد صحیح تومان باشد؛ قیمت اعشاری پذیرفته نمی‌شود.'))
  assert.ok(bot.includes('!Number.isInteger(x.price)'))
  // PAYG numeric block (sales cap + amounts): precision + integer gate.
  assert.ok(bot.includes('مبلغ‌ها و سقف فروش پنل باید عدد صحیح نامنفی باشند'))
  assert.ok(bot.includes("numericKeys.some((k) => typeof p[k] !== 'number' || !Number.isInteger(p[k])"))
  // Shop numeric component and reseller PAYG/wallet/initial fields.
  assert.ok(bot.includes('step={1}\n        precision={0}'))
  assert.ok(unified.includes('مبلغ‌ها و سقف فروش باید عدد صحیح نامنفی باشند؛ مبلغ اعشاری پذیرفته نمی‌شود'))
  assert.ok((unified.match(/precision=\{0\}/g) ?? []).length >= 8)
  // Plan price in the sales-bot section too.
  const sales = read('src/pages/settings/panelSections/SalesBotSection.tsx')
  assert.ok(sales.includes('!Number.isInteger(p.price)'))
  assert.ok(sales.includes('قیمت اعشاری پذیرفته نمی‌شود'))
})

test('7 narrow mobile: node status and reinstall in first column', () => {
  assert.ok(unified.includes('className="node-mobile-summary"'))
  const summary = unified.slice(unified.indexOf('node-mobile-summary'), unified.indexOf('node-mobile-summary') + 400)
  assert.ok(summary.includes('statusTag(g)'))
  assert.ok(summary.includes('reinstallButton(g)'))
  const css = read('src/styles.css')
  assert.ok(css.includes('.node-mobile-summary{display:none}'))
  assert.ok(css.includes('.node-mobile-summary{display:flex'))
  // Secondary columns hide below md; status/actions never do.
  for (const title of ['دامنه / IP', 'نسخه', 'مصرف', 'نودها']) {
    const line = unified.split('\n').find((l) => l.includes(`'${title}'`) && l.includes('title:'))
    assert.ok(line && line.includes("responsive: ['md']"), title)
  }
})

test('8 switch captions are not a second stateless button', () => {
  for (const f of [
    'src/pages/BotWebPanel.tsx',
    'src/components/CapInput.tsx',
    'src/pages/ApiGateway.tsx',
    'src/pages/settings/panelSections/SalesBotSection.tsx',
  ]) {
    const src = read(f)
    assert.ok(!/<button[^>]*tabIndex=\{-1\}/.test(src), f)
    assert.ok(src.includes('aria-hidden="true"'), f)
  }
  // The switch itself keeps label (and thus state) for AT.
  assert.ok(bot.includes('<Switch checked={v} onChange={(x) => ctx.set({ [k]: x })} aria-label={label} />'))
})

test('9 chart and avatar use --neon-text, not raw neon', () => {
  const overview = read('src/pages/Overview.tsx')
  assert.ok(overview.includes('stroke="var(--neon-text, #22d3ee)"'))
  assert.ok(overview.includes('fill="var(--neon-text, #22d3ee)"'))
  assert.ok(!overview.includes('var(--neon,'))
  const layout = read('src/layout/AppLayout.tsx')
  assert.ok(layout.includes("color: 'var(--neon-text, #22d3ee)'"))
  assert.ok(!layout.includes("color: 'var(--neon,"))
  const clients = read('src/pages/Clients.tsx')
  assert.ok(clients.includes("'var(--neon-text, #22d3ee)'"))
})
