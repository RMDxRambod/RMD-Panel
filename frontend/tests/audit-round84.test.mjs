// Round-84 frontend regressions: monthly panel product
// (duration_months + price_per_user_month), campaign start +
// title cap, coupon max_uses=0 contract, panel trial
// 0=disabled, gateway delete, mini-app panel coupon/due.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  normalizePanelProduct, panelProductEffectivePrice,
  panelProductPreview, panelProductValid, serializePanelProduct,
} from '../src/lib/panelModels.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readRepo = (p) => readFileSync(join(root, '..', p), 'utf8')

test('monthly manual product derives price and validates', () => {
  const p = normalizePanelProduct({
    id: 'm1', billing_mode: 'manual', enabled: true,
    duration_days: 0, duration_months: 2, max_users: 10,
    traffic_cap_gb: 100, price: 60000, price_per_user_month: 3000,
  })
  assert.equal(panelProductEffectivePrice(p), 60000)
  assert.equal(panelProductValid(p), true)
  const wire = serializePanelProduct(p)
  assert.equal(wire.duration_months, 2)
  assert.equal(wire.price_per_user_month, 3000)
  assert.equal(wire.price, 60000)
  assert.match(panelProductPreview(p, false), /2 month/)
  // Monthly pricing without a user cap or months is invalid.
  assert.equal(panelProductValid({ ...p, max_users: 0 }), false)
  assert.equal(panelProductValid({ ...p, duration_months: 0, duration_days: 30 }), false)
})

test('campaign start/title, coupon contract, trial 0, gateway delete in panel', () => {
  const src = read('src/pages/BotWebPanel.tsx')
  assert.match(src, /campaign_starts_at/)
  assert.match(src, /campaign_title"[^>]*maxLength=\{80\}/)
  assert.match(src, /Max uses \(0 = unlimited\)/)
  assert.match(src, /coupon\.kind === 'gift' \? Math\.max\(1/)
  assert.doesNotMatch(src, /Zero is NOT unlimited/)
  assert.match(src, /panel_trial_days"[^>]*min=\{0\}/)
  assert.match(src, /0 = disabled/)
  assert.match(src, /gateway_delete/)
  assert.match(src, /price_per_user_month/)
  assert.match(src, /duration_months/)
})

test('mini-app panel coupon field and real due', () => {
  const page = readRepo('internal/web/sales_miniapp_page.go')
  assert.match(page, /id="panelCoupon"/)
  assert.match(page, /panelCouponCheck/)
  assert.match(page, /product_id:product\.id, coupon_code/)
  assert.match(page, /product\.due \?\? panelListAmount\(\)/)
  assert.match(page, /coupon_code: buying/)
})

test('subscription guide: wait up to a minute after IP registration (portal + host, fa/en)', () => {
  for (const p of ['internal/web/portal_i18n.go', 'panel-host/app.py']) {
    const src = readRepo(p)
    assert.ok(src.includes('بعد از ثبت تا یک دقیقه صبر کن تا روی نود اعمال شود'), `${p} fa guide`)
    assert.ok(src.includes('wait up to a minute for it to reach the node'), `${p} en guide`)
  }
})
