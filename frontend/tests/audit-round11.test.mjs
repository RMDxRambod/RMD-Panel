// Round-eleven frontend/miniapp regressions (static pins, same style as round10).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readGo = (p) => readFileSync(join(root, '..', p), 'utf8')

test('miniapp: card box amount never survives plan/coupon/state change', () => {
  const mini = readGo('internal/web/sales_miniapp_page.go')
  // Every re-render closes the card boxes and clears quoted amounts.
  assert.match(mini, /function hideCardBoxes\(\)\{/)
  assert.match(mini, /\["cardBox","panelCardBox","topupCardBox"\]\.forEach\(id=>\$\(id\)\.classList\.add\("hide"\)\)/)
  assert.match(mini, /\["cardAmount","panelCardAmount","topupCardAmount"\]\.forEach\(id=>\{ \$\(id\)\.textContent=""; \}\)/)
  assert.match(mini, /applyLang\(\);\n  hideCardBoxes\(\);/)
  // Coupon check changes the due: the open card box closes too.
  assert.ok(mini.includes('$("cardBox").classList.add("hide"); $("cardAmount").textContent = "";'))
  // Top-up card box quotes its amount like buy/panel do.
  assert.match(mini, /id="topupCardAmount"/)
  assert.match(mini, /\$\("topupCardAmount"\)\.textContent = amount > 0 \? t\("payableAmount",\{amount:fmt\(amount\)\}\) : "";/)
})

test('miniapp: long brand wraps; empty gift/ticket warn and focus', () => {
  const mini = readGo('internal/web/sales_miniapp_page.go')
  assert.match(mini, /h1\{font-size:19px;margin:4px 0 2px;overflow-wrap:anywhere\}/)
  assert.ok(mini.includes('enterGift:"کد هدیه را وارد کنید."'))
  assert.ok(mini.includes('enterGift:"Enter the gift code."'))
  assert.match(mini, /if \(!\$\("giftCode"\)\.value\.trim\(\)\)\{ msg\(t\("enterGift"\)\); \$\("giftCode"\)\.setAttribute\("aria-invalid","true"\); \$\("giftCode"\)\.focus\(\); return; \}/)
  assert.match(mini, /if \(!text\)\{ msg\(t\("enterTicket"\)\); \$\("ticketText"\)\.setAttribute\("aria-invalid","true"\); \$\("ticketText"\)\.focus\(\); return; \}/)
})

test('portal: long brand title wraps inside the header', () => {
  const css = readGo('web/css/portal.css')
  assert.match(css, /\.title \{[^}]*overflow-wrap: anywhere;/s)
  assert.match(css, /\.brand-text \{\n  min-width: 0;\n  flex: 1 1 auto;\n\}/)
})

test('locale: order/txn/pay kinds are labelled, never raw', () => {
  const locale = read('src/lib/locale.ts')
  for (const frag of [
    "topup: ['Wallet top-up', 'شارژ کیف پول']",
    "panel_wallet: ['Panel wallet charge', 'شارژ کیف پول پنل']",
    "panel_trial: ['Panel trial', 'تست پنل']",
    "gift: ['Gift code', 'کد هدیه']",
    "wallet_card: ['Wallet + card-to-card', 'کیف پول + کارت‌به‌کارت']",
    "wallet_online: ['Wallet + online', 'کیف پول + آنلاین']",
  ]) {
    assert.ok(locale.includes(frag), `locale missing ${frag}`)
  }
})

test('bot panel: broadcast reports queued/dropped and keeps text on drop', () => {
  const panel = read('src/pages/BotWebPanel.tsx')
  assert.match(panel, /vars\.action === 'broadcast_send'/)
  assert.match(panel, /const queued = Number\(r\.result\?\.queued \?\? r\.result\?\.sent \?\? 0\)/)
  assert.match(panel, /const dropped = Number\(r\.result\?\.dropped \?\? 0\)/)
  assert.match(panel, /جا ماندند \(صف پر بود\)/)
  assert.match(panel, /در صف ارسال قرار گرفت؛ تحویل در حال انجام است/)
  // Text clears only when everyone was queued.
  assert.match(panel, /ctx\.doAct\('broadcast_send', \{ audience, text \}, \(r\) => \{ if \(Number\(r\.result\?\.queued \?\? r\.result\?\.sent \?\? 0\) > 0 && Number\(r\.result\?\.dropped \?\? 0\) === 0\) setText\(''\) \}\)/)
  assert.ok(!panel.includes("ctx.doAct('broadcast_send', { audience, text }, () => setText(''))"))
})
