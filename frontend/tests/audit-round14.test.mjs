// Round-fourteen UI regressions (static pins, same style as round13):
// host miniapp English, portal tab contrast, dark-neon clamp, host
// panel bilingual leftovers, server miniapp receipt validation,
// ARIA/keyboard, neutral reseller landing, Unified node suffix,
// portal guide registration secret, brand/slogan truncation.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readRepo = (p) => readFileSync(join(root, '..', p), 'utf8')

test('1 host miniapp: full English by buyer language, rules included', () => {
  const mini = readRepo('panel-host/miniapp.py')
  // Buyer language comes from the bot's stored choice; an English
  // Telegram client seeds it, Persian never overwrites English.
  assert.ok(mini.includes('dns_sales.buyer_lang(conn, self.scope'))
  assert.ok(mini.includes('"lang": dns_sales.buyer_lang('))
  // Rules ride the buyer-text scrub (host/server parity): both the
  // pre-acceptance and full payloads, still in the buyer language.
  assert.equal(mini.split('"rules": dns_sales.scrub_buyer_text(').length - 1, 2)
  assert.ok(mini.includes('dns_sales.rules_text(settings, lang)),'))
  assert.ok(mini.includes('dns_sales.custom_text(settings, key, lang)'))
  // Page strings are bilingual and applied by language.
  assert.ok(mini.includes('serversOn:"Servers: Online"'))
  assert.ok(mini.includes('serversOff:"Servers: Offline"'))
  assert.ok(mini.includes('function applyLang()'))
  assert.ok(mini.includes('document.documentElement.dir=LANG==="en"?"ltr":"rtl"'))
  // Action/error messages localize; unknown Persian never leaks.
  assert.ok(mini.includes('def localize_buyer_text(text, lang):'))
  assert.ok(mini.includes('result["message"] = localize_buyer_text('))
})

test('2 host portal: selected tab text follows accent luminance', () => {
  const app = readRepo('panel-host/app.py')
  assert.ok(app.includes('background:__ACCENT__;color:__ON_ACCENT__}'))
  assert.ok(app.includes('.replace("__ON_ACCENT__", on_accent_color(accent))'))
  assert.ok(app.includes('def on_accent_color(accent):'))
})

test('3 dark custom neon: text/link colour clamped readable', () => {
  const app = readRepo('panel-host/app.py')
  assert.ok(app.includes('def readable_accent_color(accent, bg="#0c0f12"):'))
  assert.ok(app.includes('a{color:__ACCENT_TEXT__}'))
  assert.ok(app.includes('color:var(--neon-text,var(--neon))'))
  const portal = readRepo('internal/web/portal.go')
  assert.ok(portal.includes('func readableAccentText(hex string) string {'))
  assert.ok(portal.includes('";--cyan-text:" + readableAccentText(neon) +'))
  const css = readRepo('web/css/portal.css')
  assert.ok(css.includes('color: var(--cyan-text, var(--cyan));'))
  assert.ok(!css.includes('color: var(--cyan);'))
})

test('4 host panel: neon card, refresh, menu aria, copy feedback bilingual', () => {
  const app = readRepo('panel-host/app.py')
  assert.ok(app.includes('title = "Neon colour" if en else "رنگ نئون"'))
  assert.ok(app.includes('pause = "⏸ Pause auto-refresh" if en'))
  assert.ok(app.includes('live_refresh_html(15, lang)'))
  assert.ok(app.includes('"Menu" if en else "منو"'))
  assert.ok(app.includes("document.documentElement.lang==='en'?'Actions for '"))
  assert.ok(app.includes("en?'✓ Copied':'✓ کپی شد'"))
})

test('5 server miniapp: empty receipt validated with focus + aria-invalid', () => {
  const mini = readRepo('internal/web/sales_miniapp_page.go')
  assert.ok(mini.includes('enterReceipt:"Write the payment receipt."'))
  assert.ok(mini.includes('if (!v){ msg(t("enterReceipt")); el.setAttribute("aria-invalid","true"); el.focus(); return null; }'))
  assert.ok(mini.includes('el.removeAttribute("aria-invalid"); return v;'))
})

test('6 miniapp ARIA/keyboard: labels, sheet name, radiogroups, invalid fields', () => {
  const host = readRepo('panel-host/miniapp.py')
  // Receipt textarea has a real label in both receipt flows.
  assert.equal(host.split('\'<label for="receipt">\'+t("receiptLabel")').length - 1, 2)
  // Sheet aria-label comes from its actual heading.
  assert.ok(host.includes('$("sheetBox").setAttribute("aria-label",'))
  assert.ok(host.includes('heading.textContent.trim():t("dialog")'))
  // Payment methods: roving tabindex + RTL-aware arrows.
  assert.ok(host.includes('tabindex="\'+(m.id===payCtx.method?"0":"-1")'))
  assert.ok(host.includes('const rtl=document.documentElement.dir==="rtl";'))
  assert.ok(host.includes('b.tabIndex=b===el?0:-1;'))
  // Transfer / IP without value or password: focus + aria-invalid.
  assert.ok(host.includes('invalidField("transferTarget",t("enterTransfer"))'))
  assert.ok(host.includes('invalidField("pw-"+id,t("enterIpPassword"))'))
  const server = readRepo('internal/web/sales_miniapp_page.go')
  assert.ok(server.includes('<label for="receipt" data-i18n="receipt"></label>'))
  assert.ok(server.includes('role="radio" tabindex="\'+(p.id===planTabId?"0":"-1")'))
  assert.ok(server.includes('// ArrowLeft moves to the next plan, ArrowRight back.'))
})

test('7 reseller landing: no master slogan or binary mark', () => {
  const landing = readRepo('internal/web/landing.go')
  // Both are stripped/replaced in the reseller branch.
  assert.ok(landing.includes('`<p class="sub">quiet node</p>`, "",'))
  assert.ok(landing.includes('01001000 01111001 01110000 01100101 01110010 01000100 01001110 01010011'))
  assert.ok(landing.includes('`<p class="static-fallback" aria-hidden="true">`+esc+`</p>`,'))
})

test('8 Unified: internal node suffix bilingual', () => {
  const unified = read('src/pages/Unified.tsx')
  assert.ok(unified.includes("L(f, 'پیش‌فرض/داخلی', 'Default/internal')"))
  assert.ok(!unified.includes('(${n.is_internal ? \' (پیش‌فرض/داخلی)\''))
})

test('9 portal guide: registration secret named in the steps fa/en', () => {
  const i18n = readRepo('internal/web/portal_i18n.go')
  assert.ok(i18n.includes('۱. اول رمز ثبت (Registration Secret) را در همین صفحه وارد کن'))
  assert.ok(i18n.includes('1. Enter your registration secret on this page and press “Register my IP” first'))
  assert.ok(i18n.includes('enter your registration secret and press “Register my IP”'))
})

test('10 brand/slogan truncation: wrap + title', () => {
  const host = readRepo('panel-host/miniapp.py')
  assert.ok(host.includes('h1{overflow-wrap:anywhere;word-break:break-word}'))
  assert.ok(host.includes('$("brand").title=data.brand||"";'))
  const layout = read('src/layout/AppLayout.tsx')
  assert.ok(layout.includes("title={slogan || t('nav.masterPanel')}"))
  const css = read('src/styles.css')
  const sub = css.slice(css.indexOf('.rmd-side-brand-sub {'), css.indexOf('.rmd-side-brand-sub {') + 300)
  assert.ok(sub.includes('overflow-wrap: anywhere') || sub.includes('overflow-wrap:anywhere'))
})
