// Round-fifteen UI regressions (static pins, same style as round14):
// late-mounted tables, theme file import race, brand reset seed,
// disabled webhook ping, honest DoH/DoT message, forced-join
// readiness, mobile pagination focus, log tag explanations,
// landing scroll/Persian fallback, portal unlimited meter and
// subtitle direction, miniapp coupon rejection, dark accent
// derivation, tab-bar height sync.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readRepo = (p) => readFileSync(join(root, '..', p), 'utf8')

test('1 late-mounted tables become focusable scroll regions', () => {
  const layout = read('src/layout/AppLayout.tsx')
  assert.ok(layout.includes('new MutationObserver('))
  assert.ok(layout.includes("observer.observe(document.body, { childList: true, subtree: true })"))
  assert.ok(layout.includes('requestAnimationFrame(() => { queued = false; decorate() })'))
  assert.ok(layout.includes('return () => observer.disconnect()'))
})

test('2 theme file load disabled while import pending, read errors shown', () => {
  const themes = read('src/pages/Themes.tsx')
  assert.ok(themes.includes('disabled={act.isPending || themes.isLoading}\n                beforeUpload='))
  assert.ok(themes.includes('<Button disabled={act.isPending || themes.isLoading}>'))
  assert.ok(themes.includes('if (act.isPending) return false'))
  assert.ok(themes.includes("setContent(await file.text())"))
  assert.ok(themes.includes("L('Theme file could not be read', 'فایل تم خوانده نشد')"))
})

test('3 brand reset lands picker on the active colour', () => {
  const brand = read('src/pages/settings/panelSections/BrandSection.tsx')
  assert.ok(brand.includes("saveBrand.mutate({ neon_color: '' }, {"))
  assert.ok(brand.includes('onSuccess: (b) => setNeon(b.customer_neon_color || b.neon_color || b.default_neon_color)'))
})

test('4 disabled webhook test ping is disabled with explanation', () => {
  const api = read('src/pages/ApiGateway.tsx')
  assert.ok(api.includes('disabled={act.isPending || !h.enabled}'))
  assert.ok(api.includes("L('Enable to test', 'برای تست فعال کنید')"))
  assert.ok(api.includes('if (!act.isPending && h.enabled) act.mutate'))
})

test('5 DoH/DoT success message is honest about next connection', () => {
  const unified = read('src/pages/Unified.tsx')
  assert.ok(unified.includes("vars.action.startsWith('doh-') || vars.action.startsWith('dot-')"))
  assert.ok(unified.includes('ثبت شد؛ در اتصال بعدی نود اعمال می‌شود و ممکن است ناموفق باشد'))
  assert.ok(unified.includes("Saved; it applies on the node’s next connection and may still fail"))
})

test('6 no forced-join channel is neutral Not set, not green Ready', () => {
  const bot = read('src/pages/BotWebPanel.tsx')
  assert.ok(bot.includes('Array<[boolean | null, string, string]>'))
  assert.ok(bot.includes('!joinChannels.some((c) => c.enabled)'))
  assert.ok(bot.includes("ok === null ? L('Not set', 'تنظیم نشده')"))
  assert.ok(bot.includes("color={ok === null ? 'default' : ok ? 'green' : 'red'}"))
})

test('7 mobile client pagination returns scroll and focus to list top', () => {
  const clients = read('src/pages/Clients.tsx')
  assert.ok(clients.includes('const changeMobilePage = (page: number) => {'))
  assert.ok(clients.includes("mobileListRef.current?.scrollIntoView({ block: 'start' })"))
  assert.ok(clients.includes('mobileListRef.current?.focus({ preventScroll: true })'))
  assert.ok(clients.includes('onChange={changeMobilePage}'))
  assert.ok(clients.includes('ref={mobileListRef} tabIndex={-1}'))
})

test('8 log tags focusable with Persian explanations', () => {
  const logs = read('src/pages/Logs.tsx')
  assert.ok(logs.includes('<Tag color="cyan" tabIndex={0} aria-label='))
  assert.ok(logs.includes("aria-label={d ? `${t(`logs.tag.${d}`)}: ${t(`logs.tip.${d}`)}` : q.action}"))
  const i18n = read('src/i18n/logs.ts')
  for (const fa of ['PROXY · پراکسی', 'DIRECT · مستقیم', 'BLOCK · مسدود', 'CACHED · کش', 'REFUSED · ردشده', 'CUSTOM · دستی'])
    assert.ok(i18n.includes(fa), fa)
})

test('9 landing long brand scrolls; Persian fallback not disconnected', () => {
  const landing = readRepo('internal/web/landing.go')
  assert.ok(!landing.includes('overflow: hidden;'))
  assert.ok(landing.includes('overflow-x: hidden;'))
  assert.ok(landing.includes('margin: auto;'))
  assert.ok(landing.includes('"letter-spacing: .2em;", "letter-spacing: normal;",'))
  assert.ok(landing.includes('"word-break: break-all;", "word-break: normal; overflow-wrap: anywhere;",'))
})

test('10 portal unlimited meter has no numeric aria value', () => {
  const portal = readRepo('internal/web/portal.go')
  assert.ok(portal.includes('TrafficUnlimited bool'))
  assert.ok(portal.includes('data.TrafficUnlimited = limitGB <= 0'))
  assert.ok(portal.includes('{{- if .TrafficUnlimited}}'))
  assert.ok(portal.includes('aria-valuetext="{{.T.Unlimited}}"'))
})

test('11 portal Persian subtitle inherits RTL direction', () => {
  const css = readRepo('web/css/portal.css')
  const sub = css.slice(css.indexOf('.subtitle.mono {'), css.indexOf('.subtitle.mono {') + 200)
  assert.ok(sub.includes('direction: inherit;'))
  assert.ok(sub.includes('text-align: start;'))
})

test('12 rejected coupon re-check clears previous discount', () => {
  const mini = readRepo('internal/web/sales_miniapp_page.go')
  const at = mini.indexOf('A rejected re-check must not keep the previous discount')
  assert.ok(at > 0)
  const branch = mini.slice(at, at + 500)
  assert.ok(branch.includes('currentDue = null;'))
  assert.ok(branch.includes('$("dueLine").textContent = "";'))
  assert.ok(branch.includes('$("payButtons").innerHTML = payButtonsHTML("buy"); bindPay();'))
})

test('13 dark accent derives a readable line/outline colour', () => {
  const mini = readRepo('internal/web/sales_miniapp_page.go')
  assert.ok(mini.includes('--accent-line:#9d85ff'))
  assert.ok(mini.includes('.plan.sel{border-color:var(--accent-line)}'))
  assert.ok(mini.includes('outline:2px solid var(--accent-line)'))
  assert.ok(mini.includes('.banner{border:1px solid var(--accent-line);'))
  assert.ok(mini.includes('setProperty("--accent-line",'))
  assert.ok(mini.includes('(lumOf(rgb)+0.05)/0.054 < 3'))
  assert.ok(!mini.includes('outline:2px solid var(--accent)'))
})

test('14 tab bar height drives body bottom padding', () => {
  const mini = readRepo('internal/web/sales_miniapp_page.go')
  assert.ok(!mini.includes('calc(84px + env(safe-area-inset-bottom))'))
  assert.ok(mini.includes('calc(14px + var(--tabs-h))'))
  assert.ok(mini.includes('function syncTabsPad(){'))
  assert.ok(mini.includes('tabs.offsetHeight+"px"'))
  assert.ok(mini.includes('window.addEventListener("resize", syncTabsPad);'))
  assert.ok(mini.includes('.tabs button{background:transparent;color:var(--muted);margin:0;border-radius:8px;flex:1;min-width:0;'))
})
