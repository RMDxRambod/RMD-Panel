// Round-thirteen frontend/miniapp/portal regressions (static pins,
// same style as round12).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readGo = (p) => readFileSync(join(root, '..', p), 'utf8')

test('miniapp: panel charge is guarded like the wallet top-up', () => {
  const mini = readGo('internal/web/sales_miniapp_page.go')
  assert.ok(mini.includes('id="panelError" role="alert"'))
  assert.match(mini, /function validatePanel\(\)\{/)
  // Empty or below-minimum disables every panel payment button.
  assert.match(mini, /const bad = !v \|\| \(min > 0 && v < min\);/)
  assert.ok(mini.includes("document.querySelectorAll('[data-pay^=\"panel:\"]').forEach(b=>{ b.disabled = bad; });"))
  assert.ok(mini.includes('panelBad:"مبلغ شارژ پنل باید حداقل {min} باشد."'))
  // Card box and doPay refuse too, not just the buttons.
  assert.match(mini, /if \(!validatePanel\(\)\)\{ msg\(t\("panelBad"/)
  assert.match(mini, /if \(P\.has_panel && !panelRenewMode && P\.min_charge && amount < P\.min_charge\)\{/)
})

test('miniapp: panel-only shop hides the DNS guide and servers card', () => {
  const mini = readGo('internal/web/sales_miniapp_page.go')
  assert.ok(mini.includes('$("guideCard").classList.toggle("hide", dnsOff);'))
  assert.ok(mini.includes('$("serversCard").classList.toggle("hide", dnsOff);'))
  assert.ok(!mini.includes('$("guideCard").classList.toggle("hide", dnsOff && !(S.panel&&S.panel.enabled));'))
})

test('miniapp: long plan/ticket/rules text wraps; button text follows accent', () => {
  const mini = readGo('internal/web/sales_miniapp_page.go')
  assert.ok(mini.includes('.card,.plan>*,#rulesText,#tickets .card div,#subs .card,#txns,#orders{overflow-wrap:anywhere;min-width:0}'))
  assert.ok(mini.includes('.row>*{flex:1;min-width:0}'))
  // Default accent passes with white text; a light custom accent
  // switches the button text to near-black by luminance.
  assert.ok(mini.includes('--accent:#6d4aff;--on-accent:#fff'))
  assert.ok(mini.includes('button{background:var(--accent);color:var(--on-accent);'))
  assert.ok(mini.includes('document.documentElement.style.setProperty("--on-accent",'))
})

test('portal: faint dark text and theme preview gradient are honest', () => {
  const css = readGo('web/css/portal.css')
  assert.ok(css.includes('--ink-faint: #8b9bb4;'))
  assert.ok(!css.includes('--ink-faint: #64748b;'))
  const themes = read('src/pages/Themes.tsx')
  assert.ok(themes.includes("background: 'linear-gradient(135deg, var(--cyan), var(--cyan-deep))'"))
  assert.ok(themes.includes("onAccentText(style.accent) === '#041016' ? mix(style.accent, 'white', 78) : mix(style.accent, 'black', 68)"))
})

test('bot texts card: channel id is actually saved', () => {
  const section = read('src/pages/settings/panelSections/SalesBotSection.tsx')
  const saveConfig = section.slice(section.indexOf('const saveConfig'))
  assert.ok(saveConfig.includes('channel_id: botChannel,'))
  // Allowed-plan chip announces its pressed state and its active
  // text follows the custom neon.
  assert.ok(section.includes('aria-pressed={p.profile_plan === x}'))
  assert.ok(section.includes("color: active ? 'var(--on-neon, #02141a)' : 'inherit',"))
})

test('bot panel: Field labels the control, not the wrapper', () => {
  const panel = read('src/pages/BotWebPanel.tsx')
  assert.ok(panel.includes("{ 'aria-labelledby': id }"))
  assert.ok(panel.includes('<span id={id}>'))
  assert.ok(!panel.includes('htmlFor={id}'))
  assert.ok(!panel.includes("{ id: (children.props as { id?: string }).id ?? id }"))
})

test('bot panel: broadcast/bulk confirms name audience, count and total', () => {
  const panel = read('src/pages/BotWebPanel.tsx')
  assert.ok(panel.includes('const recipientCount = audience === \'buyers\''))
  assert.ok(panel.includes('مخاطب: ${audienceLabel} — ${fmt(ctx.fa, recipientCount)} گیرنده.'))
  assert.ok(panel.includes('title={L(`Send now? ${audienceLine}`, `همین حالا ارسال شود؟ ${audienceLine}`)}'))
  // Zero-delay scheduling confirms as an immediate send.
  assert.ok(panel.includes('تأخیر صفر است؛ پیام همین حالا ارسال می‌شود، نه بعداً.'))
  assert.ok(panel.includes("ctx.doAct('broadcast_schedule', { audience, text, delay_hours: delay }"))
  // Bulk: non-blocked count, mode, total charge, subscription count.
  assert.ok(panel.includes('const bulkUsers = d.users.filter((u: any) => !u.blocked)'))
  assert.ok(panel.includes('مجموع ${fmt(ctx.fa, bulk.amount * bulkUsers.length)} تومان'))
  assert.ok(panel.includes('تمدید ${fmt(ctx.fa, bulkSubs)} اشتراک'))
})

test('bot panel: gift max-uses label matches server behaviour', () => {
  // Round 84 unified contract: percent/fixed 0 = unlimited,
  // gift 0 -> 1 (never unlimited money).
  const panel = read('src/pages/BotWebPanel.tsx')
  assert.ok(panel.includes("label={L('Max uses (0 = unlimited)', 'سقف استفاده (۰ = نامحدود)')}"))
  assert.ok(panel.includes('برای کد درصدی/ثابت، ۰ یعنی نامحدود. کد هدیه پول است؛ صفر آن ۱ ذخیره می‌شود'))
  assert.ok(panel.includes('value={coupon.max_uses ?? 0} min={0}'))
  assert.ok(panel.includes("coupon.kind === 'gift' ? Math.max(1"))
  assert.ok(panel.includes('تعهد کد هدیه:'))
})

test('frontend contrast: light status, custom neon menu and skip-link', () => {
  const styles = read('src/styles.css')
  for (const c of ['#047857', '#b91c1c', '#4b5563', '#92400e']) assert.ok(styles.includes(`color: ${c};`), c)
  assert.ok(styles.includes('color:var(--on-neon,#041016)'))
  assert.ok(styles.includes('outline:2px solid var(--neon-text,#22d3ee)'))
  assert.ok(styles.includes('.card-columns{display:grid;'))
  const theme = read('src/theme.tsx')
  // Round 19: shared clamped text colour; dead dark-item tokens gone.
  assert.ok(theme.includes('const text = linkColorFor(mode, neon)'))
  assert.ok(theme.includes('itemSelectedColor: text'))
  assert.ok(!/darkItem\w+:/.test(theme))
  assert.ok(theme.includes("setProperty('--on-neon', onAccentText(neon))"))
  assert.ok(theme.includes("setProperty('--neon-text', linkColorFor(mode, neon))"))
})

test('round13 misc: update tab, expiry column, switches, access card, admins, LDAP, backup', () => {
  const update = read('src/pages/settings/UpdateTab.tsx')
  assert.ok(update.includes("checkedChildren={i18n.language === 'fa' ? 'خودکار' : 'Auto'}"))
  assert.ok(update.includes("i18n.language === 'fa' ? 'بازگردانی نسخهٔ قبلی' : 'Rollback'"))
  assert.ok(!update.includes('checkedChildren="Auto"'))
  assert.ok(!update.includes('`Previous: ${settings.data.previous_version}`'))

  const unified = read('src/pages/Unified.tsx')
  assert.ok(unified.includes("title: L(f, 'انقضا', 'Expiry'),"))
  assert.ok(unified.includes('aria-label={L(f, `فعال بودن DoH نود ${g.name}`'))
  assert.ok(unified.includes('aria-label={L(f, `فعال بودن DoT نود ${g.name}`'))

  const general = read('src/pages/settings/GeneralTab.tsx')
  assert.ok(general.includes("flexWrap: 'wrap', minWidth: 0"))
  assert.ok(general.includes("flex: '1 1 220px', minWidth: 0"))

  const admins = read('src/pages/settings/panelSections/AdminsSection.tsx')
  assert.ok(admins.includes("r === 'viewer' ? L('Viewer', 'مشاهده‌گر')"))
  assert.ok(admins.includes("aria-label={`${L('Role of', 'نقش')} ${a.username}`}"))
  assert.ok(admins.includes("aria-label={`${L('Enabled', 'فعال بودن')} ${a.username}`}"))
  assert.ok(!admins.includes("label: r }))}"))

  const security = read('src/pages/settings/SecurityTab.tsx')
  assert.ok(security.includes("const urlMissing = f.enabled && f.url.trim() === ''"))
  assert.ok(security.includes('disabled={urlBad || urlMissing}'))
  assert.ok(read('src/i18n/panelPages.ts').includes('ldapUrlRequired'))

  const backup = read('src/pages/settings/panelSections/BackupSection.tsx')
  assert.ok(backup.includes('const bbUnsaved ='))
  assert.ok(backup.includes('disabled={sendNow.isPending || !!bbNotReady}'))
  assert.ok(backup.includes('تغییر ذخیره‌نشده دارید؛ اول ربات بکاپ را ذخیره کنید'))
})
