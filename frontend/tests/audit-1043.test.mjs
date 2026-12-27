// Audit 1043 frontend regressions (1.0.43): PAYG display price zeroed,
// DoH tokens editable before load, fake "Saved" toasts for test actions,
// unsaved shop edits discarded by any action, multi-IP users losing IPs,
// logo preview behind auth, destructive actions without confirmation,
// refetch wiping typing, duplicate save buttons, silent load failures,
// key rotation without warning, closable pending modals, stale modal
// state, unchecked downloads, UTC campaign end, unchecked copies,
// sales/backup forms saving empty values, benchmark/unknown-status
// lies, cert polling on error, language revert, role gating and
// mobile overflow. Static source pins, same style as audit-1042.
//
// Run: node --test tests/audit-1043.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const unified = read('src/pages/Unified.tsx')
const network = read('src/pages/settings/NetworkTab.tsx')
const bot = read('src/pages/BotWebPanel.tsx')
const clientForm = read('src/pages/clients/ClientFormModal.tsx')
const clients = read('src/pages/Clients.tsx')
const subscription = read('src/pages/settings/SubscriptionTab.tsx')
const security = read('src/pages/settings/SecurityTab.tsx')
const brand = read('src/pages/settings/panelSections/BrandSection.tsx')
const backup = read('src/pages/settings/panelSections/BackupSection.tsx')
const salesBot = read('src/pages/settings/panelSections/SalesBotSection.tsx')
const admins = read('src/pages/settings/panelSections/AdminsSection.tsx')
const apiGuide = read('src/pages/settings/panelSections/ApiGuideSection.tsx')
const overview = read('src/pages/Overview.tsx')
const themes = read('src/pages/Themes.tsx')
const apiGateway = read('src/pages/ApiGateway.tsx')
const policies = read('src/pages/Policies.tsx')
const logs = read('src/pages/Logs.tsx')
const certs = read('src/pages/settings/CertificatesTab.tsx')
const general = read('src/pages/settings/GeneralTab.tsx')
const statsTab = read('src/pages/settings/StatsTab.tsx')
const updateTab = read('src/pages/settings/UpdateTab.tsx')
const updateBanner = read('src/layout/UpdateBanner.tsx')
const reauth = read('src/components/ReauthModal.tsx')
const app = read('src/App.tsx')
const layout = read('src/layout/AppLayout.tsx')
const panel = read('src/lib/panel.ts')

test('1. PAYG save keeps display_dns_price, locked until loaded, reseeds fresh', () => {
  assert.match(unified, /<Form\.Item name="display_dns_price"/)
  // Round 3: merge over a fresh re-read, not the page-load snapshot.
  assert.match(unified, /\{ \.\.\.fresh\.payg, \.\.\.values \}/)
  assert.match(unified, /disabled=\{!data\.data\?\.payg\}/)
  assert.match(unified, /disabled=\{!data\.data\?\.payg \|\| savePayg\.isPending\}/)
  assert.match(unified, /useSeedOnStoredChange\(\s*\(data\.data\?\.payg/)
  assert.doesNotMatch(unified, /initialValues=\{data\.data\?\.payg\}/)
})

test('2. DoH tokens locked on load/error/pending with retry alert', () => {
  assert.match(network, /const locked = access\.isLoading \|\| access\.isError \|\| !access\.data \|\| save\.isPending/)
  assert.match(network, /<LoadError error=\{access\.error\} onRetry=\{\(\) => void access\.refetch\(\)\}/)
  assert.match(network, /disabled=\{locked \|\| !value\.trim\(\)\}/)
  assert.match(network, /okButtonProps=\{\{ danger: true, loading: save\.isPending, disabled: locked \}\}/)
})

test('3. join/report/gateway show real results, not fake Saved', () => {
  assert.match(bot, /vars\.action === 'join_test'/)
  assert.match(bot, /r\.result\?\.results/)
  assert.match(bot, /vars\.action === 'report_now'/)
  assert.match(bot, /r\.result\?\.sent/)
  assert.match(bot, /vars\.action === 'gateway_test'/)
  assert.match(bot, /r\.result\?\.pay_url/)
  assert.match(bot, /گزارش روزانه ارسال نشد/)
})

test('4. shopDirty only resets after save_shop success', () => {
  assert.match(bot, /if \(vars\.action === 'save_shop'\) shopDirty\.current = false/)
  assert.equal(bot.split('shopDirty.current = false').length - 1, 1)
})

test('5. multi-IP edit omits allowed_ip untouched; every IP removable', () => {
  assert.match(clientForm, /ips\.length > 1 && !ipTouched \? \{\} : \{ allowed_ip:/)
  assert.match(clients, /ips\.map\(\(ip\) => \(\{\s*key: `removeip-\$\{ip\}`/)
  assert.doesNotMatch(clients, /a\.removeIp\(c, ips\[0\]\)/)
  assert.match(clientForm, /\(client\?\.allowed_ips \?\? \[\]\)\.join\(', '\)/)
})

test('6. subscription logo preview uses public /sub-logo', () => {
  assert.match(subscription, /src=\{`\/sub-logo\?v=\$\{logoVer\}`\}/)
  assert.doesNotMatch(subscription, /src=\{`\$\{api\('\/api\/settings\/subscription\/logo'\)\}/)
})

test('7. destructive/wallet actions confirm with target and lock', () => {
  assert.match(admins, /Delete admin/)
  assert.match(admins, /مدیر «\$\{a\.username\}» حذف شود/)
  assert.match(bot, /کوپن «\$\{c\.code\}» حذف شود/)
  assert.match(bot, /تیکت #\$\{t\.id\}/)
  assert.match(bot, /مسدود کردن/)
  assert.match(bot, /شارژ.*۱۰٬۰۰۰ تومان/)
  assert.match(unified, /کیف پول «\$\{walletFor\?\.username/)
  assert.match(unified, /حذف نماینده «\$\{r\.username\}»/)
  for (const src of [bot, unified, admins]) {
    assert.match(src, /okButtonProps=\{\{[^}]*disabled: (ctx\.busy|walletMove\.isPending|remove\.isPending|adminAct\.isPending)/)
  }
})

test('8. refetch does not wipe typing (per-field seeding)', () => {
  assert.match(panel, /export function useSeedOnStoredChange/)
  assert.match(panel, /seeded\.current\[key\] !== value/)
  for (const src of [security, subscription, brand, backup]) {
    assert.match(src, /useSeedOnStoredChange\(/)
  }
  assert.doesNotMatch(security, /useEffect\(\(\) => setUsername/)
  assert.doesNotMatch(subscription, /\}, \[sub\]\)/)
  assert.doesNotMatch(brand, /\}, \[brand\.data\]\)/)
  assert.doesNotMatch(backup, /\}, \[backupBot\.data\]\)/)
})

test('9. one save per card; payg state refreshed after save', () => {
  assert.equal(bot.split("L('Save all', 'ذخیره همه')").length - 1, 2)
  assert.doesNotMatch(bot, /Save sell mode|Save panel pricing|Save alert/)
  assert.match(bot, /await ctx\.actAsync\('save_shop', ctx\.shop, true\)/)
  assert.match(bot, /const r = await ctx\.actAsync\('save_payg', payload, true\)/)
  // Round 17: draft is page-level; a successful save reseeds it
  // from the fresh server payg and clears the dirty flag.
  assert.match(bot, /ctx\.clearPaygDraft\(r\.panel\?\.payg \?\? payload\)/)
})

test('10. load failures show retry alerts, counters are dashes', () => {
  assert.match(overview, /clients\.data \? String\(userCount\) : '—'/)
  assert.match(overview, /<LoadError error=\{clients\.error\}/)
  assert.match(unified, /<LoadError error=\{gateways\.error\}/)
  assert.match(unified, /<LoadError error=\{data\.error\}/)
  assert.match(themes, /<LoadError error=\{themes\.error\}/)
  assert.match(apiGateway, /<LoadError error=\{keys\.error\}/)
  assert.match(apiGateway, /<LoadError error=\{hooks\.error\}/)
  assert.match(admins, /<LoadError error=\{admins\.error\}/)
  assert.match(apiGuide, /<LoadError error=\{bot\.error\}/)
  assert.doesNotMatch(apiGuide, /if \(!bot\.data\?\.api_guide_fa\) return null/)
})

test('11. key/secret rotation warns of immediate invalidation', () => {
  assert.match(apiGateway, /The old key stops working immediately/)
  assert.match(apiGateway, /کلید قبلی همین حالا از کار می‌افتد/)
  assert.match(apiGateway, /The old secret stops working immediately/)
  // master key rotation has onError
  const rotate = apiGateway.slice(apiGateway.indexOf('const rotate'), apiGateway.indexOf('if (error && !cfg)'))
  assert.match(rotate, /onError: \(e\) => void message\.error/)
})

test('12. pending modals cannot be closed', () => {
  for (const src of [clientForm, unified, apiGateway, reauth]) {
    assert.match(src, /closable=\{!/)
    assert.match(src, /maskClosable=\{!/)
    assert.match(src, /keyboard=\{!/)
  }
})

test('13. stale modal state resets', () => {
  assert.match(clientForm, /seededFor\.current = null\s*setSecret\(''\)/)
  assert.match(clients, /setSecretShown\(false\); setCreated\(c\)/)
  assert.match(unified, /walletForm\.resetFields\(\); setWalletFor\(r\)/)
  assert.match(unified, /nodeForm\.resetFields\(\); setNodeFor\(g\)/)
  assert.match(updateBanner, /setPassword\(''\)\s*setCode\(''\)/)
  assert.match(bot, /ticket_reply.*setReply/)
  assert.match(bot, /broadcast_send.*setText\(''\)/)
  assert.match(bot, /save_gateway.*setFields\(\{\}\)/)
  assert.match(apiGateway, /setEditSecret\(''\); setEditing\(null\)/)
})

test('14. downloads check res.ok, toast and lock; backup pass cleared', () => {
  assert.match(bot, /if \(!res\.ok\)/)
  assert.match(bot, /CSV download failed/)
  assert.match(bot, /disabled=\{csvBusy\}/)
  // Sales backup export is reauth-gated now; errors show in ReauthModal.
  assert.match(bot, /action: 'backup_export',\s*data: \{ \.\.\.r \}/)
  assert.match(backup, /if \(!res\.ok\)/)
  assert.match(backup, /setBackupPass\(''\)/)
  assert.match(backup, /disabled=\{exportBusy\}/)
})

test('15. campaign end uses local time', () => {
  assert.match(bot, /value=\{unixToLocalInput\(ctx\.shop\.campaign_ends_at\)\}/)
  assert.doesNotMatch(bot, /campaign_ends_at \* 1000\)\.toISOString/)
})

test('16. copies check result; secret never toasted', () => {
  for (const src of [network, themes, layout, clients, clientForm]) {
    assert.match(src, /if \(await copyText\(|await copyText\([^)]*\)\) \?/)
  }
  assert.doesNotMatch(clients, /message\.error\(text\)/)
  assert.match(clients, /message\.error\(t\('shared\.copyFailed'\)\)/)
})

test('17. sales bot locked until loaded; plans save sends plans + stored enabled', () => {
  assert.match(salesBot, /<fieldset disabled=\{!bot\.data\}/)
  assert.match(salesBot, /<LoadError error=\{bot\.error\}/)
  const plansSave = salesBot.slice(salesBot.indexOf('// Plans plus the stored enabled state'))
  // Round 3: missing enabled reads as false server-side, so the
  // stored flag rides along; channel/config stay out.
  assert.match(plansSave, /saveBot\.mutate\(\{\s*enabled,\s*plans:/)
  assert.doesNotMatch(plansSave.slice(plansSave.indexOf('saveBot.mutate'), plansSave.indexOf('saveBot.mutate') + 300), /channel_id/)
})

test('18. backup bot locked until loaded; toggle keeps edits; send-now locks', () => {
  assert.match(backup, /<fieldset disabled=\{!backupBot\.data\}/)
  assert.match(backup, /recipient: bbRecipient,\s*interval_hours: bbInterval/)
  // Round 13: send-now also locks until configured with no
  // unsaved edits (bbNotReady), not only while sending.
  assert.match(backup, /loading=\{sendNow\.isPending\} disabled=\{sendNow\.isPending \|\| !!bbNotReady\}/)
  assert.match(backup, /<LoadError error=\{backupBot\.error\}/)
})

test('19. benchmark only 409 informational; unknown status not healthy/on', () => {
  assert.match(network, /e instanceof ApiError && e\.status === 409/)
  assert.match(network, /v === undefined \? <Tag>—<\/Tag>/)
  assert.match(statsTab, /v === undefined \? <Tag>—<\/Tag>/)
  assert.match(general, /disabled=\{!whitelistKnown\}/)
  assert.match(updateTab, /checked=\{settings\.data\?\.auto_update \?\? false\}/)
  assert.match(updateTab, /disabled=\{!settings\.data\}/)
  assert.match(unified, /checked=\{g\.doh_enabled === true\} disabled=\{readOnly \|\| rowBusy\(g\.id\) \|\| g\.doh_enabled === undefined\}/)
  assert.match(unified, /checked=\{g\.dot_enabled === true\}/)
})

test('20. cert polling stops on error; language reverts; misc guards', () => {
  assert.match(certs, /query\.state\.error \? false/)
  assert.match(certs, /setPolling\(false\)/)
  assert.match(certs, /<LoadError error=\{status\.error\}/)
  assert.match(layout, /void i18n\.changeLanguage\(prev\)/)
  assert.match(layout, /Language was not saved/)
  assert.match(brand, /Language was not saved/)
  assert.match(clientForm, /disabled=\{!catalog\.data\}/)
  assert.match(clientForm, /<LoadError error=\{gateways\.error\}/)
  assert.match(policies, /onSuccess: \(\) => \{\s*setText\(\(cur\) => \(cur === submitted \? '' : cur\)\)/)
})

test('21. viewer/operator gating and admin route guard', () => {
  assert.match(panel, /export const useRole/)
  assert.match(panel, /readOnly: role !== 'admin' && role !== 'operator'/)
  // Role paths match the backend gates: pages that 403 for the
  // role are route-guarded (viewer: servers/resellers/sales/
  // themes/api/settings), servers stays read-only for operator.
  assert.match(app, /function AdminRoute\(\{ page \}/)
  assert.match(app, /<Route element=\{<AdminRoute page="settings" \/>\}>/)
  assert.match(app, /<AdminRoute page="themes" \/>/)
  assert.match(app, /<ReadOnlyPage page="servers">/)
  assert.match(clients, /a\.readOnly/)
  assert.match(policies, /disabled=\{readOnly \|\|/)
  // Servers mutate admin-only; operator scope is clients/policies.
  assert.match(unified, /const \{ isAdmin \} = useRole\(\)\s*\n\s*const readOnly = !isAdmin/)
  assert.match(overview, /!readOnly && \(/)
})

test('22. mobile overflow, menu highlight, fa popconfirms, ACME, misc', () => {
  assert.doesNotMatch(logs, /470/)
  assert.match(logs, /scroll=\{\{ x: wide \? 930 : Math\.max\(260, Math\.min\(380, vw - 48\)\)/)
  assert.doesNotMatch(bot, /style=\{\{ width: 280 \}\}/)
  assert.doesNotMatch(apiGateway, /style=\{\{ width: 280 \}\}/)
  assert.match(bot, /width: '100%', maxWidth: 280/)
  assert.match(apiGateway, /width: '100%', maxWidth: 280/)
  assert.match(layout, /pathname\.startsWith\('\/policies'\)/)
  assert.match(layout, /key: '\/policies'/)
  assert.match(layout, /key: '\/logs'/)
  assert.match(layout, /key: '\/guide'/)
  // every Popconfirm carries localized ok/cancel text
  for (const [name, src] of Object.entries({ unified, bot, apiGateway, admins })) {
    const pops = src.split('<Popconfirm').length - 1
    const oks = src.split('okText=').length - 1
    assert.ok(oks >= pops, `${name}: ${pops} Popconfirms but ${oks} okText`)
  }
  assert.match(unified, /function NodeAcmeForm/)
  assert.match(unified, /value=\{domain\}/)
  assert.doesNotMatch(unified, /getElementById\(`acme-/)
  assert.match(bot, /disabled=\{ctx\.busy \|\| !\(reply\[t\.id\] \?\? ''\)\.trim\(\)\}/)
  assert.match(bot, /max=\{coupon\.kind === 'percent' \? 100 : undefined\}/)
  assert.match(reauth, /disabled: busy \|\| !data/)
})
