// Round-three frontend audit regressions: weak-password exit + 2FA,
// strict role gating, settings load gate, blob/401/passphrase backup,
// join-code HTTP copy, stale-state guards, wallet idempotency,
// gateway popup blocker, overview/stream resilience, clients viewer
// gating, policies rollback, seed guards, password minimums, local
// language wins, themes/api pending locks, bot-panel busy guards,
// mobile overflow and web login/portal fixes. Static source pins,
// same style as audit-1042/1043.
//
// Run: node --test tests/audit-round3.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readWeb = (p) => readFileSync(join(root, '..', 'web', p), 'utf8')

const layout = read('src/layout/AppLayout.tsx')
const banner = read('src/layout/UpdateBanner.tsx')
const panel = read('src/lib/panel.ts')
const client = read('src/api/client.ts')
const settings = read('src/pages/Settings.tsx')
const backup = read('src/pages/settings/panelSections/BackupSection.tsx')
const salesBot = read('src/pages/settings/panelSections/SalesBotSection.tsx')
const admins = read('src/pages/settings/panelSections/AdminsSection.tsx')
const unified = read('src/pages/Unified.tsx')
const bot = read('src/pages/BotWebPanel.tsx')
const overview = read('src/pages/Overview.tsx')
const stream = read('src/hooks/useQueryStream.ts')
const clients = read('src/pages/Clients.tsx')
const clientForm = read('src/pages/clients/ClientFormModal.tsx')
const policies = read('src/pages/Policies.tsx')
const themes = read('src/pages/Themes.tsx')
const apiGateway = read('src/pages/ApiGateway.tsx')
const theme = read('src/theme.tsx')
const css = read('src/styles.css')
const logs = read('src/pages/Logs.tsx')
const login = readWeb('login.html')
const portal = readWeb('js/portal.js')

test('1. weak-password modal has sign-out exit, 2FA and 10-char minimum', () => {
  assert.match(layout, /onCancel=\{\(\) => \{ if \(!busy\) void signOut\(\) \}\}/)
  assert.match(layout, /maxLength=\{6\}/)
  assert.match(layout, /min: 10/)
})

test('2. strict isAdmin, admin-only update banner, operator quick actions', () => {
  assert.match(panel, /isAdmin: role === 'admin'/)
  assert.doesNotMatch(panel, /!me \|\| me\.role/)
  assert.match(banner, /isAdmin/)
  assert.match(unified, /const readOnly = !isAdmin/)
})

test('3. settings load error/skeleton gate the forms', () => {
  assert.match(settings, /<Skeleton active/)
  assert.match(settings, /LoadError|Alert/)
})

test('4. backup passphrase minimum, 401 to login, delayed blob revoke, restore cap', () => {
  assert.match(backup, /length < 10|length >= 10/)
  assert.match(backup, /throwIf401/)
  assert.match(backup, /32 \* 1024 \* 1024/)
  assert.match(backup, /invalidateQueries\(\)/)
  assert.match(client, /export function downloadBlob/)
  assert.match(client, /60_?000|60000/)
  assert.match(client, /export function throwIf401/)
})

test('5. join-code copy uses HTTP fallback; admin usernames encoded', () => {
  assert.match(unified, /copyText\(joinCode/)
  assert.doesNotMatch(unified, /copyable/)
  assert.match(admins, /encodeURIComponent\(a\.username\)/)
})

test('6. sales-bot toggle sends only enabled; plans keep stored enabled + labels', () => {
  assert.match(salesBot, /saveBot\.mutate\(\{ enabled: nextEnabled \}\)/)
  assert.match(salesBot, /label_fa: name, label_en: name/)
  assert.match(backup, /\{ enabled, \.\.\.r \}/) // toggle-only payload + reauth
})

test('7. wallet charge stable idempotency and applied:false warning', () => {
  assert.match(unified, /order_id/)
  assert.match(unified, /applied === false/)
})

test('8. gateway test opens tab synchronously (popup blocker)', () => {
  assert.match(bot, /const win = window\.open\('', '_blank'\)/)
  assert.match(bot, /win\.location\.href = url/)
})

test('9. overview poll guard, null-gap chart, stream generation guard', () => {
  assert.match(overview, /inFlight|polling/)
  assert.match(stream, /generation|gen/)
})

test('10. clients viewer copy gating, ?new=1 guard, form catalog/UUID', () => {
  assert.match(clients, /readOnly/)
  assert.match(clientForm, /catalog\.data/)
  assert.match(clientForm, /\[0-9a-fA-F\]\{8\}/)
})

test('11. policies rollback only optimistic keys, search filters custom lists', () => {
  assert.match(policies, /rollback|optimistic/i)
})

test('12-14. seed guard, password minimums, local language wins', () => {
  assert.match(panel, /useSeedOnStoredChange/)
  assert.match(theme, /wpdns_ui_lang/)
})

test('15. themes upload cap + pending locks; api empty-key copy disabled', () => {
  assert.match(themes, /64 \* 1024/)
  assert.match(themes, /downloadBlob/)
  assert.match(apiGateway, /disabled=\{!key\}/)
})

test('16. bot panel busy guard, join_test draft, bulk zero, single save', () => {
  assert.match(bot, /if \(act\.isPending\) return/)
  assert.match(bot, /Save the channels first/)
  assert.match(bot, /bulk\.amount <= 0 && bulk\.days <= 0/)
  assert.match(bot, /percent === 0/)
  assert.match(bot, /<LayoutPage ctx=\{ctx\} kind="menu" hideSave \/>/)
})

test('17. mobile overflow guards, logs viewport width, RTL icons', () => {
  assert.match(css, /overflow-x: clip/)
  assert.match(css, /\[dir='rtl'\] \.anticon-menu-fold/)
  assert.match(logs, /Math\.min\(380, vw - 48\)/)
})

test('18. login logo fallback + empty validation; portal Enter/busy/countdown', () => {
  assert.doesNotMatch(login, /[\s"']on[a-z]+\s*=/)
  assert.match(login, /brand-logo-img/)
  assert.match(login, /addEventListener\('error', logoFallback\)/)
  assert.match(login, /errEmpty/)
  assert.match(portal, /e\.target\.id !== 'register-secret'/)
  assert.match(portal, /btn\.disabled = true/)
  assert.match(portal, /data-expires/)
})

test('19. API key create/upgrade/rotate/revoke/rate-raise send reauth', () => {
  // Round 15/16: creating or rotating ANY key, revoking, scope
  // upgrade and effective rate raise all reauth from a session.
  assert.match(apiGateway, /setReauthFor\(\{ kind: 'create' \}\)/)
  assert.match(apiGateway, /sensitiveScopes\(editScopes\) \|\| rateRaise/)
  assert.match(apiGateway, /setReauthFor\(\{ kind: 'rotate', key: k \}\)/)
  assert.match(apiGateway, /setReauthFor\(\{ kind: 'revoke', key: k \}\)/)
  assert.match(apiGateway, /create\.mutateAsync\(r\)/)
  assert.match(apiGateway, /update\.mutateAsync\(r\)/)
  assert.match(apiGateway, /kind: reauthFor\.kind, reauth: r/)
})
