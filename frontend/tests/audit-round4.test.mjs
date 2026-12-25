// Round-four frontend audit regressions: background 401 keeps the form,
// UUID rotation / traffic reset confirm, policy-catalog error does not
// lock a simple client create, update/API errors are plain Persian (no
// journalctl, no raw English), mobile touch targets + banner wrapping,
// login page never shows raw English server errors to a Persian user.
// Static source pins, same style as audit-round3.
//
// Run: node --test tests/audit-round4.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readWeb = (p) => readFileSync(join(root, '..', 'web', p), 'utf8')

const client = read('src/api/client.ts')
const guard = read('src/components/SessionExpiredGuard.tsx')
const layout = read('src/layout/AppLayout.tsx')
const app = read('src/App.tsx')
const stream = read('src/hooks/useQueryStream.ts')
const clientForm = read('src/pages/clients/ClientFormModal.tsx')
const i18n = read('src/i18n/index.ts')
const pages = read('src/i18n/panelPages.ts')
const banner = read('src/layout/UpdateBanner.tsx')
const updateTab = read('src/pages/settings/UpdateTab.tsx')
const css = read('src/styles.css')
const login = readWeb('login.html')

test('1. background 401 announces, never redirects mid-form', () => {
  assert.match(client, /SESSION_EXPIRED_EVENT/)
  assert.match(client, /notifySessionExpired\(\)/)
  // request()/throwIf401 must not sign out / redirect on 401 anymore.
  assert.doesNotMatch(client, /status === 401\) \{\s*void signOut/)
  assert.match(guard, /SESSION_EXPIRED_EVENT/)
  assert.match(guard, /ورودی‌های فرم حفظ شده‌اند/)
  assert.match(guard, /ماندن در صفحه و کپی ورودی‌ها/)
  assert.match(layout, /<SessionExpiredGuard \/>/)
  // No retry spam against a dead session; stream ticket stops on 401.
  assert.match(app, /error\.status === 401/)
  assert.match(stream, /e\.status === 401/)
})

test('2. UUID rotation and traffic reset ask first; catalog error does not lock create', () => {
  assert.match(clientForm, /regenUuidConfirm/)
  assert.match(clientForm, /resetTrafficConfirm/)
  assert.match(i18n, /UUID قبلی بلافاصله از کار می‌افتد/)
  assert.match(i18n, /قابل برگشت نیست/)
  assert.doesNotMatch(clientForm, /okButtonProps=\{\{ disabled: pending \|\| !catalog\.data \}\}/)
  assert.match(clientForm, /editing && catalog\.isLoading && !catalog\.data/)
  assert.match(clientForm, /ساخت\/ذخیرهٔ سادهٔ کاربر همچنان ممکن است/)
})

test('3. update message is plain Persian, no journalctl anywhere in src', () => {
  for (const src of [pages, banner, updateTab, client, clientForm]) {
    assert.doesNotMatch(src, /journalctl/)
  }
  assert.match(pages, /از مدیر سرور بخواهید وضعیت سرویس به‌روزرسانی را بررسی کند/)
  assert.match(banner, /t\('settings\.update\.slow'\)/)
})

test('4. API errors are friendly Persian, not raw English', () => {
  assert.match(client, /export function friendlyApiError/)
  assert.match(client, /friendlyApiError\(msg, res\.status\)/)
  assert.match(client, /نشست شما تمام شده است/)
  assert.match(client, /رمز عبور فعلی درست نیست/)
  assert.match(client, /ارتباط با سرور برقرار نشد/)
  // Embedded/raw-fetch error fields go through the same translator.
  assert.match(banner, /friendlyApiError\(st\.blocked_reason/)
  assert.match(updateTab, /friendlyApiError\(st\.error\)/)
  assert.match(login, /errServer/)
  assert.doesNotMatch(login, /showError\(res\.status !== 401 && body && body\.error/)
})

test('5. mobile touch targets, banner wrap, compact rows shrink', () => {
  assert.match(css, /\.ant-btn \{\s*min-height: 40px/)
  assert.match(css, /\.ant-btn-icon-only \{\s*min-width: 40px/)
  assert.match(css, /\.ant-alert-action \{\s*margin-inline-start: 0;\s*width: 100%/)
  assert.match(css, /\.ant-space-compact > \.ant-input/)
  assert.match(css, /\.ant-descriptions-item-label \{\s*width: 96px !important/)
})

// --- Round-four backend contracts: bulk idempotency, sensitive-action
// reauth (backup/restore/secret path/admins/keys), 72h node grace.
const botPanel = read('src/pages/BotWebPanel.tsx')
const backup = read('src/pages/settings/panelSections/BackupSection.tsx')
const admins = read('src/pages/settings/panelSections/AdminsSection.tsx')
const general = read('src/pages/settings/GeneralTab.tsx')
const apiGw = read('src/pages/ApiGateway.tsx')
const reauthModal = read('src/components/ReauthModal.tsx')
const unified = read('src/pages/Unified.tsx')

test('6. bulk charge always sends a stable idempotency_key', () => {
  assert.match(botPanel, /idempotency_key: bulkIdempotencyKey\(\)/)
  // Same intent reuses the key (retry resumes, never double-charges);
  // success clears it so a deliberate rerun is a new batch.
  assert.match(botPanel, /bulkKey\.current\?\.fingerprint !== fingerprint/)
  assert.match(botPanel, /bulkKey\.current = null/)
  assert.match(botPanel, /randomUUID/)
})

test('7. backup/restore/secret-path/admins/keys go through ReauthModal', () => {
  for (const src of [backup, admins, general, botPanel]) {
    assert.match(src, /ReauthModal/)
    assert.match(src, /\.\.\.r/)
  }
  // Panel backup: export, restore, backup-bot save/toggle/send.
  assert.match(backup, /backup\/export'[\s\S]*?passphrase: backupPass, \.\.\.r/)
  assert.match(backup, /backup\/restore', \{ passphrase, archive, \.\.\.reauth \}/)
  assert.match(backup, /backup-bot\/send', \{ \.\.\.r \}/)
  assert.match(backup, /backup-bot', \{ enabled, \.\.\.r \}/)
  // Secret admin path keeps confirm and adds reauth.
  assert.match(general, /regenerate-admin-path', \{ confirm: true, \.\.\.r \}/)
  // Admin create/update/delete all carry reauth (DELETE has a body).
  assert.match(admins, /post\('\/api\/admins', \{ \.\.\.v, \.\.\.r \}\)/)
  assert.match(admins, /method: 'DELETE', body: JSON\.stringify\(\{ \.\.\.r \}\)/)
  assert.match(admins, /\{ role, \.\.\.r \}/)
  assert.match(admins, /\{ enabled, \.\.\.r \}/)
  // Keys: any write scope is sensitive, not only literal admin.
  assert.match(apiGw, /list\.some\(\(s\) => s !== 'read'\)/)
  assert.doesNotMatch(apiGw, /includes\('admin'\)/)
  // TOTP prompt keys off the caller's own account, not primary config.
  assert.match(reauthModal, /useMe\(\)/)
  assert.match(reauthModal, /data\?\.totp_enabled/)
  // A wrong reauth password is a 401 but must not read as session expiry.
  assert.match(client, /reauth\/i\.test\(msg\)/)
  assert.match(client, /رمز عبور فعلی درست نیست یا کد دومرحله‌ای منقضی شده است/)
})

test('8. nodes UI shows the 72h offline grace', () => {
  assert.match(unified, /OFFLINE_GRACE_HOURS = 72/)
  assert.match(unified, /offline_grace_expires_at/)
  assert.match(unified, /last_heartbeat_at \+ OFFLINE_GRACE_HOURS \* 3600/)
  assert.match(unified, /مهلت آفلاین: ۷۲ ساعت/)
  assert.match(unified, /مهلت آفلاین تمام شده/)
  assert.match(unified, /با کانفیگ ذخیره‌شده/)
})
