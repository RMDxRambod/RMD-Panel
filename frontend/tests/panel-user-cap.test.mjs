// Reseller panel user cap (max_users, 0 = unlimited): the sold-panel
// default field in the bot web panel + PAYG settings, the per-reseller
// cap without the old "non-PAYG" label, usage-vs-cap display, strict
// non-negative-integer validation, buyer preview, and the fa/en docs.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readRepo = (p) => readFileSync(join(root, '..', p), 'utf8')

test('bot web panel panel-sales page has the sold-panel user cap field', () => {
  const bot = read('src/pages/BotWebPanel.tsx')
  assert.ok(bot.includes("L('User cap per sold panel (0 = unlimited)', 'سقف کاربر هر پنل فروخته‌شده (۰ = نامحدود)')"))
  assert.ok(bot.includes('panel_max_users'))
  // Trial duration and trial user cap sit next to each other.
  assert.ok(bot.includes('k="panel_trial_days"'))
  assert.ok(bot.includes('k="panel_trial_max_users"'))
})

test('user cap validation is a clear error, never a silent 0', () => {
  const bot = read('src/pages/BotWebPanel.tsx')
  assert.ok(bot.includes('!Number.isInteger(v) || v < 0'))
  assert.ok(bot.includes("L('User cap must be a non-negative integer (0 = unlimited).', 'سقف کاربر باید عدد صحیح نامنفی باشد (۰ = نامحدود).')"))
  assert.ok(bot.includes('disabled={ctx.busy || !!userCapError || !!productsError || !!numericError}'))
  const unified = read('src/pages/Unified.tsx')
  assert.ok(unified.includes('export const userCapRule'))
  assert.ok(unified.includes("typeof maxUsers !== 'number' || !Number.isInteger(maxUsers) || maxUsers < 0"))
})

test('reseller cap label no longer says non-PAYG and usage is shown', () => {
  const unified = read('src/pages/Unified.tsx')
  assert.ok(!unified.includes('non-PAYG'))
  assert.ok(!unified.includes('غیر PAYG'))
  assert.ok(unified.includes("L(f, 'سقف کاربر (۰ = نامحدود)', 'User cap (0 = unlimited)')"))
  assert.ok(unified.includes('export const userCapText'))
  assert.ok(unified.includes('render: (_, r) => userCapText(f, r.users ?? 0, r.max_users)'))
  assert.ok(unified.includes('userCapText(f, edit.users ?? 0, edit.max_users)'))
  // PAYG sales settings carry the same sold-panel default cap.
  assert.ok(unified.includes('name="panel_max_users"'))
  assert.ok(unified.includes('panel_max_users?: number'))
})

test('buyer preview shows duration and user cap together', () => {
  const bot = read('src/pages/BotWebPanel.tsx')
  assert.ok(bot.includes("L('What the buyer gets', 'چیزی که خریدار می‌گیرد')"))
  assert.ok(bot.includes('free trial ${fmt(ctx.fa, trialDays)} day(s), up to ${fmt(ctx.fa, trialUsers)} users'))
  assert.ok(bot.includes("L('unlimited users', 'کاربر نامحدود')"))
})

test('fa/en docs document the cap, trial, renewal and slot freeing', () => {
  const en = readRepo('README.md')
  const fa = readRepo('README-fa.md')
  for (const doc of [en, fa]) assert.ok(doc.includes('max_users'))
  assert.ok(en.includes('0 =\nunlimited') || en.includes('**0 =\nunlimited**') || en.includes('0 = unlimited'))
  assert.ok(en.includes('1 day / 5 users'))
  assert.ok(en.includes('deleting a user\nfrees a slot') || en.includes('deleting a user frees a slot'))
  assert.ok(fa.includes('۰ = نامحدود'))
  assert.ok(fa.includes('۱ روز / ۵ کاربر'))
  assert.ok(fa.includes('حذف کاربر بلافاصله جا باز می‌کند'))
  assert.ok(readRepo('docs/API-EN.md').includes('max_users'))
  assert.ok(readRepo('docs/API-FA.md').includes('max_users'))
  // The frozen node install command stays byte-identical.
  assert.ok(readRepo('docs/QUICKSTART-FA.md').includes(
    'curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- install'))
})
