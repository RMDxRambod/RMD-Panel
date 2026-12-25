// Regression: node reinstall token choice on the server panel.
// The installer gained `reinstall --new-token` (fresh credential,
// old one revoked, same identity/time, no re-approval) next to the
// default keep-token reinstall; the Nodes page must show both
// commands with copy buttons and a clear token/connection state,
// and must never render a raw token.
//
// Run: node --test tests/node-reinstall-token.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  NODE_INSTALLER_LATEST_URL, nodeReinstallCommand, nodeTokenState, shellQuote,
} from '../src/lib/nodeReinstall.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const src = readFileSync(join(root, 'src/pages/Unified.tsx'), 'utf8')
const lib = readFileSync(join(root, 'src/lib/nodeReinstall.ts'), 'utf8')

test('both reinstall commands are the full latest curl form', () => {
  const base = 'curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh'
    + " | sudo bash -s -- reinstall --name 'node-1' --yes"
  assert.equal(nodeReinstallCommand('node-1', false), base)
  assert.equal(nodeReinstallCommand('node-1', true), `${base} --new-token`)
  assert.equal(
    NODE_INSTALLER_LATEST_URL,
    'https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh',
  )
})

test('node name is shell-quoted as one literal argument', () => {
  assert.equal(shellQuote('my node'), `'my node'`)
  assert.equal(shellQuote(`a'b; rm -rf /`), `'a'\\''b; rm -rf /'`)
  assert.match(nodeReinstallCommand('نود من', true), /--name 'نود من' --yes --new-token$/)
})

test('token state derives only from non-secret exposed fields', () => {
  const now = 1_800_000_000
  assert.equal(nodeTokenState({ approval_status: 'approved' }, now), 'never-rotated')
  assert.equal(
    nodeTokenState({ approval_status: 'approved', credential_rotated_at: now - 60 }, now),
    'rotated',
  )
  assert.equal(
    nodeTokenState(
      { approval_status: 'approved', credential_rotated_at: now - 60, prev_expires_at: now + 3600 },
      now,
    ),
    'rotation-pending',
  )
  // An expired previous-token window is no longer pending.
  assert.equal(
    nodeTokenState(
      { approval_status: 'approved', credential_rotated_at: now - 90000, prev_expires_at: now - 1 },
      now,
    ),
    'rotated',
  )
  for (const approval_status of ['pending_approval', 'rejected', 'awaiting_join', undefined]) {
    assert.equal(nodeTokenState({ approval_status, prev_expires_at: now + 3600 }, now), 'not-approved')
  }
})

test('expanded row and update modal both show the reinstall block', () => {
  assert.ok(src.split('reinstallBlock(g)').length - 1 >= 1, 'expanded row')
  assert.ok(src.includes('reinstallBlock(updateFor)'), 'update modal')
  const expanded = src.slice(src.indexOf('expandedRowRender'), src.indexOf("title: L(f, 'نام', 'Name')"))
  assert.match(expanded, /\{!g\.is_internal && \([\s\S]*reinstallBlock\(g\)/)
})

test('approved node gets both options with fa/en explanation and copy', () => {
  for (const text of [
    '۱) همان توکن قبلی (پیش‌فرض)', '1) Keep the current token (default)',
    '۲) توکن جدید (--new-token)', '2) New token (--new-token)',
    'کد اتصال و تأیید تازه لازم نیست',
    'توکن قبلی بعد از نهایی‌شدن چرخش باطل می‌شود',
    'تأیید دوباره لازم نیست',
    'کپی دستور', 'Copy command',
  ]) {
    assert.ok(src.includes(text), `missing: ${text}`)
  }
  assert.match(src, /commandRow\(false,/)
  assert.match(src, /commandRow\(true,/)
  assert.match(src, /copyText\(cmd\)/)
  // Commands only for an approved node with a real name.
  assert.match(src, /g\.approval_status === 'approved' && g\.name\.trim\(\) !== ''/)
})

test('connection and token state are shown, not guessed', () => {
  for (const text of [
    'وضعیت اتصال:', 'Connection:', 'وضعیت توکن:', 'Token state:',
    'چرخش توکن در جریان', 'Token rotation pending',
    'توکن چرخیده', 'Token rotated', 'توکن فعلی', 'Current token',
    'توکن نهایی ندارد', 'No final token yet',
  ]) {
    assert.ok(src.includes(text), `missing: ${text}`)
  }
  assert.ok(src.includes('credential_rotated_at?: number'))
  assert.ok(src.includes('prev_expires_at?: number'))
  assert.match(src, /nodeTokenState\(g, nowSec\)/)
})

test('pending node is not promised a new token; rejected gets no command', () => {
  assert.match(src, /g\.approval_status === 'pending_approval' && g\.name\.trim\(\) !== ''/)
  assert.ok(src.includes('گزینهٔ توکن جدید (--new-token) این اتصالِ منتظر تأیید را عوض نمی‌کند'))
  assert.ok(src.includes('نصب مجدد آن را وصل نمی‌کند'))
  // The new-token row exists exactly once (the approved branch).
  assert.equal(src.split('commandRow(true,').length - 1, 1)
})

test('no raw token or credential field is rendered', () => {
  for (const forbidden of ['pending_credential', 'provisional_credential', 'credential_hash', 'rmd_node_']) {
    assert.ok(!src.includes(forbidden), `Unified.tsx must not reference ${forbidden}`)
    assert.ok(!lib.includes(forbidden), `nodeReinstall.ts must not reference ${forbidden}`)
  }
  assert.ok(src.includes('توکن خام در پنل نشان داده نمی‌شود'))
})

test('panel-initiated rotate stays distinct from reinstall --new-token', () => {
  assert.match(src, /gatewayAction\(g, 'rotate-credential'\)/)
  assert.ok(src.includes('این چرخش از خود پنل است'))
  assert.ok(src.includes('This rotation is panel-initiated'))
})
