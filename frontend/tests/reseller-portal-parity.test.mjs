// Reseller portal parity + admin manual-renewal idempotency +
// one-click node update-latest (host/server levelling).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const unified = read('src/pages/Unified.tsx')
const portal = readFileSync(
  join(root, '..', 'internal', 'web', 'reseller_portal.go'), 'utf8')

test('manual renewal sends one unique Idempotency-Key per intent', () => {
  // Stable per intent tuple until success, then cleared so the
  // next deliberate renewal is a fresh intent.
  assert.ok(unified.includes('const renewIntent = useRef'))
  assert.ok(unified.includes("billingMode === 'manual' && typeof payload.duration_days === 'number'"))
  assert.ok(unified.includes("headers['Idempotency-Key'] = renewIntent.current.idem"))
  assert.ok(unified.includes('payload.idempotency_key = renewIntent.current.idem'))
  assert.ok(unified.includes('renewIntent.current = null'))
  // A new key is minted only when the intent tuple changes.
  assert.ok(unified.includes('if (renewIntent.current?.key !== intentKey)'))
})

test('one-click update-latest button with honest outcome', () => {
  assert.ok(unified.includes("gatewayAction(g, 'update-latest')"))
  assert.ok(unified.includes('آپدیت به آخرین نسخه'))
  // Recorded != updated; failure toasts the server error as-is.
  assert.ok(unified.includes("vars.action === 'update-latest'"))
  assert.ok(unified.includes('درخواست آپدیت به آخرین نسخه ثبت شد'))
  assert.ok(unified.includes('onError: (e: Error) => message.error(e.message)'))
})

test('reseller portal parity sections ride the existing API', () => {
  for (const want of [
    "api('me')", "api('wallet')", "api('clients')", "api('nodes')",
    "api('settings')", "api('sales')",
    'deviceOptions(1)', "action:'update-latest'",
    "action:'reinstall',new_token:v==='1'", 'check-domain',
    'sub_theme_id', 'clear_bot_token', 'tx_has_older',
  ]) assert.ok(portal.includes(want), want)
})

test('portal never claims online with no node, leaks no master brand', () => {
  assert.ok(!portal.includes('online || !nodes.length'))
  assert.ok(portal.includes("if(!ns.length)return {label:t('noServer')"))
  assert.ok(!portal.includes('RMD PANEL'))
  // Frozen node install command, byte-identical.
  assert.ok(portal.includes(
    'curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- install'))
})
