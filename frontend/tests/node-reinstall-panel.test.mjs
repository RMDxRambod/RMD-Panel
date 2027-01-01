// Regression: panel-initiated node reinstall ("نصب مجدد نود") on the
// server panel. The owner starts it from node management, picks
// keep-token vs new-token in a modal, confirms, and watches the live
// status (pending/running/succeeded/failed/rolled-back) in the modal,
// the list and the expanded row. The backend action is
// {action: 'reinstall', new_token} on the gateway action endpoint and
// the state arrives as reinstall_status/reinstall_state + message;
// a backend error must surface honestly, never as fake success, and
// no raw token may render.
//
// Run: node --test tests/node-reinstall-panel.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  isReinstallActive, nodeReinstallRequest, nodeReinstallView, redactSecrets,
} from '../src/lib/nodeReinstall.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const src = readFileSync(join(root, 'src/pages/Unified.tsx'), 'utf8')
const lib = readFileSync(join(root, 'src/lib/nodeReinstall.ts'), 'utf8')

test('request body is exactly the backend contract', () => {
  assert.deepEqual(nodeReinstallRequest(false), { action: 'reinstall', new_token: false })
  assert.deepEqual(nodeReinstallRequest(true), { action: 'reinstall', new_token: true })
  assert.match(src, /post<Record<string, unknown>>\(`\/api\/nodes\/gateways\/\$\{id\}\/action`, nodeReinstallRequest\(newToken\)\)/)
})

test('status normalizes both field names and the nested form', () => {
  assert.equal(nodeReinstallView({}).phase, 'idle')
  assert.equal(nodeReinstallView({ reinstall_status: 'pending' }).phase, 'pending')
  assert.equal(nodeReinstallView({ reinstall_state: 'queued' }).phase, 'pending')
  assert.equal(nodeReinstallView({ reinstall_status: 'in_progress' }).phase, 'running')
  assert.equal(nodeReinstallView({ reinstall_status: 'reinstalling' }).phase, 'running')
  assert.equal(nodeReinstallView({ reinstall_status: 'succeeded' }).phase, 'succeeded')
  assert.equal(nodeReinstallView({ reinstall_state: 'completed' }).phase, 'succeeded')
  assert.equal(nodeReinstallView({ reinstall_status: 'failed' }).phase, 'failed')
  assert.equal(nodeReinstallView({ reinstall_status: 'rolled_back' }).phase, 'rolled-back')
  assert.equal(nodeReinstallView({ reinstall_status: 'rollback' }).phase, 'rolled-back')
  assert.equal(nodeReinstallView({ reinstall: { status: 'running', message: 'x' } }).phase, 'running')
  assert.equal(nodeReinstallView({ reinstall: 'failed' }).phase, 'failed')
  const unknown = nodeReinstallView({ reinstall_status: 'teleporting' })
  assert.equal(unknown.phase, 'unknown')
  assert.equal(unknown.rawStatus, 'teleporting')
  // A non-machine status word is never echoed back into the UI.
  assert.equal(nodeReinstallView({ reinstall_status: 'weird status!' }).rawStatus, '')
  assert.ok(isReinstallActive('pending') && isReinstallActive('running'))
  assert.ok(!isReinstallActive('succeeded') && !isReinstallActive('idle'))
})

test('message, token choice and times pass through; secrets are redacted', () => {
  const view = nodeReinstallView({
    reinstall_status: 'failed',
    reinstall_message: 'boom',
    reinstall_new_token: true,
    reinstall_requested_at: 100,
    reinstall_updated_at: 200,
  })
  assert.equal(view.message, 'boom')
  assert.equal(view.newToken, true)
  assert.equal(view.requestedAt, 100)
  assert.equal(view.updatedAt, 200)
  const secret = 'x'.repeat(48)
  assert.ok(!redactSecrets(`failed with ${secret}`).includes(secret))
  assert.ok(!nodeReinstallView({ reinstall_error: `bad ${'a'.repeat(64)}` }).message.includes('a'.repeat(64)))
  for (const forbidden of ['pending_credential', 'provisional_credential', 'credential_hash']) {
    assert.ok(!src.includes(forbidden), `Unified.tsx must not reference ${forbidden}`)
    assert.ok(!lib.includes(forbidden), `nodeReinstall.ts must not reference ${forbidden}`)
  }
})

test('button lives in node management: actions column and expanded row', () => {
  // One definition, rendered in both places, never for internal node.
  assert.match(src, /const reinstallButton = \(g: GatewayRow\) => \{\n    if \(g\.is_internal\) return null/)
  assert.ok(src.includes("{!g.is_internal && reinstallButton(g)}"), 'actions column')
  assert.ok(src.split('{reinstallButton(g)}').length - 1 >= 1, 'expanded row')
  assert.ok(src.includes("L(f, 'نصب مجدد نود', 'Reinstall node')"))
  // Only an approved, not-already-reinstalling node, and not read-only.
  assert.match(src, /disabled=\{readOnly \|\| rowBusy\(g\.id\) \|\| active \|\| !approved\}/)
  assert.ok(src.includes('نصب مجدد از پنل فقط برای نود تأییدشده ممکن است'))
  assert.ok(src.includes('نصب مجدد این نود در جریان است'))
  // Internal default node explains instead of offering the button.
  assert.ok(src.includes('نصب مجدد برای نود پیش‌فرض داخلی معنا ندارد'))
  assert.ok(src.includes('Reinstall does not apply to the built-in default node'))
})

test('modal: token choice with fa/en explanation, then final confirmation', () => {
  for (const text of [
    'همان توکن قبلی (پیش‌فرض)', 'Keep the current token (default)',
    'بدون کد اتصال و بدون تأیید تازه',
    'No join code and no fresh approval',
    'توکن تازه صادر و توکن قبلی باطل می‌شود',
    'A fresh token is issued and the old one is revoked',
    'هویت، کاربران، مصرف و زمان باقی‌مانده حفظ می‌شود و تأیید دوباره لازم نیست',
    'identity, users, usage and remaining time are preserved and no fresh approval is needed',
    'تأیید نهایی نصب مجدد', 'Final reinstall confirmation',
    'بله، نصب مجدد را شروع کن', 'Yes, start the reinstall',
    'توکن خام هیچ‌وقت در پنل نشان داده نمی‌شود',
  ]) {
    assert.ok(src.includes(text), `missing: ${text}`)
  }
  // Two steps: choose -> confirm -> status; submit only from confirm.
  assert.match(src, /useState<'choose' \| 'confirm' \| 'status'>\('choose'\)/)
  assert.match(src, /onClick=\{\(\) => setReinstallStep\('confirm'\)\}/)
  assert.match(src, /onClick=\{submitReinstall\}/)
  // Default is keep-token; opening resets the choice and error.
  assert.match(src, /const openReinstall = \(g: GatewayRow\) => \{\n    setReinstallFor\(g\)\n    setReinstallStep\('choose'\)\n    setReinstallNewToken\(false\)\n    setReinstallError\(''\)/)
  // Mobile width + focus on the selected radio / confirm button.
  assert.ok(src.includes('width="min(560px, calc(100vw - 32px))"'))
  assert.match(src, /input\[type="radio"\]:checked/)
  assert.match(src, /key="confirm" type="primary" danger autoFocus/)
  // Cannot dismiss mid-submit.
  assert.match(src, /closable=\{!reinstall\.isPending\} maskClosable=\{!reinstall\.isPending\} keyboard=\{!reinstall\.isPending\}/)
})

test('live status after submit, in list and detail; no fake success', () => {
  for (const text of [
    'در انتظار نصب مجدد', 'Reinstall pending',
    'در حال نصب مجدد', 'Reinstalling',
    'نصب مجدد موفق', 'Reinstall succeeded',
    'نصب مجدد ناموفق', 'Reinstall failed',
    'برگشت به نصب قبلی (rollback)', 'Rolled back to previous install',
    'وضعیت نصب مجدد:', 'Reinstall status:',
    'هنوز وضعیتی از سرور گزارش نشده است',
    'درخواست نصب مجدد ثبت شد؛ هنوز موفق نشده است',
    'درخواست نصب مجدد ثبت نشد',
  ]) {
    assert.ok(src.includes(text), `missing: ${text}`)
  }
  // Status tag in the Status column, status line in the detail block
  // and in the modal's status step reading the freshest polled row.
  assert.match(src, /reinstallPhaseTag\(nodeReinstallView\(g\)\.phase, nodeReinstallView\(g\)\.rawStatus\)/)
  assert.ok(src.includes('{reinstallStatusLine(g)}'), 'expanded detail')
  assert.ok(src.includes('reinstallStatusLine(reinstallLive, true)'), 'modal status step')
  assert.match(src, /gateways\.data\?\.gateways\.find\(\(g\) => g\.id === reinstallFor\.id\)/)
  // Faster polling while a reinstall is active (round 83 widened
  // the same 3s cadence to benchmark and update-directive work).
  assert.match(src, /isBenchmarkActive\(nodeBenchmarkView\(g\)\.state\)\n        \|\| isReinstallActive\(nodeReinstallView\(g\)\.phase\)\n        \|\| !!\(g\.update_version \|\| g\.update_url\)\)\n        \? 3000\n        : 15000/)
  // Backend failure lands in the modal; success only records + polls.
  assert.match(src, /onError: \(e: Error\) => setReinstallError\(e\.message\)/)
  assert.match(src, /onSuccess: \(\) => \{\n      setReinstallError\(''\)\n      setReinstallStep\('status'\)/)
})

test('initial-install entry point is untouched', () => {
  // The manual reinstall commands keep their exact latest form and
  // the lib still builds no initial-install command.
  assert.ok(!lib.includes('bash -s -- install'), 'no initial install command built here')
  assert.ok(lib.includes("reinstall --name"))
})
