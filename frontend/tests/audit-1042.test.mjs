// Audit 1042 frontend regressions: user policies not saved, user form
// resetting on the 15s poll, unsavable support contact, backup restore
// without confirmation, reseller password/fields leaking across edits,
// and mobile table overflow. Static source pins, same style as the
// other frontend tests.
//
// Run: node --test tests/audit-1042.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const clientForm = read('src/pages/clients/ClientFormModal.tsx')
const salesBot = read('src/pages/settings/panelSections/SalesBotSection.tsx')
const backup = read('src/pages/settings/panelSections/BackupSection.tsx')
const unified = read('src/pages/Unified.tsx')
const apiGateway = read('src/pages/ApiGateway.tsx')

test('1. policies Select is the only child of its named Form.Item', () => {
  // Two children (buttons + Select) left the Select uncontrolled, so
  // chosen policies never reached the save payload.
  assert.doesNotMatch(clientForm, /<Form\.Item name="policies" label=/)
  assert.match(clientForm, /<Form\.Item name="policies" noStyle>\s*<Select/)
  // Select-all / clear buttons still exist, outside the named item.
  assert.ok(clientForm.indexOf("form.setFieldValue('policies', [])") < clientForm.indexOf('<Form.Item name="policies" noStyle>'))
})

test('2. user form seeds once per open, not on every 15s poll', () => {
  // allowedPlans arrives as a fresh [] identity on each poll; it must
  // not be an effect dependency, and a ref guards re-seeding the same
  // client while the modal is open.
  assert.doesNotMatch(clientForm, /\[open, client, form, allowedPlans\]/)
  assert.match(clientForm, /\}, \[open, client, form\]\)/)
  assert.match(clientForm, /const seededFor = useRef/)
  assert.match(clientForm, /if \(seededFor\.current === seedKey\) return/)
  assert.match(clientForm, /seededFor\.current = null/)
})

test('3. support contact saves from the connection card', () => {
  const build = salesBot.slice(salesBot.indexOf('const buildConfig'), salesBot.indexOf('const saveConnection'))
  // Same legacy-key stripping as the config save, and no config is sent
  // before the saved config has loaded (empty cfgForm would wipe it).
  for (const key of ['payment_mode', 'payment_provider', 'payment_instructions_fa', 'payment_instructions_en']) {
    assert.ok(build.includes(key), `buildConfig must strip ${key}`)
  }
  assert.match(build, /!initialized\.current \|\| Object\.keys\(cfgForm\)\.length === 0/)
  const saveConnection = salesBot.slice(salesBot.indexOf('const saveConnection'), salesBot.indexOf('const saveConfig'))
  assert.match(saveConnection, /const config = buildConfig\(\)/)
  assert.match(saveConnection, /\.\.\.\(config \? \{ config \} : \{\}\)/)
  // Placeholder, not a fake value that would be saved as the contact.
  assert.match(salesBot, /value=\{String\(cfgForm\.renewal_contact \?\? ''\)\}/)
  assert.match(salesBot, /placeholder="@YourSupport"/)
  assert.doesNotMatch(salesBot, /renewal_contact \?\? '@YourSupport'/)
})

test('4. backup restore asks first, naming the file, and clears inputs', () => {
  // Picking a file must not restore immediately.
  const onChange = backup.slice(backup.indexOf('onChange={(e) => {'), backup.indexOf('confirmRestore(f)'))
  assert.doesNotMatch(onChange, /restore\.mutate|restoreBackup/)
  assert.match(backup, /modal\.confirm\(\{/)
  assert.match(backup, /\$\{file\.name\}/)
  assert.match(backup, /okButtonProps: \{ danger: true \}/)
  // The actual restore only runs from the confirm's onOk.
  assert.equal(backup.split('restore.mutateAsync').length - 1, 1)
  assert.ok(backup.indexOf('restore.mutateAsync') > backup.indexOf('modal.confirm'))
  // Input value + passphrase cleared afterwards, controls disabled pending.
  assert.match(backup, /const clearRestoreInputs = \(\) => \{\s*setRestorePass\(''\)/)
  assert.match(backup, /restoreFileInput\.current\.value = ''/)
  assert.match(backup, /onSettled: clearRestoreInputs/)
  assert.ok(backup.split('disabled={restore.isPending}').length - 1 >= 2)
})

test('5. reseller edit never keeps the previous password or drops fields', () => {
  for (const field of ['neon_color?: string', 'expires_at?: number', 'traffic_cap_bytes?: number']) {
    assert.ok(unified.includes(field), `ResellerRow must carry ${field}`)
  }
  assert.match(unified, /password: '',/)
  assert.match(unified, /neon_color: r\.neon_color \?\? ''/)
  assert.match(unified, /traffic_cap_gb: r\.traffic_cap_bytes \? r\.traffic_cap_bytes \/ 1024 \*\* 3 : 0/)
  assert.match(unified, /expires_at: unixToLocalInput\(r\.expires_at\)/)
  for (const name of ['neon_color', 'traffic_cap_gb', 'expires_at']) {
    assert.ok(unified.includes(`<Form.Item name="${name}"`), `form field ${name}`)
  }
  // Save always sends the fields; traffic cap is validated, never
  // coerced from a cleared field to 0/unlimited.
  assert.match(unified, /traffic_cap_gb: values\.traffic_cap_gb,/)
  assert.match(unified, /typeof values\.traffic_cap_gb !== 'number'/)
  // Round 3/16: an invalid date throws instead of silently becoming 0.
  assert.match(unified, /const ms = new Date\(v as string\)\.getTime\(\)/)
  assert.match(unified, /if \(!Number\.isFinite\(ms\)\) throw/)
  // Reset on cancel and on save success; modal destroyed when hidden.
  assert.match(unified, /const closeResellerForm = \(\) => \{\s*form\.resetFields\(\)/)
  assert.match(unified, /onCancel=\{closeResellerForm\}/)
  // Round 17: onSuccess receives {row, initialBalance, creditError}.
  assert.match(unified, /onSuccess: \(out\) => \{/)
  assert.match(unified, /form\.resetFields\(\); setEdit\(null\)/)
  assert.ok(unified.split('destroyOnHidden').length - 1 >= 2)
  assert.match(unified, /<Input\.Password dir="ltr" autoComplete="new-password" \/>/)
})

test('6. wide tables hide secondary columns on mobile, actions stay', () => {
  // Unified: secondary columns hidden on mobile, but round 16 keeps
  // panel type / user cap / expiry visible (table scrolls).
  assert.ok(unified.split("responsive: ['md']").length - 1 >= 7)
  assert.ok(unified.includes("{ title: L(f, 'نوع پنل', 'Panel type'), render:"))
  assert.ok(unified.includes("{ title: L(f, 'کاربران', 'Users'), render:"))
  // ApiGateway: keys (3) + webhooks (2) + deliveries (2) hidden columns.
  assert.ok(apiGateway.split("responsive: ['md']").length - 1 >= 7)
  // No Actions column is ever the hidden one.
  for (const src of [unified, apiGateway]) {
    for (const line of src.split('\n')) {
      if (/Actions|عملیات/.test(line) && /title:/.test(line)) {
        assert.doesNotMatch(line, /responsive/, `actions column must stay visible: ${line.trim()}`)
      }
    }
  }
  // The fixed tables do not fall back to sideways scrolling.
  assert.doesNotMatch(apiGateway, /scroll=\{\{ x:/)
})
