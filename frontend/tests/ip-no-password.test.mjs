import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const helpers = readFileSync(new URL('../src/pages/clients/helpers.ts', import.meta.url), 'utf8')
const clients = readFileSync(new URL('../src/pages/Clients.tsx', import.meta.url), 'utf8')

// Master opt-in "register IP without password": the buyer
// delivery card and the created-user modal must not show a
// secret value, label, instruction or secret-bearing DoH link.
test('delivery card has a no-password variant without any secret', () => {
  assert.match(helpers, /ipRegisterNoPassword\?: boolean/)
  const start = helpers.indexOf('if (ipRegisterNoPassword) {')
  assert.ok(start > 0, 'no-password card branch missing')
  const branch = helpers.slice(start, helpers.indexOf('const secretLine', start))
  assert.doesNotMatch(branch, /رمز ثبت|Registration Secret|secretLine|dohBlock|\$\{secret\}/)
  assert.match(branch, /ثبت آیپی من/)
  // linksFor drops the secret-bearing personal DoH link and
  // passes an empty secret in this mode.
  assert.match(helpers, /const noPassword = backend\?\.ipRegisterNoPassword \?\? ipRegisterNoPassword \?\? false/)
  assert.match(helpers, /!noPassword && dohBase/)
  assert.match(helpers, /noPassword \? '' : cl\.register_secret/)
})

test('created-user modal hides the secret block in no-password mode', () => {
  assert.match(clients, /\{!config\.data\?\.ip_register_no_password && \(<>/)
  assert.match(clients, /ipRegisterNoPassword: data\.ip_register_no_password/)
  assert.match(clients, /linksFor\(c, origin, dohUrl, publicIp, backend, config\.data\?\.ip_register_no_password\)/)
})
