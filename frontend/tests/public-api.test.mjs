// Public API + gateway pages contract (1.0.36): every payment
// gateway has its own web-panel page, and the API page's scope /
// event lists match the server contract.
//
// Run: node --test tests/public-api.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const tree = read('src/lib/salesTree.ts')
const botPanel = read('src/pages/BotWebPanel.tsx')
const apiPage = read('src/pages/ApiGateway.tsx')
const themes = read('src/pages/Themes.tsx')
const unified = read('src/pages/Unified.tsx')

const GATEWAYS = [
  'zarinpal', 'tronado', 'tonpay', 'cubepay', 'blupal', 'variza',
  'abangateway', 'nowpayments', 'plisio', 'atlaspay', 'rialit',
  'tetraminator', 'residesh', 'custom_api', 'payment_connector',
]

test('all 15 gateways have their own settings page in the tree', () => {
  for (const id of GATEWAYS) {
    assert.match(tree, new RegExp(`pay&sub=${id}'`), `tree missing ${id}`)
  }
  // Generic gateway subpage renders any of them with the real card.
  assert.match(botPanel, /key\.startsWith\('pay&sub='\)/)
  assert.match(botPanel, /save_gateway/)
  assert.match(botPanel, /gateway_test/)
})

test('api page scopes and webhook events match the server contract', () => {
  for (const scope of [
    'read', 'clients:write', 'resellers:write', 'wallet:write',
    'orders:write', 'tickets:write', 'nodes:write', 'webhooks:write', 'admin',
  ]) {
    assert.ok(apiPage.includes(`'${scope}'`), `scope ${scope} missing`)
  }
  for (const event of [
    'client.created', 'client.renewed', 'client.deleted', 'order.paid',
    'wallet.charged', 'ticket.created', 'ticket.replied',
    'reseller.created', 'node.online', 'node.offline',
  ]) {
    assert.ok(apiPage.includes(`'${event}'`), `event ${event} missing`)
  }
  assert.match(apiPage, /\/api\/public-api\/api-keys/)
  assert.match(apiPage, /\/api\/public-api\/webhooks/)
  assert.match(apiPage, /openapi\.json/)
  assert.match(apiPage, /docs\?lang=fa/)
  // Examples never embed a real secret.
  assert.match(apiPage, /YOUR_API_KEY/)
  assert.doesNotMatch(apiPage, /snippets\(base, origin, key/)
})

test('reseller theme assignment is wired in both pages', () => {
  assert.match(themes, /action: 'assign'/)
  assert.match(unified, /sub_theme_id/)
})

test('full edit UI for keys and webhooks (1.0.37)', () => {
  // Key edit: name/scopes/rate via PATCH on the panel twin.
  assert.match(apiPage, /Edit API key/)
  assert.match(apiPage, /ویرایش کلید API/)
  assert.match(apiPage, /method: 'PATCH'/)
  assert.match(apiPage, /editScopes/)
  assert.match(apiPage, /editRate/)
  // Webhook edit: name/url/events/enabled/secret + rotate-secret.
  assert.match(apiPage, /Edit webhook/)
  assert.match(apiPage, /ویرایش وبهوک/)
  assert.match(apiPage, /editEvents/)
  assert.match(apiPage, /editEnabled/)
  assert.match(apiPage, /editSecret/)
  assert.match(apiPage, /rotate-secret/)
  assert.match(apiPage, /Rotate secret/)
})
