// Viewer role pages + API docs buttons in local bind.
// Run: node --test tests/viewer-docs.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const panel = read('src/lib/panel.ts')
const app = read('src/App.tsx')
const layout = read('src/layout/AppLayout.tsx')
const apiPage = read('src/pages/ApiGateway.tsx')

test('viewer cannot view pages the backend 403s', () => {
  // servers/resellers/sales/themes/api/settings are closed for
  // viewer; overview/clients/policies/logs/guide stay open.
  assert.match(panel, /VIEWER_CLOSED: PanelPage\[\] = \['servers', 'resellers', 'sales', 'themes', 'api', 'settings'\]/)
  assert.match(panel, /if \(role === 'viewer'\) return !VIEWER_CLOSED\.includes\(page\)/)
  assert.doesNotMatch(panel, /role === 'admin' \|\| role === 'viewer'\) return true/)
  // Operator keeps servers (read-only) but loses the admin-only set.
  assert.match(panel, /OPERATOR_CLOSED: PanelPage\[\] = \['resellers', 'sales', 'themes', 'settings', 'logs', 'api'\]/)
})

test('routes and nav links follow roleCanView', () => {
  for (const page of ['servers', 'resellers', 'sales', 'themes', 'logs', 'api', 'settings']) {
    assert.ok(app.includes(`<AdminRoute page="${page}" />`), `route guard for ${page}`)
    assert.ok(layout.includes(`canView('${page}')`), `nav gate for ${page}`)
  }
  assert.doesNotMatch(layout, /canAdminPages/)
})

test('docs buttons use authenticated panel twins in local bind', () => {
  // Local bind: fetch with the session header, open a blob; the
  // token never rides a URL and no plain docs href is offered.
  assert.match(apiPage, /openPanelDoc\(`\/api\/public-api\/docs\?lang=\$\{docsLang\}`\)/)
  assert.match(apiPage, /openPanelDoc\('\/api\/public-api\/docs\?lang=fa'\)/)
  assert.match(apiPage, /openPanelDoc\('\/api\/public-api\/openapi\.json'\)/)
  assert.match(apiPage, /Authorization: `Bearer \$\{getToken\(\)\}`/)
  assert.match(apiPage, /URL\.createObjectURL\(blob\)/)
  assert.doesNotMatch(apiPage, /docs\?ticket=|openapi\.json\?ticket=/)
  // Public bind keeps the plain public docs links.
  assert.match(apiPage, /isPublic \? \(/)
  assert.match(apiPage, /href=\{`\$\{ADMIN_BASE\}\/api\/v1\/docs`\}/)
})
