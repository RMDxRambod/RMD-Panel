// Pending-node approval visibility (1.0.41): on mobile the wide
// gateways table pushed the Actions column (the only Approve button)
// off-screen, and the expanded row had no approve action at all.
// A pending node must show a big Approve/Reject outside the table
// and at the top of its expanded row.
//
// Run: node --test tests/node-approve.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const src = readFileSync(join(root, 'src/pages/Unified.tsx'), 'utf8')

test('pending gateways are collected outside the table', () => {
  assert.match(src, /const pendingGateways =/)
  assert.match(src, /approval_status === 'pending_approval'/)
})

test('big approve and reject buttons exist with clear labels', () => {
  assert.ok(src.includes('✅ تأیید این نود'))
  assert.ok(src.includes('✅ Approve this node'))
  assert.match(src, /size="large"[\s\S]{0,200}gatewayAction\(g, 'approve'\)/)
  assert.match(src, /gatewayAction\(g, 'reject'\)/)
})

test('banner above the table and expanded row both offer approval', () => {
  const banner = src.indexOf('pendingGateways.map')
  const table = src.indexOf('<Table<GatewayRow>')
  assert.ok(banner > -1 && table > -1 && banner < table, 'banner must render before the table')
  const expanded = src.indexOf('expandedRowRender')
  const inExpanded = src.indexOf('این نود در انتظار تأیید شماست')
  assert.ok(inExpanded > expanded, 'expanded row must offer approval at its top')
  assert.ok(src.split('pendingActions(g)').length - 1 >= 2)
})

test('table scrolls horizontally instead of clipping actions', () => {
  assert.match(src, /scroll=\{\{ x: 'max-content' \}\}/)
})

test('delete node is visible for pending and non-pending gateways', () => {
  assert.ok(src.includes('🗑 حذف نود'))
  assert.ok(src.includes('🗑 Delete node'))
  assert.match(src, /removeGateway\.mutateAsync\(g\.id\)/)
  // In the pending banner actions and in every expanded row.
  assert.ok(src.split('deleteAction(g)').length - 1 >= 2)
  assert.match(src, /approval_status !== 'pending_approval'[\s\S]{0,80}deleteAction\(g\)/)
  // Internal default node never gets a delete button.
  assert.match(src, /!g\.is_internal && g\.approval_status !== 'pending_approval'/)
})

test('gateway rows carry the update directive fields', () => {
  for (const field of ['update_version?: string', 'update_url?: string', 'update_sha256?: string', 'update_status?: string']) {
    assert.ok(src.includes(field), `GatewayRow must carry ${field}`)
  }
})

test('expanded row offers update / rotate / revoke controls for external nodes', () => {
  const expanded = src.slice(src.indexOf('expandedRowRender'), src.indexOf("title: L(f, 'نام', 'Name')"))
  assert.match(expanded, /\{!g\.is_internal && \(/)
  assert.match(expanded, /openUpdate\(g\)/)
  assert.match(expanded, /rotateAction\(g\)/)
  assert.match(expanded, /gatewayAction\(g, 'revoke-join-code'\)/)
  assert.match(expanded, /gatewayAction\(g, 'revoke-credential'\)/)
  // Both revokes are danger confirms, and the update status is shown.
  assert.ok(expanded.split('okButtonProps={{ danger: true }}').length - 1 >= 2)
  assert.match(expanded, /g\.update_status/)
})

test('update-directive modal prefills, validates, and can clear', () => {
  assert.match(src, /update_version: g\.update_version \?\? ''/)
  assert.match(src, /update_url: g\.update_url \?\? ''/)
  assert.match(src, /update_sha256: g\.update_sha256 \?\? ''/)
  // Round 29: version shape + official GitHub release asset URL
  // bound to that version (mirroring the node's
  // validateUpdateURL) and 64-hex SHA-256.
  assert.ok(src.includes('pattern: /^v?\\d+\\.\\d+\\.\\d+$/'))
  assert.ok(src.includes('github\\\\.com/RMDxRambod/RMD-Panel/releases/download/v'))
  assert.ok(src.includes('rmd-panel-linux-(amd64|arm64)'))
  assert.ok(src.includes('pattern: /^[0-9a-fA-F]{64}$/'))
  assert.match(src, /gatewayAction\(updateFor, 'update-directive', \{/)
  // Clearing sends all three fields empty.
  assert.match(src, /\{ update_version: '', update_url: '', update_sha256: '' \}/)
  // Current status is visible inside the modal too.
  assert.match(src, /updateFor\?\.update_status/)
})

test('reject and rotate ask first, in the table as well as the banner', () => {
  // Banner + table both confirm reject (two call sites, both Popconfirm-wrapped).
  assert.equal(src.split("gatewayAction(g, 'reject')").length - 1, 2)
  assert.ok(src.split("title={L(f, 'این نود رد شود؟").length - 1 >= 2)
  // Rotate is one shared Popconfirm used by table and expanded row.
  assert.match(src, /const rotateAction = \(g: GatewayRow\) => \(\s*<Popconfirm/)
  assert.match(src, /gatewayAction\(g, 'rotate-credential'\)/)
  assert.ok(src.split('rotateAction(g)').length - 1 >= 2)
  assert.doesNotMatch(src, /onClick=\{\(\) => void gatewayAction\(g, 'rotate-credential'\)\}/)
})

test('node actions are per-row busy-guarded against double submit', () => {
  assert.match(src, /const busyRef = useRef<Set<string>>/)
  assert.match(src, /if \(busyRef\.current\.has\(key\)\) return false/)
  assert.ok(src.split('rowBusy(g.id)').length - 1 >= 10)
  assert.match(src, /loading=\{rowBusy\(g\.id\)\} disabled=\{readOnly \|\| rowBusy\(g\.id\)\}/)
})
