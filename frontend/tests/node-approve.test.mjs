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
  assert.match(src, /size="large"[\s\S]{0,120}action: 'approve'/)
  assert.match(src, /action: 'reject'/)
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
  assert.match(src, /removeGateway\.mutate\(g\.id\)/)
  // In the pending banner actions and in every expanded row.
  assert.ok(src.split('deleteAction(g)').length - 1 >= 2)
  assert.match(src, /approval_status !== 'pending_approval'[\s\S]{0,80}deleteAction\(g\)/)
  // Internal default node never gets a delete button.
  assert.match(src, /!g\.is_internal && g\.approval_status !== 'pending_approval'/)
})
