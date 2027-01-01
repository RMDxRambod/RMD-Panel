// Audit round 78 (area B) frontend regressions: broadcast_cancel
// reports queued/pending_dropped, the scheduled list shows
// sent_count/pending, ticket/wallet delivered=false warns, and
// bulk_price changed=0 is not a fake success.
//
// Run: node --test tests/audit-round78.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const panel = readFileSync(join(root, 'src/pages/BotWebPanel.tsx'), 'utf8')

test('broadcast_cancel has its own branch with both counts', () => {
  assert.match(panel, /vars\.action === 'broadcast_cancel'/)
  assert.match(panel, /r\.result\?\.pending_dropped/)
  assert.ok(panel.includes('نفر در صف بودند و پیام را می‌گیرند'))
  assert.ok(panel.includes('نفر لغو شدند'))
})

test('scheduled list shows sent_count and pending', () => {
  assert.match(panel, /s\.sent_count/)
  assert.match(panel, /s\.pending_ids\?\.length \?\? s\.dropped_count/)
})

test('ticket/wallet delivered=false warns instead of Saved', () => {
  assert.match(
    panel,
    /vars\.action === 'ticket_reply' \|\| vars\.action === 'ticket_close' \|\| vars\.action === 'wallet_adjust'/,
  )
  assert.match(panel, /r\.result\?\.delivered === false/)
})

test('bulk_price changed=0 says no plan changed', () => {
  assert.match(panel, /vars\.action === 'bulk_price'/)
  assert.ok(panel.includes('هیچ پلن تغییر نکرد.'))
})
