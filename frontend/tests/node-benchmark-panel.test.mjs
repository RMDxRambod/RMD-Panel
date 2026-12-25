// Regression: panel-requested upstream benchmark
// ("بنچمارک آپ‌استریم‌ها") on the server panel's Nodes page, mirroring
// the host panel. can_benchmark gates the button, the POST body is
// exactly {action: 'benchmark'} on the gateway action endpoint, the
// recorded toast never claims a result, and latencies render only
// from a terminal node report (pending/running/expired/unknown show
// no invented numbers). Mobile row + focus retention included.
//
// Run: node --test tests/node-benchmark-panel.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  isBenchmarkActive, nodeBenchmarkRequest, nodeBenchmarkView,
} from '../src/lib/nodeBenchmark.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const src = readFileSync(join(root, 'src/pages/Unified.tsx'), 'utf8')

test('request body is exactly the backend contract', () => {
  assert.deepEqual(nodeBenchmarkRequest(), { action: 'benchmark' })
  // Posted through the shared gateway-action mutation:
  // POST /api/nodes/gateways/<id>/action with {action, ...extra}
  // and no extra, so the wire body is {"action":"benchmark"}.
  assert.ok(src.includes(
    'post<Record<string, unknown>>(`/api/nodes/gateways/${id}/action`, { action, ...extra })'))
  assert.ok(src.includes(
    'await gatewayAction(g, nodeBenchmarkRequest().action)'))
})

test('view: idle until first request, states pass through', () => {
  assert.equal(nodeBenchmarkView({}).state, 'idle')
  assert.equal(nodeBenchmarkView({ can_benchmark: true, benchmark: null }).state, 'idle')
  for (const state of ['pending', 'running', 'succeeded', 'failed', 'expired', 'unknown']) {
    assert.equal(nodeBenchmarkView({ benchmark: { state } }).state, state)
  }
  // A state this build does not know reads unknown, never success;
  // a non-machine word is not echoed into the UI.
  const weird = nodeBenchmarkView({ benchmark: { state: 'teleporting' } })
  assert.equal(weird.state, 'unknown')
  assert.equal(weird.rawState, 'teleporting')
  assert.equal(nodeBenchmarkView({ benchmark: { state: 'weird state!' } }).rawState, '')
  assert.ok(isBenchmarkActive('pending') && isBenchmarkActive('running'))
  assert.ok(!isBenchmarkActive('succeeded') && !isBenchmarkActive('expired')
    && !isBenchmarkActive('unknown') && !isBenchmarkActive('idle'))
})

test('upstreams only from a terminal node report', () => {
  const rows = [{ address: '1.1.1.1', latency_ms: 12.34, hits: 3, errors: 1 }]
  const done = nodeBenchmarkView({
    benchmark: { state: 'succeeded', message: 'ok', requested_at: 100, updated_at: 200, upstreams: rows },
  })
  assert.deepEqual(done.upstreams, rows)
  assert.equal(done.message, 'ok')
  assert.equal(done.requestedAt, 100)
  assert.equal(done.updatedAt, 200)
  assert.equal(nodeBenchmarkView({ benchmark: { state: 'failed', upstreams: rows } }).upstreams.length, 1)
  // No measured latency exists before the node reports: stale rows
  // on a non-terminal payload are dropped, not displayed.
  for (const state of ['pending', 'running', 'expired', 'unknown']) {
    assert.deepEqual(
      nodeBenchmarkView({ benchmark: { state, upstreams: rows } }).upstreams, [], state)
  }
  // Malformed rows are cleaned, never NaN in the table.
  const cleaned = nodeBenchmarkView({
    benchmark: {
      state: 'succeeded',
      upstreams: [
        { address: ' 8.8.8.8 ', latency_ms: Number.NaN, hits: -1, errors: 2.9 },
        { address: ' ', latency_ms: 1, hits: 1, errors: 0 },
      ],
    },
  })
  assert.deepEqual(cleaned.upstreams, [
    { address: '8.8.8.8', latency_ms: 0, hits: 0, errors: 2 },
  ])
})

test('button gated by can_benchmark; honest recorded toast', () => {
  assert.ok(src.includes('if (!g.can_benchmark) return null'))
  assert.ok(src.includes("بنچمارک آپ‌استریم‌ها"))
  assert.ok(src.includes("aria-label={`${L(f, 'بنچمارک آپ‌استریم‌های نود'"))
  // Recorded != measured, result on the next heartbeat report.
  assert.ok(src.includes('درخواست بنچمارک آپ‌استریم ثبت شد؛ هنوز نتیجه‌ای نیست'))
  assert.ok(src.includes('در heartbeat بعدی به نود می‌رسد'))
  assert.ok(src.includes('تأخیرها فقط وقتی نمایش داده می‌شوند که خود نود گزارش کند'))
  // Duplicate while in flight is refused in words, not queued.
  assert.ok(src.includes('بنچمارک این نود از قبل در انتظار/در حال انجام است و دومی ثبت نشد'))
})

test('row, status, mobile summary and details all carry it', () => {
  // Actions column + mobile first column + expanded details.
  assert.ok((src.match(/\{benchmarkButton\(g\)\}/g) ?? []).length >= 3)
  assert.ok(src.includes('{benchmarkBlock(g)}'))
  const mobile = src.slice(src.indexOf('node-mobile-summary'))
  assert.ok(mobile.includes('benchmarkStateTag(nodeBenchmarkView(g).state'))
  assert.ok(mobile.includes('{benchmarkButton(g)}'))
  // Details: state tag, backend message, upstream table columns.
  for (const label of ['بنچمارک آپ‌استریم', 'آپ‌استریم', 'تأخیر', 'موفق', 'خطا',
    'در انتظار گزارش نود', 'آخرین گزارش نود']) {
    assert.ok(src.includes(label), label)
  }
  assert.ok(src.includes("dataIndex: 'latency_ms'"))
  assert.ok(src.includes("dataIndex: 'hits'"))
  assert.ok(src.includes("dataIndex: 'errors'"))
  // Live status: 3s polling while a benchmark is in flight.
  assert.ok(src.includes('isBenchmarkActive(nodeBenchmarkView(g).state)'))
})

test('focus survives the click; active button stays focusable', () => {
  assert.ok(src.includes('onClick={(e) => void benchmarkAction(g, e.currentTarget)}'))
  assert.ok(src.includes('if (el && document.contains(el)) el.focus()'))
  assert.ok(src.includes('aria-disabled={active || undefined}'))
  // Only read-only / the in-flight POST itself disables it.
  assert.ok(src.includes('disabled={readOnly || rowBusy(g.id)}\n        onClick={(e) => void benchmarkAction'))
})
