// React dashboard QPS chart + recent-queries logic (ported from the
// old dashboard tests): 60s window, gaps for invalid samples, zero
// is real, STALE only after two failed polls, five recent queries.
import assert from 'node:assert/strict'
import test from 'node:test'
import { initialQps, qpsSample, qpsFailure, qpsPollDelay, telemetryLabel, recentQueries } from '../src/lib/qps.ts'

test('waiting -> live -> stale after two failures', () => {
  let s = initialQps()
  assert.equal(s.points.length, 60)
  assert.equal(telemetryLabel(s.telemetry), 'WAITING FOR TELEMETRY')
  s = qpsSample(s, 12)
  assert.equal(telemetryLabel(s.telemetry), 'LIVE ENGINE')
  assert.equal(s.points[59], 12)
  s = qpsFailure(s)
  assert.equal(s.telemetry, 'live') // one blip is not stale
  s = qpsFailure(s)
  assert.equal(telemetryLabel(s.telemetry), 'STALE — NO TELEMETRY')
  s = qpsSample(s, 0)
  assert.equal(s.telemetry, 'live')
  assert.equal(s.points[59], 0) // zero QPS is a real value
})

test('invalid samples are gaps, not fake zeros', () => {
  let s = initialQps()
  for (const bad of [undefined, null, NaN, -1, 'x']) {
    s = qpsSample(s, bad)
    assert.equal(s.points[59], null)
  }
})

test('poll backoff caps at 8s', () => {
  assert.equal(qpsPollDelay(0), 1000)
  assert.equal(qpsPollDelay(1), 2000)
  assert.equal(qpsPollDelay(10), 8000)
})

test('recent queries capped at five', () => {
  assert.deepEqual(recentQueries([1, 2, 3, 4, 5, 6, 7]), [1, 2, 3, 4, 5])
  assert.deepEqual(recentQueries([]), [])
})
