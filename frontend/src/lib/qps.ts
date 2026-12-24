// Pure QPS/telemetry logic for the dashboard chart (ported from the
// old dashboard): 60 one-second points, invalid samples are gaps
// (null), zero is a real value, and the health badge goes STALE only
// after two consecutive failed polls.
export type TelemetryState = 'waiting' | 'live' | 'stale'

export interface QpsState {
  points: Array<number | null>
  telemetry: TelemetryState
  failures: number
}

export const QPS_WINDOW = 60

export const initialQps = (): QpsState => ({
  points: Array.from({ length: QPS_WINDOW }, () => null),
  telemetry: 'waiting',
  failures: 0,
})

export function qpsSample(state: QpsState, value: unknown): QpsState {
  const v = typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null
  return {
    points: [...state.points.slice(1), v],
    telemetry: 'live',
    failures: 0,
  }
}

export function qpsFailure(state: QpsState): QpsState {
  const failures = state.failures + 1
  return {
    points: [...state.points.slice(1), null],
    telemetry: failures >= 2 ? 'stale' : state.telemetry,
    failures,
  }
}

// Poll backoff: 1s normally, doubling on failure up to 8s.
export const qpsPollDelay = (failures: number) =>
  failures <= 0 ? 1000 : Math.min(8000, 1000 * 2 ** failures)

export const telemetryLabel = (s: TelemetryState) =>
  s === 'live' ? 'LIVE ENGINE' : s === 'stale' ? 'STALE — NO TELEMETRY' : 'WAITING FOR TELEMETRY'

// The dashboard shows exactly the five most recent queries.
export function recentQueries<T>(rows: T[]): T[] {
  return rows.slice(0, 5)
}
