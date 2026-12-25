// Panel-requested upstream benchmark ("بنچمارک آپ‌استریم‌ها") on the
// server panel's Nodes page, mirroring the host panel.
//
// Contract (internal/web/node_benchmark.go): POST the gateway action
// endpoint with {action: 'benchmark'}; the request rides the node's
// next heartbeat and the gateway row then carries can_benchmark
// (whether the button may show at all — false for the internal
// default node, a not-yet-approved node and read-only roles) plus
// benchmark: null until the first request, then the latest request
// with its honest state (pending|running|succeeded|failed|expired|
// unknown), a short message, and the upstream rows the node itself
// reported. Recorded is not measured: until the node reports, there
// is no latency to show, and this module never invents one.

export const NODE_BENCHMARK_ACTION = 'benchmark'

export const nodeBenchmarkRequest = () => ({
  action: NODE_BENCHMARK_ACTION,
})

export interface NodeBenchmarkUpstream {
  address: string
  latency_ms: number
  hits: number
  errors: number
}

export interface NodeBenchmarkFields {
  can_benchmark?: boolean
  benchmark?: {
    id?: string
    requested_at?: number
    expires_at?: number
    state?: string
    message?: string
    updated_at?: number
    upstreams?: NodeBenchmarkUpstream[]
  } | null
}

export type NodeBenchmarkState =
  | 'idle' // never requested (benchmark is null)
  | 'pending' // recorded, waiting for the node's next heartbeat
  | 'running' // the node picked it up and is measuring
  | 'succeeded' // the node reported measured latencies
  | 'failed' // the node reported failure
  | 'expired' // no report in the window (old node build?)
  | 'unknown' // node stopped reporting mid-run, or a state this
  //             build does not know — never shown as success

export interface NodeBenchmarkView {
  state: NodeBenchmarkState
  // Backend's own state word, only when it is a short machine token
  // (safe to show next to the translated label for unknown states).
  rawState: string
  message: string
  requestedAt?: number
  updatedAt?: number
  // Node-reported rows, terminal reports only: a pending/running/
  // expired/unknown request has no measured latency yet, so any
  // rows a stale payload might carry are dropped, not displayed.
  upstreams: NodeBenchmarkUpstream[]
}

const STATE_BY_RAW: Record<string, NodeBenchmarkState> = {
  pending: 'pending',
  running: 'running',
  succeeded: 'succeeded',
  failed: 'failed',
  expired: 'expired',
  unknown: 'unknown',
}

const cleanUpstream = (u: NodeBenchmarkUpstream): NodeBenchmarkUpstream | null => {
  const address = String(u?.address ?? '').trim()
  if (!address) return null
  const latency = Number(u.latency_ms)
  const hits = Number(u.hits)
  const errors = Number(u.errors)
  return {
    address,
    latency_ms: Number.isFinite(latency) && latency >= 0 ? latency : 0,
    hits: Number.isFinite(hits) && hits >= 0 ? Math.trunc(hits) : 0,
    errors: Number.isFinite(errors) && errors >= 0 ? Math.trunc(errors) : 0,
  }
}

export const nodeBenchmarkView = (g: NodeBenchmarkFields): NodeBenchmarkView => {
  const b = g.benchmark
  if (!b) {
    return { state: 'idle', rawState: '', message: '', upstreams: [] }
  }
  const raw = String(b.state ?? '').trim().toLowerCase()
  const state = STATE_BY_RAW[raw] ?? 'unknown'
  const terminal = state === 'succeeded' || state === 'failed'
  return {
    state,
    rawState: /^[a-z0-9_-]{1,40}$/.test(raw) ? raw : '',
    message: String(b.message ?? '').trim(),
    requestedAt: b.requested_at,
    updatedAt: b.updated_at,
    upstreams: terminal && Array.isArray(b.upstreams)
      ? b.upstreams.map(cleanUpstream).filter((u): u is NodeBenchmarkUpstream => u !== null)
      : [],
  }
}

export const isBenchmarkActive = (state: NodeBenchmarkState): boolean =>
  state === 'pending' || state === 'running'
