// Node reinstall on the server panel's Nodes page: the panel button
// (action below) plus the manual commands as a fallback.
//
// The installer has two token modes for `reinstall`:
//   - default: the node's existing credential is kept (no join code,
//     no fresh approval);
//   - `--new-token`: a fresh credential is issued by the node's own
//     panel and the old one is revoked once the rotation commits —
//     same identity, users, usage and remaining time, and still no
//     fresh approval. A failed issuance rolls back to the old token.
// The raw token never appears in the panel UI: the installer fetches
// it from the panel itself, so these commands carry only the node
// name. The initial-install entry point is deliberately not built
// here; it stays exactly as already handed out.

export const NODE_INSTALLER_LATEST_URL =
  'https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh'

// Single-quote for POSIX sh so a node name with spaces or shell
// metacharacters is passed to the installer as one literal argument.
export const shellQuote = (value: string): string =>
  `'${value.replace(/'/g, `'\\''`)}'`

export const nodeReinstallCommand = (name: string, newToken: boolean): string =>
  `curl -fsSL ${NODE_INSTALLER_LATEST_URL} | sudo bash -s -- reinstall --name ${shellQuote(name)} --yes${newToken ? ' --new-token' : ''}`

// Non-secret gateway fields the panel API exposes for token state.
// The credential itself (and its pending copy) is blanked server-side
// and must never be rendered.
export interface NodeTokenFields {
  approval_status?: string
  credential_rotated_at?: number
  prev_expires_at?: number
}

export type NodeTokenState =
  | 'not-approved' // pending / rejected / not joined: no final token to rotate
  | 'rotation-pending' // new token issued, old still valid until commit
  | 'rotated' // a rotation was recorded and none is in flight
  | 'never-rotated' // approved, current token is the original one

export const nodeTokenState = (g: NodeTokenFields, nowSec: number): NodeTokenState => {
  if (g.approval_status !== 'approved') return 'not-approved'
  // prepare (panel- or reinstall-initiated) sets prev_expires_at; the
  // old credential stays valid until the node commits with the new
  // one, and commit/abort/expiry clears it.
  if ((g.prev_expires_at ?? 0) > nowSec) return 'rotation-pending'
  if ((g.credential_rotated_at ?? 0) > 0) return 'rotated'
  return 'never-rotated'
}

// --- Panel-initiated reinstall ("نصب مجدد نود" button) --------------
//
// Contract with the backend (parallel work): POST the gateway action
// endpoint with {action: 'reinstall', new_token: boolean}; the
// gateway row then carries the live state in reinstall_status (or
// reinstall_state) plus a human message. The frontend accepts both
// field names and a nested `reinstall` object so a naming drift on
// either side does not silently hide the state. Until the backend
// lands, the action call fails and the UI shows that error as-is —
// never a fake success.
export const NODE_REINSTALL_ACTION = 'reinstall'

export const nodeReinstallRequest = (newToken: boolean) => ({
  action: NODE_REINSTALL_ACTION,
  new_token: newToken,
})

export interface NodeReinstallFields {
  reinstall_status?: string
  reinstall_state?: string
  reinstall_message?: string
  reinstall_error?: string
  reinstall_detail?: string
  reinstall_new_token?: boolean
  reinstall_requested_at?: number
  reinstall_updated_at?: number
  reinstall_finished_at?: number
  reinstall?: string | {
    status?: string
    state?: string
    message?: string
    error?: string
    detail?: string
    new_token?: boolean
    requested_at?: number
    updated_at?: number
    finished_at?: number
  }
}

export type NodeReinstallPhase =
  | 'idle' // never requested (or backend does not report it yet)
  | 'pending' // recorded, node has not picked it up yet
  | 'running' // reinstall in progress on the node
  | 'succeeded'
  | 'failed'
  | 'rolled-back' // failed midway, previous install/token restored
  | 'unknown' // backend reported a state this UI does not know

export interface NodeReinstallView {
  phase: NodeReinstallPhase
  // Backend's own status word, only when it is a short machine token
  // (safe to show next to the translated label for unknown states).
  rawStatus: string
  message: string
  newToken?: boolean
  requestedAt?: number
  updatedAt?: number
}

const PHASE_BY_STATUS: Record<string, NodeReinstallPhase> = {
  '': 'idle', none: 'idle', idle: 'idle', not_requested: 'idle',
  pending: 'pending', queued: 'pending', requested: 'pending',
  waiting: 'pending', scheduled: 'pending',
  running: 'running', in_progress: 'running', reinstalling: 'running',
  installing: 'running', started: 'running', applying: 'running',
  succeeded: 'succeeded', success: 'succeeded', completed: 'succeeded',
  complete: 'succeeded', done: 'succeeded', ok: 'succeeded',
  failed: 'failed', failure: 'failed', error: 'failed',
  rolled_back: 'rolled-back', rollback: 'rolled-back',
  'rolled-back': 'rolled-back', restored: 'rolled-back',
}

// A backend message must never leak a raw credential into the UI,
// even if a future backend bug embeds one: redact credential-shaped
// runs (prefixed node secrets, long hex/base64 blobs) before display.
export const redactSecrets = (text: string): string =>
  text
    .replace(/[A-Za-z][A-Za-z0-9]*_(?:node|token|secret|credential)_[A-Za-z0-9_-]+/g, '•••')
    .replace(/\b[0-9a-fA-F]{32,}\b/g, '•••')
    .replace(/\b[A-Za-z0-9+/=_-]{40,}\b/g, '•••')

export const nodeReinstallView = (g: NodeReinstallFields): NodeReinstallView => {
  const nested = typeof g.reinstall === 'object' && g.reinstall ? g.reinstall : undefined
  const raw = (
    g.reinstall_status ?? g.reinstall_state ?? nested?.status ?? nested?.state
    ?? (typeof g.reinstall === 'string' ? g.reinstall : '')
  ).trim().toLowerCase()
  const message = redactSecrets((
    g.reinstall_message ?? g.reinstall_error ?? g.reinstall_detail
    ?? nested?.message ?? nested?.error ?? nested?.detail ?? ''
  ).trim())
  return {
    phase: PHASE_BY_STATUS[raw] ?? 'unknown',
    rawStatus: /^[a-z0-9_-]{1,40}$/.test(raw) ? raw : '',
    message,
    newToken: g.reinstall_new_token ?? nested?.new_token,
    requestedAt: g.reinstall_requested_at ?? nested?.requested_at,
    updatedAt: g.reinstall_updated_at ?? g.reinstall_finished_at
      ?? nested?.updated_at ?? nested?.finished_at,
  }
}

export const isReinstallActive = (phase: NodeReinstallPhase): boolean =>
  phase === 'pending' || phase === 'running'

// A status step opened for a NEW request must never present the
// PREVIOUS request's outcome as this one's: the baseline is the
// view captured at submit time, and only a view that moved past it
// (newer request/update stamp, or a different phase/message) counts
// as fresh data for the new request. An identical view is the old
// request still sitting in the cache — the UI says "waiting for a
// fresh status" instead of showing the old success/failure.
export const reinstallFingerprint = (v: NodeReinstallView): string =>
  [v.phase, v.rawStatus, v.message, v.newToken ?? '', v.requestedAt ?? 0, v.updatedAt ?? 0].join('|')

export const isFreshReinstallView = (
  view: NodeReinstallView,
  baseline: NodeReinstallView | null,
): boolean => {
  if (!baseline) return true
  if ((view.requestedAt ?? 0) > (baseline.requestedAt ?? 0)) return true
  if ((view.updatedAt ?? 0) > (baseline.updatedAt ?? 0)) return true
  return reinstallFingerprint(view) !== reinstallFingerprint(baseline)
}
