// Node reinstall commands shown on the server panel's Nodes page.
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
