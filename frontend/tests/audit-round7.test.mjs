// Round-seven frontend regressions (static pins, same style as round6).
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const readWeb = (p) => readFileSync(join(root, '..', 'web', p), 'utf8')

test('dashboard: no bot card dash for non-admin; recent row keyboard', () => {
  const ov = read('src/pages/Overview.tsx')
  assert.match(ov, /const showBotCard = isAdmin \|\| !roleLoaded/)
  assert.match(ov, /\{showBotCard && \(/)
  assert.match(ov, /xl=\{statCol\}/)
  assert.match(ov, /tabIndex: 0/)
  assert.match(ov, /onKeyDown: \(e\) => \{/)
  assert.match(ov, /e\.key === 'Enter' \|\| e\.key === ' '/)
  assert.match(ov, /'aria-label': c\.name/)
})

test('portal: open tab expires pill and disables registration', () => {
  const js = readWeb('js/portal.js')
  assert.match(js, /applyExpiryState\(left <= 0\)/)
  assert.match(js, /data-expired/)
  assert.match(js, /btn\.disabled = true/)
  assert.match(js, /secret\.disabled = true/)
})

test('backup: pre-restore snapshots wired (list/download/restore/confirm, reauth, danger)', () => {
  const src = read('src/pages/settings/panelSections/BackupSection.tsx')
  // List endpoint + id/time/size rendering.
  assert.match(src, /request<\{ snapshots: Snapshot\[\] \}>\('\/api\/settings\/backup\/snapshots'\)/)
  assert.match(src, /fmtUnixDateTime\(fa, s\.created_at\)/)
  assert.match(src, /<time dateTime=\{new Date\(s\.created_at \* 1000\)\.toISOString\(\)\}/)
  assert.match(src, /<code dir="ltr"[^>]*>\{s\.id\}<\/code>/)
  // All three POSTs carry the snapshot id and the sensitive reauth.
  assert.match(src, /postDownload\('\/api\/settings\/backup\/snapshots\/download', \{ id: s\.id, \.\.\.r \}/)
  assert.match(src, /post\('\/api\/settings\/backup\/snapshots\/restore', \{ id: s\.id, passphrase, \.\.\.r \}\)/)
  assert.match(src, /'\/api\/settings\/backup\/snapshots\/confirm', \{ id: s\.id, \.\.\.r \}/)
  // Restore and confirm/delete ask a dangerous confirm naming the
  // snapshot before the reauth modal; restore needs the passphrase.
  assert.equal((src.match(/okButtonProps: \{ danger: true \}/g) ?? []).length, 3)
  assert.match(src, /snapshotPass\.length < 10/)
  assert.match(src, /askReauth\(\s*L\('Restore this snapshot\?'/s)
  // Mobile + a11y: wrapping 44px touch targets, per-row aria-labels,
  // live region for list changes, busy disables every action.
  assert.match(src, /flex: '1 1 120px', minHeight: 44/)
  assert.match(src, /aria-label=\{L\(`Download snapshot \$\{snapshotLabel\(s\)\}`/)
  assert.match(src, /aria-label=\{L\(`Restore snapshot \$\{snapshotLabel\(s\)\}`/)
  assert.match(src, /aria-label=\{L\(`Confirm and delete snapshot \$\{snapshotLabel\(s\)\}`/)
  assert.match(src, /aria-live="polite"/)
  assert.match(src, /disabled=\{!!snapshotBusy\}/)
  // Confirm refreshes the list from the server response; restore
  // invalidates everything (data replaced + a new snapshot appended).
  assert.match(src, /qc\.setQueryData\(\['backup-snapshots'\]/)
  assert.match(src, /await qc\.invalidateQueries\(\)/)
})
