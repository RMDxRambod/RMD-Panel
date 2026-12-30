import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

import { fetchWithTimeout, roleGateState } from '../src/lib/roleGate.ts'
import { safePreviewColor, safePreviewRadius, styleFromImportedCSS } from '../src/lib/themePreview.ts'

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8')

// Round 58 (1): the imported-theme preview renders pasted/file CSS
// before the server sanitize on import. No extracted value may carry
// an external reference into the inline style, or the admin's
// browser fetches it just from previewing.
const EXTERNAL = /url\s*\(|image-set|cross-fade|https?:|\/\/|var\s*\(|\\/i

test('imported preview: external-url variables fall back, nothing loads pre-sanitize', () => {
  const vectors = [
    ':root{--bg:url(https://attacker.example/track.png)}',
    ':root{--bg:url(//attacker.example/track.png)}',
    ':root{--bg:image-set("https://attacker.example/x.png" 1x)}',
    ':root{--bg:cross-fade(url(https://attacker.example/x.png), red)}',
    ':root{--bg:linear-gradient(red, blue), url(https://attacker.example/x.png)}',
    ':root{--bg:u\\72l(https://attacker.example/x.png)}',
    ':root{--bg:var(--evil)}',
    ':root{--panel:url(data:image/png;base64,AAAA)}',
    ':root{--card:url(https://attacker.example/x.png)}',
    ':root{--cyan:image-set(url(https://attacker.example/x.png) 1x)}',
    ':root{--ink:url(https://attacker.example/x.png)}',
    ':root{--ink-dim:expression(alert(1))}',
    ':root{--radius:url(https://attacker.example/x.png)}',
    '<style>:root{--bg:url(https://attacker.example/x.png)}</style><img src="https://attacker.example/y.png">',
    ':root{--bg:#fff;--panel:url(https://attacker.example/x.png)}',
  ]
  for (const css of vectors) {
    const style = styleFromImportedCSS(css)
    for (const [field, value] of Object.entries(style)) {
      assert.doesNotMatch(value, EXTERNAL, `${field}=${value} from ${css}`)
    }
  }
  // The exact pre-sanitize vector: background must be the default,
  // not the attacker's image.
  assert.equal(styleFromImportedCSS(':root{--bg:url(https://attacker.example/t.png)}').bg, '#02040a')
  assert.equal(styleFromImportedCSS(':root{--panel:url(https://attacker.example/t.png)}').card, 'rgba(13,20,38,0.85)')
})

test('imported preview: legitimate colours, gradients and radii survive', () => {
  const style = styleFromImportedCSS(
    ':root{--bg:linear-gradient(135deg,#0b0618,#1e1033);--ink:#f3eaff;--panel:rgba(13,20,38,0.85);--ink-dim:#94a3b8;--cyan:oklch(0.7 0.15 230);--radius:18px}',
  )
  assert.equal(style.bg, 'linear-gradient(135deg,#0b0618,#1e1033)')
  assert.equal(style.fg, '#f3eaff')
  assert.equal(style.card, 'rgba(13,20,38,0.85)')
  assert.equal(style.muted, '#94a3b8')
  assert.equal(style.accent, 'oklch(0.7 0.15 230)')
  assert.equal(style.radius, '18px')
  assert.equal(safePreviewColor('hsl(210 50% 40% / 0.5)', 'x'), 'hsl(210 50% 40% / 0.5)')
  assert.equal(safePreviewColor('rebeccapurple', 'x'), 'rebeccapurple')
  assert.equal(safePreviewColor('#abc !important', 'x'), '#abc')
  // Gradient is a background-only allowance: a text/accent field
  // rejects it instead of breaking the gradient stops.
  assert.equal(safePreviewColor('linear-gradient(red,blue)', 'x'), 'x')
  assert.equal(safePreviewRadius('1rem 2rem / 50%', 'x'), '1rem 2rem / 50%')
  assert.equal(safePreviewRadius('clamp(8px, 2vw, 24px)', 'x'), 'clamp(8px, 2vw, 24px)')
  assert.equal(safePreviewRadius('18px; background:url(https://attacker.example/x)', 'x'), 'x')
})

test('imported preview: Themes page renders only allowlisted values', () => {
  const themes = read('../src/pages/Themes.tsx')
  assert.match(themes, /from '..\/lib\/themePreview'/)
  assert.match(themes, /styleFromImportedCSS\(css\)/)
  // No local raw extraction left to bypass the allowlist.
  assert.doesNotMatch(themes, /function cssVar\(/)
  assert.doesNotMatch(themes, /dangerouslySetInnerHTML|srcDoc/)
})

// Round 58 (2): role-loading must settle on /api/auth/me error or
// timeout — definite retry/sign-in state, never eternal loading.
test('role gate: loading only in flight, error is definite, ready wins', () => {
  assert.equal(roleGateState({ loaded: false, error: null }), 'loading')
  assert.equal(roleGateState({ loaded: false, error: new Error('401') }), 'error')
  assert.equal(roleGateState({ loaded: false, error: new Error('request timed out') }), 'error')
  assert.equal(roleGateState({ loaded: true, error: null }), 'ready')
  // A refetch error after a known role keeps the page.
  assert.equal(roleGateState({ loaded: true, error: new Error('network') }), 'ready')
})

test('role gate: a hung /api/auth/me times out and aborts', async () => {
  let aborted = false
  await assert.rejects(
    fetchWithTimeout((signal) => {
      signal.addEventListener('abort', () => { aborted = true })
      return new Promise(() => {}) // server accepts, never answers
    }, 20),
    /timed out/,
  )
  assert.equal(aborted, true)
  // A fetcher that honours the signal (fetch) also settles.
  await assert.rejects(
    fetchWithTimeout(
      (signal) => new Promise((_resolve, reject) =>
        signal.addEventListener('abort', () => reject(new Error('aborted')))),
      20,
    ),
  )
  // Fast success/failure pass through untouched.
  assert.equal(await fetchWithTimeout(async () => 'admin', 1000), 'admin')
  await assert.rejects(fetchWithTimeout(async () => { throw new Error('401') }, 1000), /401/)
})

test('role gate: AdminRoute and useMe wire error/timeout to a definite state', () => {
  const app = read('../src/App.tsx')
  const panel = read('../src/lib/panel.ts')
  // Error branch (retry + sign in) is checked before the loading card.
  assert.ok(app.indexOf("roleGate === 'error'") < app.indexOf("roleGate === 'loading'"))
  assert.match(app, /refetchRole/)
  assert.match(app, /signOut\(\)/)
  assert.doesNotMatch(app, /if \(!roleLoaded\) return <Card loading/)
  // /api/auth/me itself: hard timeout, no silent auto-retry loop.
  assert.match(panel, /fetchWithTimeout\(\(signal\) => request<Me>\('\/api\/auth\/me', \{ signal \}\), ME_REQUEST_TIMEOUT_MS\)/)
  assert.match(panel, /retry: false/)
})
