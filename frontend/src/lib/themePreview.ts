// Imported-theme preview values (round 58).
//
// The "preview before importing" card renders CSS the admin pasted or
// loaded from a file BEFORE the server sanitizer (SanitizeThemeCSS)
// ever sees it. The extracted variables land in inline style custom
// properties that feed `background: var(--bg)` etc., so a raw value
// like `--bg: url(https://attacker.example/track.png)` (or
// image-set()/cross-fade()/a gradient layer with a url) made the
// admin's browser fetch an external URL just from previewing —
// before import, before sanitize. Preview values are therefore
// allowlist-validated here: only plain colours, safe gradients
// (background fields only) and plain lengths survive; anything that
// can reference a resource falls back to the portal default. The
// server-side sanitize on import is unchanged and still authoritative
// for what subscribers get.
export interface ImportedThemeStyle {
  bg: string
  fg: string
  card: string
  muted: string
  accent: string
  radius: string
  family: string
}

// Raw variable lookup in unsanitized CSS text. The returned string is
// untrusted: never put it in a style without safePreview* below.
export function cssVarValue(css: string, names: string[]): string {
  for (const n of names) {
    const m = css.match(new RegExp(`${n}\\s*:\\s*([^;}\\n]+)`))
    if (m) return m[1].trim()
  }
  return ''
}

// Constructs that can load a resource or smuggle one past a naive
// check (CSS escapes, quotes, comments, var() indirection to a
// variable this preview does not define, ...). Any hit rejects the
// whole value; the allowlist shapes below are the real gate.
const BANNED = /\\|['"`<>;{}:]|\/\*|\/\/|(?:url|image|cross-fade|element|var|attr|env|expression|paint|src)\s*\(/i
const MAX_VALUE_LEN = 512

function clean(value: string): string {
  return value.trim().replace(/\s*!important\s*$/i, '').trim()
}

function acceptable(value: string): boolean {
  return value.length > 0 && value.length <= MAX_VALUE_LEN && !BANNED.test(value)
}

const COLOR_FNS = new Set([
  'rgb', 'rgba', 'hsl', 'hsla', 'hwb', 'lab', 'lch', 'oklab', 'oklch',
  'color', 'color-mix',
])
const GRADIENT_FNS = new Set([
  'linear-gradient', 'radial-gradient', 'conic-gradient',
  'repeating-linear-gradient', 'repeating-radial-gradient',
  'repeating-conic-gradient',
])
const LENGTH_FNS = new Set(['calc', 'clamp', 'min', 'max'])

// Inner text of an allowed function: numbers, units, colour keywords
// and nested allowed functions only — no strings, no resource refs
// (BANNED already ran over the whole value).
const FN_INNER = /^[\w\s.,%+\-/*()#]+$/

function isFunctionCall(value: string, fns: Set<string>): boolean {
  const m = value.match(/^([a-z-]+)\(([\s\S]*)\)$/i)
  if (!m || !fns.has(m[1].toLowerCase())) return false
  if (!FN_INNER.test(m[2])) return false
  // Balanced parentheses, so a layer cannot break out of its function.
  let depth = 0
  for (const ch of value) {
    if (ch === '(') depth++
    else if (ch === ')') {
      depth--
      if (depth < 0) return false
    }
  }
  return depth === 0
}

function isColor(value: string): boolean {
  if (/^#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})$/i.test(value)) return true
  // Named colour / transparent / currentColor: a bare word cannot
  // reference a resource.
  if (/^[a-z]+$/i.test(value)) return true
  return isFunctionCall(value, COLOR_FNS)
}

// Split on commas that are not inside parentheses (gradient layers).
function splitLayers(value: string): string[] {
  const layers: string[] = []
  let depth = 0
  let start = 0
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]
    if (ch === '(') depth++
    else if (ch === ')') depth--
    else if (ch === ',' && depth === 0) {
      layers.push(value.slice(start, i).trim())
      start = i + 1
    }
  }
  layers.push(value.slice(start).trim())
  return layers
}

// A preview colour, or the fallback when the imported value is not a
// plain colour. Background fields may also keep gradient layers
// (still resource-free: every layer must itself validate).
export function safePreviewColor(value: string, fallback: string, allowGradient = false): string {
  const v = clean(value)
  if (!acceptable(v)) return fallback
  if (isColor(v)) return v
  if (allowGradient) {
    const layers = splitLayers(v)
    if (layers.length > 0 && layers.every((l) => isColor(l) || isFunctionCall(l, GRADIENT_FNS))) return v
  }
  return fallback
}

const LENGTH = /^\d*\.?\d+(?:px|rem|em|%|vh|vw|vmin|vmax|ch|ex)?$/i

export function safePreviewRadius(value: string, fallback: string): string {
  const v = clean(value)
  if (!acceptable(v)) return fallback
  if (isFunctionCall(v, LENGTH_FNS)) return v
  // 1-4 lengths, optionally a second group after a slash
  // (border-radius shorthand).
  const groups = v.split('/').map((g) => g.trim())
  if (groups.length > 2) return fallback
  const ok = groups.every((g) => {
    const parts = g.split(/\s+/)
    return parts.length >= 1 && parts.length <= 4 && parts.every((p) => LENGTH.test(p))
  })
  return ok ? v : fallback
}

// The style the imported-theme preview may render: every field has
// passed the allowlist above, so rendering it cannot fetch anything.
export function styleFromImportedCSS(css: string): ImportedThemeStyle {
  return {
    bg: safePreviewColor(cssVarValue(css, ['--bg']), '#02040a', true),
    fg: safePreviewColor(cssVarValue(css, ['--ink']), '#f8fafc'),
    card: safePreviewColor(cssVarValue(css, ['--panel', '--card']), 'rgba(13,20,38,0.85)', true),
    muted: safePreviewColor(cssVarValue(css, ['--ink-dim', '--muted']), '#94a3b8'),
    accent: safePreviewColor(cssVarValue(css, ['--cyan', '--accent']), '#38bdf8'),
    radius: safePreviewRadius(cssVarValue(css, ['--radius']), '18px'),
    family: 'imported',
  }
}
