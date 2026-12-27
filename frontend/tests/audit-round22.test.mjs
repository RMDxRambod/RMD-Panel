// Audit round 22 frontend regression: parseLocaleNumber must
// accept an explicit leading '+' ("+5" is 5) while staying strict
// about a second sign, letters and exponent notation.
//
// Run: node --test tests/audit-round22.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const locale = readFileSync(join(root, 'src/lib/locale.ts'), 'utf8')

// Evaluate the real parser body from source (types stripped), so
// the test exercises behaviour, not just a source pin.
const start = locale.indexOf('export const parseLocaleNumber')
assert.ok(start >= 0, 'parseLocaleNumber exists')
const end = locale.indexOf('\n}\n', start)
assert.ok(end > start, 'parseLocaleNumber body found')
const body = locale
  .slice(start, end + 2)
  .replace('export const parseLocaleNumber = (v: string | undefined): number | null =>', 'return (v) =>')
const parseLocaleNumber = new Function(body)()

test('parseLocaleNumber accepts a leading plus sign', () => {
  assert.equal(parseLocaleNumber('+5'), 5)
  assert.equal(parseLocaleNumber('+۵'), 5)
  assert.equal(parseLocaleNumber('+.5'), 0.5)
  assert.equal(parseLocaleNumber('+5.25'), 5.25)
})

test('parseLocaleNumber stays strict otherwise', () => {
  assert.equal(parseLocaleNumber('-5'), -5)
  assert.equal(parseLocaleNumber('۵'), 5)
  assert.equal(parseLocaleNumber('++5'), null)
  assert.equal(parseLocaleNumber('+-5'), null)
  assert.equal(parseLocaleNumber('-+5'), null)
  assert.equal(parseLocaleNumber('+'), null)
  assert.equal(parseLocaleNumber('1e5'), null)
  assert.equal(parseLocaleNumber(''), null)
  assert.equal(parseLocaleNumber(undefined), null)
})
