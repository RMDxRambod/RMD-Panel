// Game-downloads switch in the client form (static pins, same style as
// the audit-round* tests). The host panel exposes «دانلود بازی: باز»;
// the server panel must match: enable_downloads in the user's custom
// policies opens downloads for enabled game categories. It is the only
// exception to gaming-only filtering — no other locked/non-gaming
// service may surface in this form.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p) => readFileSync(join(root, p), 'utf8')
const form = read('src/pages/clients/ClientFormModal.tsx')

test('client form: game-downloads switch with fa/en labels, shown for create and edit', () => {
  assert.match(form, /name="game_downloads"/)
  assert.match(form, /'دانلود بازی: باز' : 'Game downloads: open'/)
  assert.match(form, /name="game_downloads"[\s\S]*?valuePropName="checked"[\s\S]*?<Switch \/>/)
  // Not gated on editing and not buried in Advanced: it sits in the
  // main form, before the Collapse, so create and edit both get it.
  assert.doesNotMatch(form, /\{editing && \(\s*<Form\.Item\s+name="game_downloads"/)
  assert.ok(form.indexOf('name="game_downloads"') < form.indexOf('<Collapse'))
})

test('client form: switch seeds from custom_policies and the picker never carries the key', () => {
  assert.match(form, /const GAME_DOWNLOADS_POLICY = 'enable_downloads'/)
  assert.match(form, /game_downloads: client \? \(client\.custom_policies \?\? \[\]\)\.includes\(GAME_DOWNLOADS_POLICY\) : true/)
  // Seeded picker policies exclude it (the switch owns it), and so do
  // Select all and the picker options.
  assert.match(form, /policies: \(client\?\.custom_policies \?\? \[\]\)\.filter\(\(k\) => !hiddenFromPicker\(k\)\)/)
  assert.match(form, /const hiddenFromPicker = \(key: string\) => NON_GAMING_POLICIES\.has\(key\) \|\| key === GAME_DOWNLOADS_POLICY/)
  assert.equal((form.match(/!hiddenFromPicker\(p\.key\)/g) ?? []).length, 2)
})

test('client form: saving adds/removes only enable_downloads, other policies untouched', () => {
  assert.match(form, /const selectedPolicies = \(v\.policies \?\? \[\]\)\.filter\(\(k\) => !hiddenFromPicker\(k\) && !lockedKeys\.has\(k\)\)/)
  assert.match(form, /custom_policies: v\.game_downloads \? \[\.\.\.selectedPolicies, GAME_DOWNLOADS_POLICY\] : selectedPolicies/)
  // One shared base payload: create and edit both send it.
  assert.match(form, /post<ClientRow>\('\/api\/clients\/add', \{\s*\.\.\.base,/)
  assert.match(form, /body: JSON\.stringify\(\{\s*\.\.\.base,/)
})

test('client form: no other locked/non-gaming service surfaces', () => {
  const block = form.match(/const NON_GAMING_POLICIES = new Set\(\[([\s\S]*?)\]\)/)?.[1] ?? ''
  for (const key of [
    'enable_discord', 'enable_twitch', 'enable_kick', 'enable_spotify',
    'enable_soundcloud', 'enable_google', 'enable_social',
    'enable_platforms_extra', 'enable_ai', 'enable_dev403',
    'enable_adblock', 'enable_familysafe',
  ]) {
    assert.ok(block.includes(`'${key}'`), `${key} stays filtered out`)
  }
  // enable_downloads is not a generic/non-gaming entry any more; the
  // literal appears exactly once, as the switch's policy constant.
  assert.ok(!block.includes('enable_downloads'))
  assert.equal((form.match(/enable_downloads/g) ?? []).length, 1)
})
