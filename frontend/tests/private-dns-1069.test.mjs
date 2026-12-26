import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8')

// 1.0.69: Guide/Unified use the same Private DNS labels and
// contract as the subscription page and the host panel.
test('guide advertises only the ready private_dns contract', () => {
  const guide = read('../src/pages/Guide.tsx')
  assert.match(guide, /private_dns_ready/)
  assert.match(guide, /private_dns_hostname/)
  assert.match(guide, /guide\.testTitle/)
  assert.doesNotMatch(guide, /tls\?\.dot_domain \|\| cfg\.tls\?\.domain/)
})

test('guide labels match the subscription page', () => {
  const i18n = read('../src/i18n/panelPages.ts')
  for (const label of [
    'نام میزبان Private DNS',
    'تست اتصال DNS',
    'وضعیت گواهی',
    'دیتای سیم‌کارت',
    'DNS Changer',
    'IPv6',
    'Private DNS hostname',
    'DNS connection test',
  ]) {
    assert.ok(i18n.includes(label), `missing label ${label}`)
  }
})

test('unified labels the node hostname and cert status', () => {
  const unified = read('../src/pages/Unified.tsx')
  assert.match(unified, /نام میزبان Private DNS \(DoT\)/)
  assert.match(unified, /تست اتصال DNS/)
  assert.match(unified, /transports_available/)
})
