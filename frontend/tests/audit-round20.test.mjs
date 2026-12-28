import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8')
const portalJs = read('../../web/js/portal.js')
const portalCss = read('../../web/css/portal.css')

// Round 20 (frontend/web/theme/portal).
test('manual IP success compares bound vs detected before green pill', () => {
  assert.match(portalJs, /sameIP\(r\.data\.bound_ip, r\.data\.detected_ip\)/)
  assert.match(portalJs, /pill-warn/)
  assert.match(portalJs, /boundOther/)
  // Fresh DNS test after registration, not the stale snapshot.
  assert.match(portalJs, /runDNSTest\(testBtn, true\)/)
})

test('dns test shows age, stale label, persistent failure, aria state', () => {
  assert.match(portalJs, /dnsAgeText/)
  assert.match(portalJs, /DNS_STALE_MS/)
  assert.match(portalJs, /dnsTestError\(STR\.dnsTestFail\)/)
  assert.match(portalJs, /aria-busy/)
  assert.match(portalJs, /aria-live', 'polite'/)
  assert.match(portalJs, /if \(!res\.ok\) throw/)
})

test('invalid manual IP and rate_limited get dedicated bilingual messages', () => {
  assert.match(portalJs, /reason === 'rate_limited'/)
  assert.match(portalJs, /STR\.invalidIp/)
  assert.match(portalJs, /آدرس IP دستی معتبر نیست/)
  assert.match(portalJs, /isValidIP\(manualIP\)/)
})

test('register row stacks on small phones, label translated, Enter works', () => {
  assert.match(portalCss, /@media \(max-width: 480px\)[\s\S]*\.reg-row \{\s*flex-direction: column/)
  assert.match(portalJs, /manual-ip-label/)
  assert.match(portalJs, /e\.target\.id !== 'manual-ip'/)
  assert.match(portalJs, /manualEl\.disabled = true/)
})

test('theme-locked portal toggle is disabled with a reason', () => {
  assert.match(portalJs, /themeActive/)
  assert.match(portalJs, /is-disabled/)
  assert.match(portalJs, /aria-disabled/)
  assert.match(portalCss, /\.btn\.is-disabled/)
})

test('imported theme preview: sample portal, widths, contrast/overflow warnings', () => {
  const themes = read('../src/pages/Themes.tsx')
  assert.match(themes, /ImportedPreview/)
  assert.match(themes, /contrastRatio/)
  assert.match(themes, /Mobile 320/)
  assert.match(themes, /Portal preview before importing/)
  // Long imported name cannot break the mobile row.
  assert.match(themes, /flex: '1 1 160px', minWidth: 0, overflowWrap: 'anywhere'/)
})

test('guide cert status is human and expiry is localised', () => {
  const guide = read('../src/pages/Guide.tsx')
  assert.match(guide, /certStatusLabel/)
  assert.match(guide, /fmtDateTime/)
  assert.doesNotMatch(guide, /\{cfg\.private_dns_cert_status \?\?/)
  const locale = read('../src/lib/locale.ts')
  assert.match(locale, /گواهی معتبر/)
  assert.match(locale, /acmeStatusLabel/)
})

test('node ACME form: labels, human status, hostname copy, unknown switch', () => {
  const unified = read('../src/pages/Unified.tsx')
  assert.match(unified, /htmlFor=\{`acme-domain-/)
  assert.match(unified, /htmlFor=\{`acme-email-/)
  assert.match(unified, /acmeStatusLabel\(f, g\.acme_status\)/)
  assert.match(unified, /CopyButton text=\{g\.acme_domain\}/)
  assert.match(unified, /وضعیت DoT نامشخص است/)
  assert.match(unified, /آمادگی DoH\/DoT نامشخص است/)
})

test('reseller node DoT hostname is separate from subscription subdomain', () => {
  const unified = read('../src/pages/Unified.tsx')
  assert.match(unified, /subDomainOf/)
  assert.match(unified, /نود نماینده: نام میزبان DoT این نود جدا از ساب‌دامین اشتراک/)
  assert.match(unified, /راهنمای رکورد A/)
  assert.match(unified, /const conflict =/)
  assert.match(unified, /نمی‌تواند نام میزبان DoT باشد/)
  // Existing contract only: acme-set + dot-enable actions.
  assert.match(unified, /'acme-set'/)
  assert.match(unified, /dot-enable/)
})

test('portal settings: title cap 64, logo remove gated, saved vs preview origin', () => {
  const sub = read('../src/pages/settings/SubscriptionTab.tsx')
  assert.match(sub, /maxLength=\{64\}/)
  assert.doesNotMatch(sub, /maxLength=\{80\}/)
  assert.match(sub, /disabled=\{logoBusy \|\| logoErr\}/)
  assert.match(sub, /آدرس فعلی مشترکین \(ذخیره‌شده\)/)
  assert.match(sub, /پیش‌نمایش زنده \(هنوز ذخیره نشده\)/)
})
