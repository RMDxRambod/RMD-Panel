// Panel billing models + the unlimited-cap field state machine.
//
// Two reseller-panel models exist everywhere (master-panel create,
// bot-web-panel panel products, buyer preview):
//   - "payg"   — Pay as you go: wallet, fixed fee + per active user,
//                minimum charge; no fixed duration while balance lasts.
//   - "manual" — دستی / Manual: fixed duration, user cap, traffic
//                cap and a fixed price, like a classic panel plan.
// Neither model is ever pre-selected: the admin picks one first and
// only then sees that model's form.
//
// Cap fields store 0 = unlimited on the wire, but the *draft* keeps
// "unlimited" (the switch) separate from the typed number. The old
// form derived the switch from the number (value <= 0), so clearing
// the number flipped the switch on, disabled the field and made a
// real cap impossible to type. Here clearing only empties the draft:
// it never turns unlimited on and never restores the old number;
// typing a number turns the switch off; turning the switch on hides
// the number, turning it off brings back the last typed value (or an
// empty, editable field). An empty/zero draft with the switch off is
// invalid (null) and blocks saving — it is never saved as unlimited.

export type PanelBillingMode = 'payg' | 'manual'

export const panelModelLabel = (mode: string, fa: boolean): string =>
  mode === 'manual'
    ? fa
      ? 'دستی'
      : 'Manual'
    : mode === 'payg'
      ? 'Pay as you go'
      : mode === 'trial'
        ? fa
          ? 'تست'
          : 'Trial'
        : fa
          ? 'قدیمی'
          : 'Legacy'

export interface CapDraft {
  unlimited: boolean
  value: number | null
  lastValue: number | null
}

export const initCap = (stored: number | null | undefined): CapDraft =>
  stored === null || stored === undefined
    ? { unlimited: false, value: null, lastValue: null }
    : stored > 0
      ? { unlimited: false, value: stored, lastValue: stored }
      : { unlimited: true, value: null, lastValue: null }

// Typing (or clearing) the number: a real number turns the unlimited
// switch off; clearing leaves an empty editable field with the switch
// still off — it does not become unlimited and the old number does
// not come back.
export const capType = (_draft: CapDraft, next: number | null): CapDraft => ({
  unlimited: false,
  value: next,
  // Clearing forgets the old number for good: clear -> Unlimited on
  // -> off must come back empty, never resurrect the cleared value.
  lastValue: next !== null && next > 0 ? next : null,
})

export const capToggle = (draft: CapDraft, unlimited: boolean): CapDraft =>
  unlimited
    ? { ...draft, unlimited: true, lastValue: draft.value !== null && draft.value > 0 ? draft.value : draft.lastValue }
    : { unlimited: false, value: draft.lastValue, lastValue: draft.lastValue }

// Wire value: 0 only when the switch is on; a typed positive number
// as-is; null = incomplete/invalid draft (empty or 0 typed with the
// switch off) which must block saving, never silently unlimited.
export const capStored = (draft: CapDraft): number | null =>
  draft.unlimited ? 0 : draft.value !== null && draft.value > 0 ? draft.value : null

export const capValid = (draft: CapDraft): boolean => capStored(draft) !== null

// One admin-defined panel product (bot web panel), shaped exactly
// like the Go contract (panelProduct in internal/web/payg.go):
//   { id, name, billing_mode, enabled, duration_days, max_users,
//     traffic_cap_gb?, price? }
// There is no per-product title and no per-product hourly price:
// PAYG products bill at the global fixed_hourly / user_hourly and
// start at the global panel_min_balance, and a PAYG product has no
// fixed price and no traffic cap (the backend rejects both).
// traffic_cap_gb and price are omitempty on the wire, so a stored
// 0 (unlimited volume) arrives ABSENT — normalizePanelProduct is
// the only way server rows enter the form, and it restores the 0
// instead of leaving undefined to crash previews (NaN GB) or
// p.title.trim() on a field that never existed.
export interface PanelProduct {
  id: string
  name: string
  billing_mode: PanelBillingMode
  enabled: boolean
  // Manual: required fixed term (> 0). PAYG: 0 = no fixed term
  // (balance-driven), > 0 = each purchase grants that many days.
  duration_days: number | null
  // Calendar months (round 84): term end is calendar-based,
  // months + days. 0 = none.
  duration_months: number | null
  // Manual monthly pricing: price = rate * max_users *
  // duration_months. 0 = fixed price instead.
  price_per_user_month: number | null
  // Both models: 0 = unlimited, null = incomplete draft.
  max_users: number | null
  // Manual only: 0 = unlimited. PAYG is always 0 (no volume cap).
  traffic_cap_gb: number | null
  // Manual only: fixed price. PAYG is always 0.
  price: number | null
}

// Backend bounds (validatePanelProducts): name <= 80 runes,
// duration 0..36500 (manual > 0), max_users 0..1000000,
// traffic 0..2^33 GB, manual price 1..10^12 Toman.
export const PANEL_PRODUCT_LIMITS = {
  nameRunes: 80,
  durationDays: 36500,
  durationMonths: 120,
  maxUsers: 1000000,
  trafficGB: 2 ** 33,
  price: 1000000000000,
  count: 50,
} as const

const numOr = (v: unknown, fallback: number): number =>
  typeof v === 'number' && Number.isFinite(v) ? v : fallback

export const normalizePanelProduct = (raw: unknown): PanelProduct => {
  const r = (raw ?? {}) as Record<string, unknown>
  const mode: PanelBillingMode = r.billing_mode === 'manual' ? 'manual' : 'payg'
  return {
    id: typeof r.id === 'string' && r.id ? r.id : `panel-${Math.random().toString(36).slice(2, 10)}`,
    name: typeof r.name === 'string' ? r.name : '',
    billing_mode: mode,
    enabled: r.enabled === true,
    duration_days: numOr(r.duration_days, 0),
    duration_months: numOr(r.duration_months, 0),
    price_per_user_month: mode === 'manual' ? numOr(r.price_per_user_month, 0) : 0,
    max_users: numOr(r.max_users, 0),
    // omitempty: absent traffic_cap_gb / price means stored 0.
    traffic_cap_gb: mode === 'manual' ? numOr(r.traffic_cap_gb, 0) : 0,
    price: mode === 'manual' ? numOr(r.price, 0) : 0,
  }
}

export const normalizePanelProducts = (raw: unknown): PanelProduct[] =>
  Array.isArray(raw) ? raw.map(normalizePanelProduct) : []

// The exact wire row: only fields the backend stores, so nothing
// the admin typed is silently dropped on save and no unsupported
// field is ever sent.
// Derived monthly total (0 when not monthly-priced).
export const panelProductEffectivePrice = (p: PanelProduct): number =>
  p.billing_mode === 'manual' &&
  (p.price_per_user_month ?? 0) > 0 &&
  (p.max_users ?? 0) > 0 &&
  (p.duration_months ?? 0) > 0
    ? (p.price_per_user_month as number) * (p.max_users as number) * (p.duration_months as number)
    : (p.price ?? 0)

export const serializePanelProduct = (p: PanelProduct) => ({
  id: p.id,
  name: p.name.trim(),
  billing_mode: p.billing_mode,
  enabled: p.enabled,
  duration_days: p.duration_days ?? 0,
  duration_months: p.duration_months ?? 0,
  max_users: p.max_users ?? 0,
  traffic_cap_gb: p.billing_mode === 'manual' ? (p.traffic_cap_gb ?? 0) : 0,
  price: p.billing_mode === 'manual' ? panelProductEffectivePrice(p) : 0,
  price_per_user_month: p.billing_mode === 'manual' ? (p.price_per_user_month ?? 0) : 0,
})

// A fresh product starts incomplete on purpose: caps are empty
// drafts the admin must fill or explicitly switch to Unlimited —
// never a silent unlimited user/volume cap on a sellable product.
export const newPanelProduct = (mode: PanelBillingMode): PanelProduct => ({
  id: `panel-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
  billing_mode: mode,
  name: '',
  enabled: true,
  duration_days: mode === 'manual' ? 30 : null,
  duration_months: 0,
  price_per_user_month: 0,
  max_users: null,
  traffic_cap_gb: mode === 'manual' ? null : 0,
  price: mode === 'manual' ? null : 0,
})

const intIn = (v: number | null, min: number, max: number): boolean =>
  v !== null && Number.isInteger(v) && v >= min && v <= max

// Mirrors validatePanelProducts exactly, so the form never shows
// as valid a state the backend would reject wholesale on save.
export const panelProductValid = (p: PanelProduct): boolean => {
  if ([...p.name.trim()].length > PANEL_PRODUCT_LIMITS.nameRunes) return false
  if (!intIn(p.max_users, 0, PANEL_PRODUCT_LIMITS.maxUsers)) return false
  if (!intIn(p.duration_months, 0, PANEL_PRODUCT_LIMITS.durationMonths)) return false
  if (p.billing_mode === 'manual') {
    const termOk =
      intIn(p.duration_days, 0, PANEL_PRODUCT_LIMITS.durationDays) &&
      ((p.duration_days ?? 0) > 0 || (p.duration_months ?? 0) > 0)
    const monthly = (p.price_per_user_month ?? 0) > 0
    const priceOk = monthly
      ? intIn(p.price_per_user_month, 1, PANEL_PRODUCT_LIMITS.price) &&
        (p.duration_months ?? 0) > 0 &&
        (p.max_users ?? 0) > 0 &&
        panelProductEffectivePrice(p) <= PANEL_PRODUCT_LIMITS.price
      : intIn(p.price, 1, PANEL_PRODUCT_LIMITS.price) && (p.price_per_user_month ?? 0) === 0
    return (
      termOk &&
      p.traffic_cap_gb !== null &&
      Number.isFinite(p.traffic_cap_gb) &&
      p.traffic_cap_gb >= 0 &&
      p.traffic_cap_gb <= PANEL_PRODUCT_LIMITS.trafficGB &&
      priceOk
    )
  }
  return (
    intIn(p.duration_days, 0, PANEL_PRODUCT_LIMITS.durationDays) &&
    p.traffic_cap_gb === 0 &&
    p.price === 0 &&
    (p.price_per_user_month ?? 0) === 0
  )
}

export interface PaygPrices {
  fixed_hourly?: number | null
  user_hourly?: number | null
  panel_min_balance?: number | null
  min_charge?: number | null
}

// Buyer-facing one-liner: model name first, then what the buyer
// actually gets. PAYG prices are the global wallet prices (the
// product carries none); an incomplete draft shows a dash, never
// a fake "unlimited" — and a Manual product with no/invalid term
// is a dash, never "no time limit".
export const panelProductPreview = (p: PanelProduct, fa: boolean, prices: PaygPrices = {}): string => {
  const num = (n: number) => (fa ? n.toLocaleString('fa-IR') : n.toLocaleString('en-US'))
  const cap = (v: number | null, unitFa: string, unitEn: string) =>
    v === null || !Number.isFinite(v)
      ? '—'
      : v <= 0
        ? fa
          ? 'نامحدود'
          : 'unlimited'
        : `${num(v)} ${fa ? unitFa : unitEn}`
  const name = p.name.trim() ? `${p.name.trim()} · ` : ''
  if (p.billing_mode === 'manual') {
    const termParts = [
      (p.duration_months ?? 0) > 0 ? `${num(p.duration_months as number)} ${fa ? 'ماه' : 'month(s)'}` : '',
      (p.duration_days ?? 0) > 0 ? `${num(p.duration_days as number)} ${fa ? 'روز' : 'days'}` : '',
    ].filter(Boolean)
    const days = termParts.length ? termParts.join(' + ') : '—'
    const eff = panelProductEffectivePrice(p)
    const price = eff > 0 ? `${num(eff)} ${fa ? 'تومان' : 'Toman'}` : '—'
    return fa
      ? `${name}دستی · ${days} · حداکثر ${cap(p.max_users, 'کاربر', 'users')} · حجم ${cap(p.traffic_cap_gb, 'گیگ', 'GB')} · ${price}`
      : `${name}Manual · ${days} · up to ${cap(p.max_users, 'کاربر', 'users')} · volume ${cap(p.traffic_cap_gb, 'گیگ', 'GB')} · ${price}`
  }
  const hourly = (v: number | null | undefined) =>
    v === null || v === undefined || !Number.isFinite(v) ? '—' : `${num(v)} ${fa ? 'تومان/ساعت' : 'Toman/hour'}`
  const minBalance =
    prices.panel_min_balance === null || prices.panel_min_balance === undefined
      ? '—'
      : `${num(prices.panel_min_balance)} ${fa ? 'تومان' : 'Toman'}`
  const term =
    p.duration_days === null
      ? '—'
      : p.duration_days > 0
        ? `${num(p.duration_days)} ${fa ? 'روز' : 'days'}`
        : fa
          ? 'بدون انقضای ثابت تا وقتی موجودی هست'
          : 'no fixed expiry while balance remains'
  return fa
    ? `${name}Pay as you go · ${term} · هزینه ثابت ${hourly(prices.fixed_hourly)} · هر کاربر فعال ${hourly(prices.user_hourly)} · حداقل موجودی شروع ${minBalance} · حداکثر ${cap(p.max_users, 'کاربر', 'users')} · حجم نامحدود`
    : `${name}Pay as you go · ${term} · fixed ${hourly(prices.fixed_hourly)} · per active user ${hourly(prices.user_hourly)} · min starting balance ${minBalance} · up to ${cap(p.max_users, 'کاربر', 'users')} · unlimited volume`
}

// What a reseller's term actually is, for list/form labels. A
// Manual panel's real end is panel_offer_expires_at (expires_at is
// zeroed for manual), so an expired Manual panel must read
// "expired", never "lifetime" / "while balance remains".
export type ResellerTerm =
  | { kind: 'expired'; unix: number }
  | { kind: 'date'; unix: number }
  | { kind: 'balance' }
  | { kind: 'lifetime' }

export const resellerTerm = (
  mode: string,
  panelOfferExpiresAt: number | undefined,
  expiresAt: number | undefined,
  nowSec: number,
): ResellerTerm => {
  const offer = panelOfferExpiresAt ?? 0
  if (mode === 'manual') {
    return offer > nowSec ? { kind: 'date', unix: offer } : { kind: 'expired', unix: offer }
  }
  if (offer > 0) return offer > nowSec ? { kind: 'date', unix: offer } : { kind: 'expired', unix: offer }
  if (mode === 'payg') return { kind: 'balance' }
  const legacy = expiresAt ?? 0
  if (legacy > 0) return legacy > nowSec ? { kind: 'date', unix: legacy } : { kind: 'expired', unix: legacy }
  return { kind: 'lifetime' }
}
