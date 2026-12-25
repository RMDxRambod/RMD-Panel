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
export const capType = (draft: CapDraft, next: number | null): CapDraft => ({
  unlimited: false,
  value: next,
  lastValue: next !== null && next > 0 ? next : draft.lastValue,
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

// One admin-defined panel product (bot web panel). Caps use the same
// wire convention: 0 = unlimited, null = incomplete draft.
export interface PanelProduct {
  id: string
  billing_mode: PanelBillingMode
  title: string
  enabled: boolean
  // Manual (دستی): fixed price + fixed duration + caps.
  price: number | null
  duration_days: number | null
  // Both models: caps (0 = unlimited).
  max_users: number | null
  traffic_cap_gb: number | null
  // Pay as you go: wallet pricing for this product.
  fixed_hourly: number | null
  user_hourly: number | null
  min_charge: number | null
}

export const newPanelProduct = (mode: PanelBillingMode): PanelProduct => ({
  id: `panel-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`,
  billing_mode: mode,
  title: '',
  enabled: true,
  price: null,
  duration_days: mode === 'manual' ? 30 : 0,
  max_users: 0,
  traffic_cap_gb: 0,
  fixed_hourly: null,
  user_hourly: null,
  min_charge: null,
})

export const panelProductValid = (p: PanelProduct): boolean => {
  if (p.max_users === null || p.traffic_cap_gb === null) return false
  if (p.billing_mode === 'manual') {
    return p.duration_days !== null && p.price !== null && p.price > 0
  }
  return p.fixed_hourly !== null && p.user_hourly !== null && p.min_charge !== null
}

// Buyer-facing one-liner: model name first, then the caps/price the
// buyer actually gets. An incomplete draft shows a dash, never a
// fake "unlimited".
export const panelProductPreview = (p: PanelProduct, fa: boolean): string => {
  const num = (n: number) => (fa ? n.toLocaleString('fa-IR') : n.toLocaleString('en-US'))
  const cap = (v: number | null, unitFa: string, unitEn: string) =>
    v === null ? '—' : v <= 0 ? (fa ? 'نامحدود' : 'unlimited') : `${num(v)} ${fa ? unitFa : unitEn}`
  const title = p.title.trim() ? `${p.title.trim()} · ` : ''
  if (p.billing_mode === 'manual') {
    const days =
      p.duration_days === null
        ? '—'
        : p.duration_days <= 0
          ? fa
            ? 'بدون محدودیت زمان'
            : 'no time limit'
          : `${num(p.duration_days)} ${fa ? 'روز' : 'days'}`
    const price = p.price !== null && p.price > 0 ? `${num(p.price)} ${fa ? 'تومان' : 'Toman'}` : '—'
    return fa
      ? `${title}دستی · ${days} · حداکثر ${cap(p.max_users, 'کاربر', 'users')} · حجم ${cap(p.traffic_cap_gb, 'گیگ', 'GB')} · ${price}`
      : `${title}Manual · ${days} · up to ${cap(p.max_users, 'کاربر', 'users')} · volume ${cap(p.traffic_cap_gb, 'گیگ', 'GB')} · ${price}`
  }
  const hourly = (v: number | null) => (v === null ? '—' : `${num(v)} ${fa ? 'تومان/ساعت' : 'Toman/hour'}`)
  const minCharge = p.min_charge === null ? '—' : `${num(p.min_charge)} ${fa ? 'تومان' : 'Toman'}`
  return fa
    ? `${title}Pay as you go · هزینه ثابت ${hourly(p.fixed_hourly)} · هر کاربر فعال ${hourly(p.user_hourly)} · حداقل شارژ ${minCharge} · حداکثر ${cap(p.max_users, 'کاربر', 'users')} · حجم ${cap(p.traffic_cap_gb, 'گیگ', 'GB')}`
    : `${title}Pay as you go · fixed ${hourly(p.fixed_hourly)} · per active user ${hourly(p.user_hourly)} · min charge ${minCharge} · up to ${cap(p.max_users, 'کاربر', 'users')} · volume ${cap(p.traffic_cap_gb, 'گیگ', 'GB')}`
}
