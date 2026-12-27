// One locale for every number/date the panel prints. Persian means
// Persian digits and the Jalali calendar (fa-IR), never the browser
// default: a fa operator on an en-US browser used to read Gregorian
// dates and Latin digits in the bot web panel while the rest of the
// panel showed Jalali.
export const localeOf = (fa: boolean) => (fa ? 'fa-IR' : 'en-US')

export const fmtNum = (fa: boolean, n: number) =>
  Number(n || 0).toLocaleString(localeOf(fa))

// Persian/Arabic digits typed into a numeric field are real input,
// not a reason to bounce the field back to its old value: antd's
// InputNumber parses with Number(), so "۱۲۳" became NaN and the
// controlled value snapped back. Every cap/price InputNumber uses
// this parser/formatter pair. Clearing the field parses to null
// (an incomplete draft that blocks saving), never to 0 — a cleared
// price must not preview as "free" and a cleared cap must not
// become unlimited.
export const parseLocaleNumber = (v: string | undefined): number | null => {
  const cleaned = String(v ?? '')
    .replace(/[۰-۹]/g, (c) => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(c)))
    .replace(/[٠-٩]/g, (c) => String('٠١٢٣٤٥٦٧٨٩'.indexOf(c)))
    .replace(/٫/g, '.')
    .replace(/[،,\s_٬]/g, '')
  // Strict: "1e5" is invalid input, never 15; letters or a
  // second sign/dot reject instead of being stripped away.
  // An explicit leading '+' is a real sign ("+5" is 5).
  if (!/^[+-]?(\d+(\.\d*)?|\.\d+)$/.test(cleaned)) return null
  const n = Number(cleaned)
  return Number.isFinite(n) ? n : null
}

// Parser-only variant for fields without a locale formatter:
// Persian digits still parse instead of bouncing the field.
export const localeNumberParserProps = {
  parser: (v: string | undefined) => parseLocaleNumber(v) as unknown as number,
}

export const localeNumberProps = (fa: boolean) => ({
  formatter: (v: number | string | undefined) => {
    if (v === undefined || v === null || v === '') return ''
    const text = fmtNum(fa, Number(v))
    // Keep a just-typed decimal separator visible (1. -> ۱٫) so a
    // fractional traffic cap can actually be typed.
    return /[.\u066B]$/.test(String(v)) ? text + (fa ? '\u066B' : '.') : text
  },
  parser: (v: string | undefined) => parseLocaleNumber(v) as unknown as number,
})

// Unix seconds -> Jalali (fa) / Gregorian (en) date-time, Tehran for
// fa so the day named matches the bot/mini-app/portal surfaces.
export const fmtUnixDateTime = (fa: boolean, ts: number) => {
  if (!ts) return '—'
  const d = new Date(ts * 1000)
  if (isNaN(d.getTime())) return '—'
  return fa
    ? d.toLocaleString('fa-IR', { timeZone: 'Asia/Tehran' })
    : d.toLocaleString('en-US')
}

export const fmtDateTime = (fa: boolean, d: Date) =>
  fa
    ? d.toLocaleString('fa-IR', { timeZone: 'Asia/Tehran' })
    : d.toLocaleString('en-US')

export const fmtDate = (fa: boolean, d: Date) =>
  fa
    ? d.toLocaleDateString('fa-IR', { timeZone: 'Asia/Tehran' })
    : d.toLocaleDateString('en-US')

// Order/ticket/wallet status + kind + pay-method labels. The raw
// machine value stays the fallback for a value this build predates,
// but a known value never renders as bare English in the fa UI.
const LABELS: Record<string, [string, string]> = {
  // order status
  pending: ['Pending', 'در انتظار'],
  awaiting_payment: ['Awaiting payment', 'در انتظار پرداخت'],
  provisioning: ['Provisioning', 'در حال ساخت'],
  approved: ['Approved', 'تأییدشده'],
  rejected: ['Rejected', 'ردشده'],
  paid: ['Paid', 'پرداخت‌شده'],
  delivered: ['Delivered', 'تحویل‌شده'],
  cancelled: ['Cancelled', 'لغوشده'],
  canceled: ['Cancelled', 'لغوشده'],
  expired: ['Expired', 'منقضی'],
  failed: ['Failed', 'ناموفق'],
  refunded: ['Refunded', 'برگشت‌خورده'],
  // ticket status
  open: ['Open', 'باز'],
  answered: ['Answered', 'پاسخ‌داده‌شده'],
  closed: ['Closed', 'بسته'],
  // order kind
  buy: ['Buy', 'خرید'],
  purchase: ['Purchase', 'خرید'],
  renew: ['Renewal', 'تمدید'],
  renewal: ['Renewal', 'تمدید'],
  trial: ['Trial', 'تست'],
  wallet: ['Wallet', 'کیف پول'],
  wallet_charge: ['Wallet charge', 'شارژ کیف پول'],
  panel: ['Panel', 'پنل'],
  dns: ['DNS', 'اشتراک DNS'],
  new: ['New subscription', 'اشتراک جدید'],
  topup: ['Wallet top-up', 'شارژ کیف پول'],
  panel_wallet: ['Panel wallet charge', 'شارژ کیف پول پنل'],
  panel_trial: ['Panel trial', 'تست پنل'],
  gift: ['Gift code', 'کد هدیه'],
  // wallet transaction kinds
  topup_card: ['Wallet top-up', 'شارژ کیف پول'],
  topup_online: ['Wallet top-up (online)', 'شارژ کیف پول (آنلاین)'],
  panel_purchase: ['Panel purchase', 'خرید پنل'],
  refund: ['Refund', 'برگشت مبلغ'],
  commission: ['Referral commission', 'پورسانت زیرمجموعه'],
  admin_adjust: ['Admin adjustment', 'اصلاح توسط مدیریت'],
  // coupon kinds
  percent: ['Percent', 'درصدی'],
  fixed: ['Fixed amount', 'مبلغ ثابت'],
  // pay method
  card: ['Card-to-card', 'کارت‌به‌کارت'],
  card_to_card: ['Card-to-card', 'کارت‌به‌کارت'],
  gateway: ['Online gateway', 'درگاه آنلاین'],
  online: ['Online', 'آنلاین'],
  wallet_card: ['Wallet + card-to-card', 'کیف پول + کارت‌به‌کارت'],
  wallet_online: ['Wallet + online', 'کیف پول + آنلاین'],
  // generic
  active: ['Active', 'فعال'],
  disabled: ['Disabled', 'غیرفعال'],
  enabled: ['Enabled', 'فعال'],
  online_status: ['Online', 'آنلاین'],
  offline: ['Offline', 'آفلاین'],
}

export const statusLabel = (fa: boolean, value: unknown) => {
  const key = String(value ?? '').trim()
  if (!key) return '—'
  const hit = LABELS[key.toLowerCase()]
  return hit ? (fa ? hit[1] : hit[0]) : key
}

// Private DNS certificate status (backend service.CertStatus*):
// never render the raw machine value in either language.
const CERT_STATUS: Record<string, [string, string]> = {
  valid: ['Valid certificate', 'گواهی معتبر'],
  missing: ['No certificate yet', 'هنوز گواهی ندارد'],
  expired: ['Certificate expired', 'گواهی منقضی شده'],
  listener_down: ['Certificate valid, DoT listener down', 'گواهی معتبر است ولی شنوندهٔ DoT خاموش است'],
  unavailable: ['Certificate status unavailable', 'وضعیت گواهی در دسترس نیست'],
}
export const certStatusLabel = (fa: boolean, value: unknown): string => {
  const key = String(value ?? '').trim().toLowerCase()
  if (!key) return fa ? 'نامشخص' : 'Unknown'
  const hit = CERT_STATUS[key]
  return hit ? (fa ? hit[1] : hit[0]) : (fa ? `نامشخص (${key})` : `Unknown (${key})`)
}

// Node ACME status: "requested", "issuing:<domain>",
// "issued:<domain>", "error:<detail>" (nodeagent transports.go).
export const acmeStatusLabel = (fa: boolean, value: unknown): string => {
  const raw = String(value ?? '').trim()
  if (!raw) return fa ? 'درخواستی ثبت نشده' : 'No request yet'
  const [head, ...rest] = raw.split(':')
  const detail = rest.join(':').trim()
  switch (head.toLowerCase()) {
    case 'requested':
      return fa ? 'درخواست ثبت شد؛ در heartbeat بعدی نود صادر می‌شود' : 'Requested; the node issues it at its next heartbeat'
    case 'issuing':
      return fa ? `در حال صدور گواهی برای ${detail}` : `Issuing certificate for ${detail}`
    case 'issued':
      return fa ? `گواهی صادر شد برای ${detail}` : `Certificate issued for ${detail}`
    case 'error':
      return fa ? `صدور گواهی ناموفق بود: ${detail}` : `Certificate issuance failed: ${detail}`
    default:
      return fa ? `وضعیت نامشخص (${raw})` : `Unknown status (${raw})`
  }
}
