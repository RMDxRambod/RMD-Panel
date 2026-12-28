import type { ClientRow } from '../../api/types'

export type Status = 'active' | 'disabled' | 'expired' | 'noQuota'

const isZeroTime = (s: string | undefined) => !s || s.startsWith('0001-')

export const expiryDate = (c: ClientRow): Date | null => (isZeroTime(c.expires_at) ? null : new Date(c.expires_at))

export function statusOf(c: ClientRow): Status {
  const exp = expiryDate(c)
  if (!c.enabled) return 'disabled'
  if (exp && exp.getTime() < Date.now()) return 'expired'
  if (c.quota_exceeded === true) return 'noQuota'
  return 'active'
}

export function formatBytes(n: number): string {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024
    i++
  }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`
}

export const lastSeenDate = (c: ClientRow): Date | null => {
  if (isZeroTime(c.last_seen)) return null
  const d = new Date(c.last_seen)
  return isNaN(d.getTime()) ? null : d
}

// <input type="datetime-local"> wants local "YYYY-MM-DDTHH:mm".
export function toLocalInput(iso: string | undefined): string {
  if (isZeroTime(iso)) return ''
  const d = new Date(iso as string)
  if (isNaN(d.getTime())) return ''
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
}

export const fromLocalInput = (v: string | undefined): string => {
  if (!v) return ''
  const d = new Date(v)
  return isNaN(d.getTime()) ? '' : d.toISOString()
}

// Loose check; the server is the real validator.
export const isProbablyIP = (v: string) =>
  /^(\d{1,3}\.){3}\d{1,3}$/.test(v) || (v.includes(':') && /^[0-9a-fA-F:.]+$/.test(v))

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    // clipboard API needs a secure context; plain-HTTP panels fall back to execCommand.
    // The fallback textarea steals focus (and any text selection);
    // removing it used to drop focus to <body>. Restore both.
    const prev = document.activeElement as HTMLElement | null
    const sel =
      prev instanceof HTMLInputElement || prev instanceof HTMLTextAreaElement
        ? { start: prev.selectionStart, end: prev.selectionEnd }
        : null
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    try {
      return document.execCommand('copy')
    } finally {
      ta.remove()
      if (prev && prev !== document.body && document.contains(prev)) {
        prev.focus({ preventScroll: true })
        if (sel && sel.start !== null && (prev instanceof HTMLInputElement || prev instanceof HTMLTextAreaElement)) {
          try {
            prev.setSelectionRange(sel.start, sel.end)
          } catch {
            /* some input types have no selection */
          }
        }
      }
    }
  }
}

export const expiryText = (c: ClientRow, lifetime: string): string => {
  const d = expiryDate(c)
  return d ? d.toLocaleString('fa-IR', { timeZone: 'Asia/Tehran' }) + ' (تهران)' : lifetime
}

// Public resolvers must never be handed out as Secondary DNS.
const PUBLIC_RESOLVERS = new Set([
  '1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112',
  '208.67.222.222', '208.67.220.220', '94.140.14.14', '94.140.15.15',
  '185.228.168.9', '185.228.169.9', '4.2.2.1', '4.2.2.2', '77.88.8.8',
  '223.5.5.5', '223.6.6.6', '180.76.76.76', '185.222.222.222',
])

// usableDnsIP: a plain-DNS address is a publicly routable IP or
// nothing — no hostname, loopback, private/LAN, CGNAT, link-local
// or public resolver (round 18, mirrors the backend rule).
export function usableDnsIP(v?: string): string {
  const ip = (v ?? '').trim()
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip)
  if (!m || PUBLIC_RESOLVERS.has(ip)) return ''
  const [a, b] = [Number(m[1]), Number(m[2])]
  if ([a, b, Number(m[3]), Number(m[4])].some((n) => n > 255)) return ''
  if (a === 0 || a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127)) return ''
  return ip
}

// Same text as generateClientTelegramMessage in web/src/app/10-clients.js; Persian on purpose,
// it is pasted into the subscriber's chat.
export function telegramMessage(clientId: string, profileFa: string, expStr: string, subUrl: string, regApiUrl: string, secret: string, dnsIP: string, dohLink: string, dnsSecondary?: string, ipRegisterNoPassword?: boolean): string {
  const dohBlock = dohLink && !ipRegisterNoPassword
    ? `

📱 اگر آیپی شما مدام عوض می‌شود (گوشی یا کامپیوتر):
این آدرس DoH اختصاصی را در تنظیمات «DNS امن» مرورگر یا سیستم‌عامل وارد کنید تا ثبت آیپی خودکار انجام شود و دیگر لازم نباشد دوباره ثبت کنید. این لینک محرمانه است؛ آن را برای کسی نفرستید:
${dohLink}`
    : ''
  const serverLine = usableDnsIP(dnsIP) || '(آدرس سرور تنظیم نشده است)'
  // Single-DNS delivery: the second field is always empty,
  // whatever a stored/reported second address says — never a
  // repeat of the Primary (routers reject the duplicate).
  void dnsSecondary
  const secondaryLine = 'همیشه خالی بگذارید — این اشتراک فقط یک آدرس DNS دارد؛ در روتر، گوشی، کنسول و برنامهٔ DNS Changer فقط Primary/DNS 1 را وارد کنید، Primary را در خانهٔ دوم تکرار نکنید و DNS عمومی یا آدرس دیگری نگذارید. اگر خانهٔ دوم خودکار پر شده، پاکش کنید.'
  if (ipRegisterNoPassword) {
    // No secret value, label, instruction or secret-bearing
    // personal DoH link on the buyer card at all.
    return `🎮 اشتراک DNS گیمینگ شما آماده است

🔹 پروفایل : ${profileFa}
🔹 کد کاربری : ${clientId}
🔹 تاریخ انقضای پلن : ${expStr}

📄 لینک پنل اشتراک شما (وضعیت و حجم):
${subUrl}

📶 دی ان اس اختصاصی شما :
🔹 Primary : ${serverLine}
🔹 Secondary : ${secondaryLine}

مراحل ثبت آیپی :
1️⃣ گوشی موبایل و کنسول بازی را به یک اینترنت مشترک وصل کنید .
2️⃣ بدون فیلترشکن، لینک پنل اشتراک بالا را باز کنید .
3️⃣ دکمهٔ «ثبت آیپی من» را بزنید .
❌ در صورت عدم ثبت آیپی، DNS برای شما متصل نخواهد شد ❌

🔗 آدرس API ثبت آیپی (برای اتوماسیون):
${regApiUrl}`

  }
  const secretLine = secret ? secret : '(رمز ثبت ندارد — در پنل دوباره بسازید)'
  return `🎮 اشتراک DNS گیمینگ شما آماده است

🔹 پروفایل : ${profileFa}
🔹 کد کاربری : ${clientId}
🔹 تاریخ انقضای پلن : ${expStr}

📄 لینک پنل اشتراک شما (وضعیت و حجم):
${subUrl}

📶 دی ان اس اختصاصی شما :
🔹 Primary : ${serverLine}
🔹 Secondary : ${secondaryLine}

مراحل ثبت آیپی :
1️⃣ گوشی موبایل و کنسول بازی را به یک اینترنت مشترک وصل کنید .
2️⃣ بدون فیلترشکن، لینک پنل اشتراک بالا را باز کنید .
3️⃣ رمز ثبت زیر را وارد کرده و دکمهٔ «ثبت آیپی من» را بزنید .
❌ در صورت عدم ثبت آیپی، DNS برای شما متصل نخواهد شد ❌

🔑 رمز ثبت آیپی (Registration Secret) :
${secretLine}

🔗 آدرس API ثبت آیپی (برای اتوماسیون):
${regApiUrl}${dohBlock}`
}
export interface Links {
  portal: string
  reg: string
  card: (c: ClientRow, lifetime: string) => string
}

export interface BackendLinks {
  portal?: string
  reg?: string
  doh?: string
  dnsPrimary?: string
  dnsSecondary?: string
  ipRegisterNoPassword?: boolean
}

// origin = subscription_origin from /api/config (falls back to where the panel is open);
// dohUrl = doh_url from /api/config; publicIp = public_ip from /api/clients.
// backend = per-client links from /api/sub/<token> on the OWNER's domain:
// for a reseller-owned client they must win over the master origin/doh
// above, or the copied delivery card leaks the master domain.
export function linksFor(c: ClientRow, origin: string, dohUrl: string, publicIp: string, backend?: BackendLinks, ipRegisterNoPassword?: boolean): Links {
  const base = origin || window.location.origin
  const portal = backend?.portal || `${base}/sub/${c.token}`
  const reg = backend?.reg || `${base}/ip/${c.token}`
  // Plain DNS is an IP or nothing (round 18): never fall back
  // to a hostname (the panel's or the owner's) or 127.0.0.1.
  // For a reseller-owned client only the backend-resolved
  // serving-node address counts — the master public IP must not
  // leak into an own-node shop's card.
  const dns = usableDnsIP(backend?.dnsPrimary) ||
    (c.owner_reseller_id ? '' : usableDnsIP(publicIp))
  // Backend links present: an empty DoH means none for this owner —
  // never fall back to the master doh_url.
  const dohBase = (backend ? backend.doh ?? '' : dohUrl).replace(/\/+$/, '')
  const noPassword = backend?.ipRegisterNoPassword ?? ipRegisterNoPassword ?? false
  const doh = !noPassword && dohBase && c.token && c.register_secret ? `${dohBase}/${c.token}/${c.register_secret}` : ''
  return { portal, reg, card: (cl, lifetime) => telegramMessage(cl.id, 'گیمینگ', expiryText(cl, lifetime), portal, reg, noPassword ? '' : cl.register_secret, dns, doh, backend?.dnsSecondary, noPassword) }
}
