// The panel lives under /<16-hex admin path>/ui/. Every API call goes through
// api() so it carries that prefix.
export const ADMIN_BASE = (() => {
  const m = window.location.pathname.match(/^\/([0-9a-f]{16})(?=\/|$)/)
  return m ? `/${m[1]}` : ''
})()

const TOKEN_KEY = 'whiteprivatedns_token' // shared with the login page

export const api = (path: string) => ADMIN_BASE + path
export const getToken = () => localStorage.getItem(TOKEN_KEY) ?? ''
export const setToken = (v: string) => localStorage.setItem(TOKEN_KEY, v)
export const loginUrl = () => `${ADMIN_BASE}/login`

// Sign-out revokes the session server-side first (POST /api/auth/logout),
// then drops the local token. A failed revoke never traps the operator.
export async function signOut() {
  try {
    await fetch(api('/api/auth/logout'), {
      method: 'POST',
      headers: { Authorization: `Bearer ${getToken()}` },
    })
  } catch {
    /* offline: local sign-out still proceeds */
  }
  localStorage.removeItem(TOKEN_KEY)
  window.location.assign(loginUrl())
}

// Admin-path rotation moves the login to another namespace, so the target is overridable.
export function signOutTo(loginPath: string) {
  localStorage.removeItem(TOKEN_KEY)
  window.location.assign(loginPath)
}

// A background 401 (poll, stream ticket, refetch) must never throw the
// operator out mid-form and wipe what they typed. request()/throwIf401
// only announce it; SessionExpiredGuard warns, keeps the page (and its
// inputs) mounted, and lets the operator copy anything unsaved before
// choosing to sign in again.
export const SESSION_EXPIRED_EVENT = 'rmd:session-expired'
export function notifySessionExpired() {
  window.dispatchEvent(new Event(SESSION_EXPIRED_EVENT))
}

const uiFa = () => {
  try {
    return (localStorage.getItem('wpdns_ui_lang') ?? document.documentElement.lang) === 'fa'
  } catch {
    return document.documentElement.lang === 'fa'
  }
}

// Server errors arrive as raw English; a Persian operator gets a plain
// Persian reason instead, never the raw string. Already-Persian server
// text passes through untouched.
const FA_PATTERNS: Array<[RegExp, string]> = [
  [/session|unauthori[sz]ed|token.*(expired|invalid)|not logged in/i, 'نشست شما تمام شده است؛ ورودی‌های این صفحه حفظ شده‌اند، قبل از ورود دوباره هرچه لازم است کپی کنید.'],
  [/reauth_required|current[_ ]password|password.*(wrong|incorrect|invalid)|invalid password/i, 'رمز عبور فعلی درست نیست یا کد دومرحله‌ای منقضی شده است؛ دوباره تلاش کنید.'],
  [/reauth_locked|too many failed re-auth/i, 'تلاش‌های زیادی برای تأیید رمز انجام شده است؛ کمی صبر کنید و دوباره تلاش کنید.'],
  [/totp|two-factor|2fa|verification code|invalid code/i, 'کد دومرحله‌ای درست نیست یا منقضی شده است؛ کد تازه را وارد کنید.'],
  [/forbidden|not allowed|permission|admin only|read.only/i, 'حساب شما اجازهٔ این کار را ندارد.'],
  [/already exists|duplicate|conflict|in use/i, 'این مورد از قبل وجود دارد یا در حال استفاده است؛ مقدار دیگری انتخاب کنید.'],
  [/not found|no such/i, 'مورد خواسته‌شده پیدا نشد؛ صفحه را تازه کنید و دوباره تلاش کنید.'],
  [/too many|rate limit|locked|try again later/i, 'تلاش‌های زیادی انجام شده است؛ کمی صبر کنید و دوباره تلاش کنید.'],
  [/too large|exceeds|maximum size/i, 'حجم فایل یا مقدار واردشده بیش از حد مجاز است.'],
  [/invalid|required|must be|validation|bad request/i, 'ورودی‌ها معتبر نیستند؛ فیلدها را بررسی و دوباره تلاش کنید.'],
  [/update.*(in progress|already running)/i, 'به‌روزرسانی دیگری در حال انجام است؛ تا پایان آن صبر کنید.'],
  [/network|failed to fetch|connection|timeout|unreachable/i, 'ارتباط با سرور برقرار نشد؛ اتصال اینترنت و روشن‌بودن سرور را بررسی و دوباره تلاش کنید.'],
]
const FA_BY_STATUS: Record<number, string> = {
  400: 'درخواست معتبر نبود؛ ورودی‌ها را بررسی و دوباره تلاش کنید.',
  401: 'نشست شما تمام شده است؛ ورودی‌های این صفحه حفظ شده‌اند، قبل از ورود دوباره هرچه لازم است کپی کنید.',
  403: 'حساب شما اجازهٔ این کار را ندارد.',
  404: 'مورد خواسته‌شده پیدا نشد؛ صفحه را تازه کنید و دوباره تلاش کنید.',
  409: 'این کار با وضعیت فعلی سرور تداخل دارد؛ صفحه را تازه کنید و دوباره تلاش کنید.',
  413: 'حجم ارسالی بیش از حد مجاز است.',
  429: 'تلاش‌های زیادی انجام شده است؛ کمی صبر کنید و دوباره تلاش کنید.',
}
export function friendlyApiError(raw: string, status = 0): string {
  const msg = (raw ?? '').trim()
  if (!uiFa()) return msg || 'Something went wrong. Please try again.'
  if (/[\u0600-\u06FF]/.test(msg)) return msg
  for (const [re, fa] of FA_PATTERNS) if (re.test(msg)) return fa
  if (FA_BY_STATUS[status]) return FA_BY_STATUS[status]
  if (status >= 500) return 'سرور با خطا روبه‌رو شد و کار انجام نشد؛ چند لحظه صبر کنید و دوباره تلاش کنید. اگر ادامه داشت، مدیر سرور باید وضعیت سرویس را بررسی کند.'
  return 'کار انجام نشد؛ ورودی‌ها را بررسی و دوباره تلاش کنید.'
}
export const sessionExpiredMessage = () => friendlyApiError('Session expired', 401)

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

// request returns parsed JSON. A 401 only announces the dead session
// (sessions live in memory and die with a daemon restart) — it never
// redirects, so a background poll cannot wipe a half-filled form.
// Errors surface as a plain-language reason, not raw server English.
export async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res: Response
  try {
    res = await fetch(api(path), {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${getToken()}`,
        ...init.headers,
      },
    })
  } catch {
    throw new ApiError(0, friendlyApiError('network connection failed'))
  }
  if (res.status === 401) {
    // A failed sensitive-action reauth is also a 401, but the session
    // is alive: surface the password/code reason, never the
    // session-expired banner.
    let msg = ''
    try {
      const body = await res.clone().json()
      if (body?.error) msg = typeof body.error === 'string' ? body.error : String(body.error.message ?? body.error.code ?? '')
    } catch {
      /* non-JSON error body */
    }
    if (/reauth/i.test(msg)) throw new ApiError(401, friendlyApiError(msg, 401))
    notifySessionExpired()
    throw new ApiError(401, sessionExpiredMessage())
  }
  if (!res.ok) {
    let msg = res.statusText
    try {
      const body = await res.json()
      if (body?.error) msg = typeof body.error === 'string' ? body.error : String(body.error.message ?? body.error.code ?? msg)
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, friendlyApiError(msg, res.status))
  }
  return (await res.json()) as T
}

export const post = <T,>(path: string, body: unknown) =>
  request<T>(path, { method: 'POST', body: JSON.stringify(body) })

// Raw-fetch call sites (blob downloads, multipart uploads) bypass
// request(), so they announce a 401 the same way instead of toasting
// a dead session as a generic failure or redirecting mid-form.
export function throwIf401(res: Response): void {
  if (res.status === 401) {
    notifySessionExpired()
    throw new ApiError(401, sessionExpiredMessage())
  }
}

// Save a blob as a download. The object URL is revoked on a delay:
// revoking it in the same tick as click() cancels the download in
// some browsers before it has read the blob.
export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 60_000)
}
