import i18n from 'i18next'
import { initReactI18next } from 'react-i18next'
import { logsEn, logsFa } from './logs'
import { policiesEn, policiesFa } from './policies'
import { enPages, faPages } from './panelPages'

const en = {
  nav: { dashboard: 'Dashboard', users: 'Users', orders: 'Sales', servers: 'Nodes', resellers: 'Resellers', mainMenu: 'Main menu', management: 'Management', configuration: 'Configuration', botWebPanel: 'Bot web panel', themes: 'Subscription themes', themeTemplates: 'Exclusive templates', themeImport: 'Import theme', masterPanel: 'Master panel', overview: 'Overview', clients: 'Clients', policies: 'Policies', logs: 'Live queries', api: 'API gateway', settings: 'Settings', guide: 'Connect guide' },
  common: { signOut: 'Sign out', theme: 'Theme', light: 'Light', dark: 'Dark', ultra: 'Ultra dark', language: 'Language', loading: 'Loading…', retry: 'Retry', cancel: 'Cancel', ok: 'OK' },
  overview: {
    title: 'Overview', subtitle: 'DNS traffic, resolver health and system load in one place.',
    queryRate: 'Query rate', totalQueries: 'Total queries', cache: 'Cache', hitRatio: 'hit ratio', items: 'items',
    relay: 'SNI relay', activeRelays: 'active', totalRelays: 'total', refused: 'refused', unreadable: 'unreadable',
    traffic: 'Traffic', down: 'Down', up: 'Up', system: 'System', cpu: 'CPU', memory: 'Memory', uptime: 'Uptime', goroutines: 'Goroutines', cores: 'cores',
    latency: 'Resolver latency', latencyHint: 'Service time for queries the cache did not answer', p50: 'p50', p95: 'p95', p99: 'p99', max: 'max',
    upstreams: 'Upstream resolvers', address: 'Address', status: 'Status', healthy: 'Healthy', degraded: 'Slow / down', noData: 'No data yet',
    limits: 'Protection', rateLimited: 'Rate limited', accessDenied: 'Access denied', limit: 'Limit',
    dashTitle: 'Dashboard', dashSubtitle: 'Users, nodes and sales at a glance.',
    users: 'Users', usersOf: '{{n}} of {{cap}}', unlimitedCap: 'Unlimited', activeUsers: '{{n}} active', activeUsersTitle: 'Active users', expiredUsers: '{{n}} expired',
    totalUsage: 'Total usage', bot: 'Sales bot', botOn: 'On', botOff: 'Off', botNoToken: 'No token saved', botConnected: 'Webhook connected', botNotConnected: 'Webhook not connected', botSettings: 'Bot settings',
    createUser: 'Create user', recentUsers: 'Recent users', viewAll: 'View all', noUsersYet: 'No users yet — create the first one.',
    advancedStats: 'Advanced technical stats',
  },
  clients: {
    title: 'Users', slug: 'Slug', subtitle: 'Users, their plans, expiry and usage.',
    save: 'Save', add: 'Create user', edit: 'Edit user', search: 'Search name, ID, IP…', allStatuses: 'All statuses',
    colName: 'User', colStatus: 'Status', colProfile: 'Profile', fProfile: 'Profile', fProfileHint: 'Only profiles allowed for this account can be selected', colIp: 'Registered IP', colExpiry: 'Plan expiry', colTraffic: 'Traffic', colQueries: 'Queries', colSeen: 'Last seen', colActions: 'Actions',
    active: 'Active', disabled: 'Disabled', expired: 'Expired', noQuota: 'No quota',
    lifetime: 'Lifetime', remaining: '{{d}}d {{h}}h left', unlimited: 'Unlimited', never: 'Never', noIp: 'No IP yet', policies: '{{n}} policies', resets: 'Resets {{date}}',
    setIp: 'Set IP', changeIp: 'Change IP', countSubtitle: '{{n}} users', setIpTitle: 'Set the registered address', setIpHint: 'A subscriber has one address at a time; this replaces the one on file.', ipLabel: 'IPv4 or IPv6 address', ipInvalid: 'Not a valid IP address.',
    removeIp: 'Remove IP', removeIpTitle: 'Remove this address?', removeIpBody: '{{ip}} is removed. Queries from it are refused until an address is set again.',
    renew: 'Renew +30 days', enable: 'Enable', disable: 'Disable', delete: 'Delete', deleteTitle: 'Delete this client?', deleteBody: '{{name}} ({{id}}): the subscription link stops working and the IP stops resolving. There is no undo.', deleteOk: 'Delete',
    copy: 'Copy', copyPortal: 'Copy portal link', copyReg: 'Copy registration link', copyCard: 'Copy Persian bot card', copyUuid: 'Copy UUID', copied: 'Copied', cardCopied: 'Persian client card copied',
    fName: 'Name', fExpiry: 'Plan expiry', fExpiryHint: 'Leave empty for a lifetime plan.', fIp: 'Initial IP', fTraffic: 'Traffic limit (GB)', fTrafficHint: '0 = unlimited', fCycle: 'Reset cycle', cycleNone: 'Never', cycleDaily: 'Daily', cycleWeekly: 'Weekly', cycleMonthly: 'Monthly',
    fPolicies: 'Custom policies', fPoliciesHint: 'Empty = inherit global policies', fNote: 'Note', fEnabled: 'Enabled', fUuid: 'UUID', fSecret: 'Registration secret', required: 'Required',
    regenUuid: 'Regenerate UUID', regenUuidConfirm: 'Generate a new UUID? The old UUID stops working immediately and anything using it must be given the new one.', resetTrafficConfirm: 'Reset the traffic counter to zero? The recorded usage is cleared and cannot be restored.', regenSecret: 'Regenerate secret', regenSecretConfirm: 'Regenerate the registration secret? The old one stops working immediately; re-deliver the new one to the subscriber.', show: 'Show', hide: 'Hide', resetTraffic: 'Reset traffic counter',
    created: 'Client created', createdBody: 'Send these credentials to the subscriber.', saved: 'Client saved', deleted: 'Client deleted', renewed: 'Plan extended by 30 days', toggledOn: 'Client enabled', toggledOff: 'Client disabled', ipSet: 'IP saved', ipRemoved: 'IP removed', secretRegen: 'New secret generated', uuidRegen: 'New UUID generated', trafficReset: 'Traffic counter reset',
    loadFailed: 'Could not load clients', loadFailedBody: 'Nothing has been changed; this is a failed read, not an empty list.', emptyTitle: 'No clients yet', emptyBody: 'Create a client account and its registration link.', noMatch: 'No match', noMatchBody: 'None of your {{n}} clients match the filter.', clearFilters: 'Clear filters',
    modeTitle: 'DNS access mode', modeWhitelist: 'Whitelist', modePublic: 'Public', modeHint: 'Private: only registered IPs can use DNS and the relay. Public: any IP can use DNS; anonymous relay traffic is limited to active proxied domains and has no per-client quota.',
    modeWarnTitle: 'Public DNS is on', modeWarnBody: 'Anyone can query this resolver, not only registered clients. Switch the whitelist on to restrict it.',
    modeConfirmTitle: 'Open DNS to everyone?', modeConfirmBody: 'Turning the whitelist off lets any IP use this resolver. Relay traffic stays limited to active proxy rules.', modeConfirmOk: 'Allow everyone',
    modeOn: 'Whitelist enforced', modeOff: 'Public DNS enabled',
    details: 'Details', advancedAccess: 'DNS access (advanced)', advanced: 'Advanced',
    fDuration: 'Duration', days: '{{n}} days', manualDays: 'Manual', manualDaysLabel: 'Days', durationUntil: 'Until {{date}}',
    fIpOptional: 'Initial IP (optional)', fIpHint: 'Leave empty — the user registers their IP from their link.',
    fTrafficShort: 'Volume (GB)', fTrafficShortHint: 'Empty = unlimited',
  },
  policies: policiesEn,
  logs: logsEn,
  update: { available: 'Update available', whatsNew: "What's new", now: 'Update now', later: 'Later', updating: 'Updating — the panel will reload when it is back', confirmTitle: 'Update RMD PANEL', confirmBody: 'The service restarts and the panel is unavailable for about a minute. A backup is taken first and restored automatically if the update fails. Enter your current password to continue.', password: 'Current password', code: 'Two-factor code', failed: 'Update could not be started' },
  ...enPages,
}

const fa: typeof en = {
  nav: { dashboard: 'داشبورد', users: 'کاربران', orders: 'فروش', servers: 'نودها', resellers: 'نماینده‌ها', mainMenu: 'منوی اصلی', management: 'مدیریت', configuration: 'پیکربندی', botWebPanel: 'پنل تحت وب ربات', themes: 'تم‌های اشتراک', themeTemplates: 'تمپلیت‌های اختصاصی', themeImport: 'وارد کردن تم', masterPanel: 'پنل مستر', overview: 'نمای کلی', clients: 'مشترکین', policies: 'سیاست‌ها', logs: 'کوئری‌های زنده', api: 'درگاه API', settings: 'تنظیمات', guide: 'راهنمای اتصال' },
  common: { signOut: 'خروج', theme: 'پوسته', light: 'روشن', dark: 'تیره', ultra: 'تیرهٔ مطلق', language: 'زبان', loading: 'در حال بارگذاری…', retry: 'تلاش مجدد', cancel: 'انصراف', ok: 'باشه' },
  overview: {
    title: 'نمای کلی', subtitle: 'ترافیک DNS، سلامت ریزالور و بار سیستم در یک نگاه.',
    queryRate: 'نرخ کوئری', totalQueries: 'مجموع کوئری‌ها', cache: 'کش', hitRatio: 'نسبت برخورد', items: 'مورد',
    relay: 'رلهٔ SNI', activeRelays: 'فعال', totalRelays: 'مجموع', refused: 'ردشده', unreadable: 'ناخوانا',
    traffic: 'ترافیک', down: 'دریافت', up: 'ارسال', system: 'سیستم', cpu: 'پردازنده', memory: 'حافظه', uptime: 'مدت فعالیت', goroutines: 'گوروتین‌ها', cores: 'هسته',
    latency: 'تأخیر ریزالور', latencyHint: 'زمان پاسخ برای کوئری‌هایی که کش جواب نداد', p50: 'میانه', p95: 'p95', p99: 'p99', max: 'بیشینه',
    upstreams: 'ریزالورهای بالادستی', address: 'آدرس', status: 'وضعیت', healthy: 'سالم', degraded: 'کند / قطع', noData: 'هنوز داده‌ای نیست',
    limits: 'محافظت', rateLimited: 'محدودشده با نرخ', accessDenied: 'دسترسی ردشده', limit: 'سقف',
    dashTitle: 'داشبورد', dashSubtitle: 'کاربران، نودها و فروش در یک نگاه.',
    users: 'کاربران', usersOf: '{{n}} از {{cap}}', unlimitedCap: 'نامحدود', activeUsers: '{{n}} فعال', activeUsersTitle: 'کاربران فعال', expiredUsers: '{{n}} منقضی',
    totalUsage: 'مصرف کل', bot: 'ربات فروش', botOn: 'روشن', botOff: 'خاموش', botNoToken: 'توکنی ثبت نشده', botConnected: 'Webhook وصل است', botNotConnected: 'Webhook وصل نیست', botSettings: 'تنظیمات ربات',
    createUser: 'ساخت کاربر', recentUsers: 'کاربران اخیر', viewAll: 'مشاهدهٔ همه', noUsersYet: 'هنوز کاربری نیست — اولین کاربر را بسازید.',
    advancedStats: 'آمار فنی پیشرفته',
  },
  clients: {
    title: 'کاربران', slug: 'شناسهٔ لینک (Slug)', subtitle: 'کاربران، پلن، انقضا و مصرفشان.',
    save: 'ذخیره', add: 'ساخت کاربر', edit: 'ویرایش کاربر', search: 'جست‌وجوی نام، شناسه، آی‌پی…', allStatuses: 'همهٔ وضعیت‌ها',
    colName: 'کاربر', colStatus: 'وضعیت', colProfile: 'پروفایل', fProfile: 'پروفایل', fProfileHint: 'فقط پروفایل‌های مجاز این حساب قابل انتخاب‌اند', colIp: 'آی‌پی ثبت‌شده', colExpiry: 'انقضای پلن', colTraffic: 'ترافیک', colQueries: 'کوئری‌ها', colSeen: 'آخرین بازدید', colActions: 'عملیات',
    active: 'فعال', disabled: 'غیرفعال', expired: 'منقضی', noQuota: 'بدون حجم',
    lifetime: 'مادام‌العمر', remaining: '{{d}} روز و {{h}} ساعت مانده', unlimited: 'نامحدود', never: 'هرگز', noIp: 'هنوز آی‌پی ثبت نشده', policies: '{{n}} سیاست', resets: 'بازنشانی {{date}}',
    setIp: 'ثبت آی‌پی', changeIp: 'تغییر آی‌پی', countSubtitle: '{{n}} کاربر', setIpTitle: 'ثبت آدرس مجاز', setIpHint: 'هر مشترک در هر زمان یک آدرس دارد؛ این کار آدرس فعلی را جایگزین می‌کند.', ipLabel: 'آدرس IPv4 یا IPv6', ipInvalid: 'آدرس IP معتبر نیست.',
    removeIp: 'حذف آی‌پی', removeIpTitle: 'این آدرس حذف شود؟', removeIpBody: '{{ip}} حذف می‌شود. تا ثبت دوبارهٔ آدرس، کوئری‌های آن رد می‌شوند.',
    renew: 'تمدید ۳۰ روزه', enable: 'فعال‌سازی', disable: 'غیرفعال‌سازی', delete: 'حذف', deleteTitle: 'این مشترک حذف شود؟', deleteBody: '{{name}} ({{id}}): لینک اشتراک از کار می‌افتد و آی‌پی دیگر پاسخ نمی‌گیرد. بازگشتی ندارد.', deleteOk: 'حذف',
    copy: 'کپی', copyPortal: 'کپی لینک پنل اشتراک', copyReg: 'کپی لینک ثبت آی‌پی', copyCard: 'کپی کارت فارسی ربات', copyUuid: 'کپی UUID', copied: 'کپی شد', cardCopied: 'کارت فارسی مشترک کپی شد',
    fName: 'نام', fExpiry: 'انقضای پلن', fExpiryHint: 'برای پلن مادام‌العمر خالی بگذارید. تقویم انتخابگر میلادی است؛ معادل شمسی بالای همین بخش نشان داده می‌شود.', fIp: 'آی‌پی اولیه', fTraffic: 'سقف ترافیک (گیگابایت)', fTrafficHint: '۰ = نامحدود', fCycle: 'چرخهٔ بازنشانی', cycleNone: 'هرگز', cycleDaily: 'روزانه', cycleWeekly: 'هفتگی', cycleMonthly: 'ماهانه',
    fPolicies: 'سیاست‌های اختصاصی', fPoliciesHint: 'خالی = ارث‌بری از سیاست‌های سراسری', fNote: 'یادداشت', fEnabled: 'فعال', fUuid: 'UUID', fSecret: 'رمز ثبت آی‌پی', required: 'الزامی',
    regenUuid: 'ساخت UUID جدید', regenUuidConfirm: 'UUID جدید ساخته شود؟ UUID قبلی بلافاصله از کار می‌افتد و هرجا استفاده شده باید UUID جدید داده شود.', resetTrafficConfirm: 'شمارندهٔ ترافیک صفر شود؟ مصرف ثبت‌شده پاک می‌شود و قابل برگشت نیست.', regenSecret: 'ساخت رمز جدید', regenSecretConfirm: 'رمز ثبت آی‌پی دوباره ساخته شود؟ رمز قبلی بلافاصله از کار می‌افتد؛ رمز جدید را به مشترک بدهید.', show: 'نمایش', hide: 'پنهان', resetTraffic: 'صفر کردن شمارندهٔ ترافیک',
    created: 'مشترک ساخته شد', createdBody: 'این اطلاعات را برای مشترک بفرستید.', saved: 'مشترک ذخیره شد', deleted: 'مشترک حذف شد', renewed: 'پلن ۳۰ روز تمدید شد', toggledOn: 'مشترک فعال شد', toggledOff: 'مشترک غیرفعال شد', ipSet: 'آی‌پی ذخیره شد', ipRemoved: 'آی‌پی حذف شد', secretRegen: 'رمز جدید ساخته شد', uuidRegen: 'UUID جدید ساخته شد', trafficReset: 'شمارندهٔ ترافیک صفر شد',
    loadFailed: 'بارگذاری مشترکین ممکن نشد', loadFailedBody: 'چیزی تغییر نکرده است؛ این یک خطای خواندن است، نه فهرست خالی.', emptyTitle: 'هنوز مشترکی نیست', emptyBody: 'یک حساب مشترک و لینک ثبت آن بسازید.', noMatch: 'نتیجه‌ای نیست', noMatchBody: 'هیچ‌کدام از {{n}} مشترک با فیلتر جور نیستند.', clearFilters: 'پاک کردن فیلترها',
    modeTitle: 'حالت دسترسی DNS', modeWhitelist: 'فهرست مجاز', modePublic: 'عمومی', modeHint: 'خصوصی: فقط آی‌پی‌های ثبت‌شده از DNS و رله استفاده می‌کنند. عمومی: هر آی‌پی از DNS استفاده می‌کند؛ ترافیک ناشناس رله به دامنه‌های پروکسی فعال محدود است و سهمیهٔ جداگانه ندارد.',
    modeWarnTitle: 'DNS عمومی روشن است', modeWarnBody: 'هر کسی می‌تواند از این ریزالور استفاده کند، نه فقط مشترکین ثبت‌شده. برای محدود کردن، فهرست مجاز را روشن کنید.',
    modeConfirmTitle: 'DNS برای همه باز شود؟', modeConfirmBody: 'با خاموش کردن فهرست مجاز، هر آی‌پی می‌تواند از این ریزالور استفاده کند. ترافیک رله همچنان به قوانین پروکسی فعال محدود می‌ماند.', modeConfirmOk: 'اجازه به همه',
    modeOn: 'فهرست مجاز فعال شد', modeOff: 'DNS عمومی فعال شد',
    details: 'جزئیات', advancedAccess: 'دسترسی DNS (پیشرفته)', advanced: 'پیشرفته',
    fDuration: 'مدت', days: '{{n}} روز', manualDays: 'دستی', manualDaysLabel: 'تعداد روز', durationUntil: 'تا {{date}}',
    fIpOptional: 'آی‌پی اولیه (اختیاری)', fIpHint: 'خالی بگذارید — کاربر آی‌پی‌اش را از لینک خودش ثبت می‌کند.',
    fTrafficShort: 'حجم (گیگابایت)', fTrafficShortHint: 'خالی = نامحدود',
  },
  policies: policiesFa,
  logs: logsFa,
  update: { available: 'به‌روزرسانی جدید موجود است', whatsNew: 'تغییرات جدید', now: 'به‌روزرسانی', later: 'بعداً', updating: 'در حال به‌روزرسانی — پنل پس از بازگشت سرویس بارگذاری می‌شود', confirmTitle: 'به‌روزرسانی RMD PANEL', confirmBody: 'سرویس راه‌اندازی مجدد می‌شود و پنل حدود یک دقیقه در دسترس نیست. ابتدا پشتیبان گرفته می‌شود و در صورت شکست خودکار بازگردانده می‌شود. برای ادامه رمز عبور فعلی را وارد کنید.', password: 'رمز عبور فعلی', code: 'کد دومرحله‌ای', failed: 'شروع به‌روزرسانی ممکن نشد' },
  ...faPages,
}

const saved = (() => {
  try {
    return localStorage.getItem('wpdns_ui_lang')
  } catch {
    return null
  }
})()

void i18n.use(initReactI18next).init({
  resources: { en: { translation: en }, fa: { translation: fa } },
  lng: saved === 'en' ? 'en' : 'fa',
  fallbackLng: 'en',
  interpolation: { escapeValue: false },
})

export const isRtl = (lng: string) => lng === 'fa'
export default i18n
