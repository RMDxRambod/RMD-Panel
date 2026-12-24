// The bot web panel tree — exactly the host panel's Faoxima tree:
// three groups (management / configuration / settings),
// each a real /sales?tab=… page backed by /api/sales-panel.
export interface SalesTreeItem {
  key: string // tab or tab&sub=…
  fa: string
  en: string
}

export const SALES_TREE: Array<{ groupFa: string; groupEn: string; items: SalesTreeItem[] }> = [
  {
    groupFa: 'مدیریت',
    groupEn: 'Management',
    items: [
      { key: 'readiness', fa: 'آمادگی فروش', en: 'Sales readiness' },
      { key: 'stats', fa: 'آمار و سفارش‌ها', en: 'Stats & orders' },
      { key: 'users', fa: 'کاربران', en: 'Users' },
      { key: 'tickets', fa: 'تیکت‌ها', en: 'Tickets' },
      { key: 'bcast', fa: 'پیام همگانی', en: 'Broadcast' },
    ],
  },
  {
    groupFa: 'پیکربندی',
    groupEn: 'Configuration',
    items: [
      { key: 'sales', fa: 'فروش و حالت فروش', en: 'Sales & sell mode' },
      { key: 'plans', fa: 'پلن‌ها و قیمت‌ها', en: 'Plans & prices' },
      { key: 'panel', fa: 'پنل نمایندگی', en: 'Reseller panel' },
      { key: 'pay', fa: 'روش‌های پرداخت', en: 'Payment methods' },
      { key: 'wallet', fa: 'کیف پول', en: 'Wallet' },
      { key: 'discount', fa: 'تخفیف، کمپین و کمیسیون', en: 'Discounts & commission' },
      { key: 'join', fa: 'جوین اجباری', en: 'Forced join' },
      { key: 'admins', fa: 'ادمین‌های ربات', en: 'Bot admins' },
      { key: 'education', fa: 'آموزش', en: 'Guides' },
      { key: 'features', fa: 'مرکز قابلیت‌ها', en: 'Feature center' },
      { key: 'tools', fa: 'بکاپ و لاگ', en: 'Backup & log' },
    ],
  },
  {
    groupFa: 'تنظیمات',
    groupEn: 'Settings',
    items: [
      { key: 'texts', fa: 'متن‌های ربات', en: 'Bot texts' },
      { key: 'appearance&sub=keyboard', fa: 'چیدمان کیبورد', en: 'Keyboard layout' },
      { key: 'appearance&sub=menu', fa: 'منوی سفارشی', en: 'Custom menu' },
      { key: 'appearance&sub=account', fa: 'چیدمان حساب', en: 'Account layout' },
      { key: 'appearance&sub=colors', fa: 'رنگ‌بندی دکمه‌ها', en: 'Button colors' },
      { key: 'appearance&sub=look', fa: 'تنظیمات ظاهر', en: 'Appearance' },
      { key: 'appearance&sub=misc', fa: 'تنظیمات متفرقه', en: 'Misc settings' },
      { key: 'appearance&sub=trust', fa: 'کانال اعتماد', en: 'Trust channel' },
      { key: 'appearance&sub=banners', fa: 'تنظیم بنر', en: 'Banners' },
      // Every payment gateway has its own settings page (all 15),
      // same real config the bot admin menu edits.
      { key: 'pay&sub=zarinpal', fa: 'زرین‌پال', en: 'Zarinpal' },
      { key: 'pay&sub=tronado', fa: 'ترونادو (ترون)', en: 'Tronado (TRX)' },
      { key: 'pay&sub=tonpay', fa: 'تون‌پی', en: 'TonPay' },
      { key: 'pay&sub=cubepay', fa: 'کیوب‌پی', en: 'CubePay' },
      { key: 'pay&sub=blupal', fa: 'بلوپال', en: 'BluPal' },
      { key: 'pay&sub=variza', fa: 'واریزا', en: 'Variza' },
      { key: 'pay&sub=abangateway', fa: 'آبان گیت‌وی', en: 'AbanGateway' },
      { key: 'pay&sub=nowpayments', fa: 'ناوپیمنتس (کریپتو)', en: 'NOWPayments' },
      { key: 'pay&sub=plisio', fa: 'پلیسیو (ترون)', en: 'Plisio (TRX)' },
      { key: 'pay&sub=atlaspay', fa: 'اطلس‌پی', en: 'AtlasPay' },
      { key: 'pay&sub=rialit', fa: 'ریالیت', en: 'Rialit' },
      { key: 'pay&sub=tetraminator', fa: 'تترامیناتور', en: 'Tetraminator' },
      { key: 'pay&sub=residesh', fa: 'رسیدش (کارت دقیق)', en: 'Residesh' },
      { key: 'pay&sub=custom_api', fa: 'درگاه سفارشی API', en: 'Custom API gateway' },
      { key: 'pay&sub=payment_connector', fa: 'کانکتور پرداخت', en: 'Payment connector' },
    ],
  },
]

export const salesHref = (key: string) => `/sales?tab=${key}`
export const salesKeyFromSearch = (search: string) => {
  const p = new URLSearchParams(search)
  const tab = p.get('tab') ?? 'readiness'
  const sub = p.get('sub')
  return sub ? `${tab}&sub=${sub}` : tab
}
