import { DeleteOutlined, PlusOutlined } from '@ant-design/icons'
import { Alert, App, Button, Card, Collapse, Input, InputNumber, Popconfirm, Segmented, Select, Space, Switch, Typography } from 'antd'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { friendlyApiError, post } from '../../../api/client'
import type { SalesPlan } from '../../../api/types'
import { errText, gamingOnlyPlans, profileLabel, useSalesBot } from '../../../lib/panel'
import { LoadError } from '../../../components/ui'
import CapInput from '../../../components/CapInput'
import { fmtNum, fmtUnixDateTime, localeNumberProps, statusLabel, localeNumberParserProps } from '../../../lib/locale'

// Sales bot (Settings > Sales bot, also the "Orders / Sales bot" nav entry):
// connection, plans & prices, card-to-card payment, then bot texts folded
// away. Payment methods are managed in the bot web panel — there is no payment-method or
// gateway choice and no buyer name/mobile fields anywhere in this UI; the
// card number, card holder and plan prices are all that is configured, and
//
// No cron is needed: saving the token makes the backend connect the Telegram
// webhook automatically.
export type SalesBotPart = 'all' | 'connection' | 'plans' | 'orders' | 'card' | 'texts'

// part lets the bot web panel pages reuse one card (plans page, texts
// page, …) while Settings > Sales bot keeps the full section.
export default function SalesBotSection({ part = 'all' }: { part?: SalesBotPart }) {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const L = (en: string, faText: string) => (fa ? faText : en)
  const { message } = App.useApp()
  const qc = useQueryClient()
  const bot = useSalesBot()

  type PlanDraft = Omit<SalesPlan, 'days' | 'traffic_gb' | 'price'> & { days: number | null; traffic_gb: number | null; price: number | null }
  const [plans, setPlans] = useState<PlanDraft[]>([])
  const [botToken, setBotToken] = useState('')
  const [botChannel, setBotChannel] = useState('')
  const [textLang, setTextLang] = useState<'fa' | 'en'>(fa ? 'fa' : 'en')
  const [connectInfo, setConnectInfo] = useState<{ command: string; bot_username?: string } | null>(null)
  const [previewKey, setPreviewKey] = useState('')
  const [cfgForm, setCfgForm] = useState<Record<string, string | number | boolean | null>>({})
  const initialized = useRef(false)
  const dirty = useRef(false)
  useEffect(() => {
    // Reseed from fresh server state whenever there are no unsaved
    // edits: a price changed in the bot (/setprice) or another tab
    // must not leave this form editing (and re-saving) a stale copy.
    if (bot.data && !dirty.current) {
      initialized.current = true
      // Gaming-only: legacy social/combined packages and trial edit as gaming.
      setPlans((bot.data.plans ?? []).map((p) => ({ ...p, profile_plan: 'gaming' })))
      setBotChannel(bot.data.channel_id ?? '')
      setCfgForm({ ...((bot.data.config ?? {}) as Record<string, string | number | boolean | null>), trial_profile: 'gaming' })
    }
  }, [bot.data])
  const cfgSet = (key: string, value: string | number | boolean | null) => { dirty.current = true; setCfgForm((c) => ({ ...c, [key]: value })) }
  const field = (label: string, node: React.ReactNode) => (
    <div>
      <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{label}</Typography.Text>
      <div style={{ marginTop: 6 }}>{node}</div>
    </div>
  )
  const cfgField = (key: string, label: string, area = false, ltr = false) =>
    field(
      label,
      area ? (
        <Input.TextArea value={String(cfgForm[key] ?? '')} onChange={(e) => cfgSet(key, e.target.value)} rows={2} />
      ) : (
        <Input value={String(cfgForm[key] ?? '')} dir={ltr ? 'ltr' : undefined} style={ltr ? { textAlign: 'left' } : undefined} onChange={(e) => cfgSet(key, e.target.value)} />
      ),
    )

  const textDefaults = bot.data?.text_defaults ?? {}
  const templates: Array<{ base: string; en: string; fa: string }> = [
    { base: 'welcome', en: 'Welcome', fa: 'خوش‌آمد' },
    { base: 'rules', en: 'Rules', fa: 'قوانین' },
    { base: 'support', en: 'Support text', fa: 'متن پشتیبانی' },
    { base: 'renewal_message', en: 'Renewal reminder — {plan} {days} {expiry}', fa: 'یادآوری تمدید — {plan} {days} {expiry}' },
    { base: 'broadcast', en: 'Broadcast template — {message}', fa: 'الگوی پیام همگانی — {message}' },
    { base: 'reply', en: 'Support-reply template — {message}', fa: 'الگوی پاسخ پشتیبانی — {message}' },
  ]
  const textField = (base: string, labelEn: string, labelFa: string) => {
    const key = `${base}_${textLang}`
    const value = String(cfgForm[key] ?? textDefaults[key] ?? '')
    const sample = value
      .split('{plan}').join(fa ? 'گیمینگ' : 'Gaming')
      .split('{days}').join(fa ? '۳' : '3')
      .split('{expiry}').join(fa ? '۱۴۰۵/۱۰/۱۱' : '2027-01-01')
      .split('{message}').join(fa ? 'متن نمونه' : 'Sample message')
    return (
      <div key={key}>
        <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
          {fa ? labelFa : labelEn} ({textLang === 'fa' ? 'FA' : 'EN'})
        </Typography.Text>
        <Input.TextArea
          value={value}
          onChange={(e) => cfgSet(key, e.target.value)}
          rows={4}
          dir={textLang === 'fa' ? 'rtl' : 'ltr'}
          style={{ marginTop: 6 }}
        />
        <Space wrap style={{ marginTop: 6 }}>
          <Button size="small" type="text" onClick={() => cfgSet(key, textDefaults[key] ?? '')}>
            {L('Reset to default', 'بازگردانی پیش‌فرض')}
          </Button>
          <Button size="small" type="text" onClick={() => setPreviewKey(previewKey === key ? '' : key)}>
            {L('Preview', 'پیش‌نمایش')}
          </Button>
        </Space>
        {previewKey === key && (
          <div
            dir={textLang === 'fa' ? 'rtl' : 'ltr'}
            style={{ whiteSpace: 'pre-wrap', border: '1px dashed rgba(148,163,184,0.35)', borderRadius: 10, padding: '10px 12px', marginTop: 8, overflowWrap: 'anywhere' }}
          >
            {sample}
          </div>
        )}
      </div>
    )
  }

  const saveBot = useMutation({
    mutationFn: (body: unknown) => post('/api/settings/bot', body),
    onSuccess: async () => {
      setBotToken('')
      dirty.current = false
      await qc.invalidateQueries({ queryKey: ['sales-bot'] })
      void message.success(L('Saved', 'ذخیره شد'))
    },
    onError: (e) => void message.error(errText(e, L('Failed', 'انجام نشد'))),
  })
  const testBot = useMutation({
    mutationFn: () => post<Record<string, unknown>>('/api/settings/bot/test', {}),
    onSuccess: async (res) => {
      await qc.invalidateQueries({ queryKey: ['sales-bot'] })
      const nested = (res?.bot ?? {}) as Record<string, unknown>; const name = res?.bot_username || res?.username || nested.bot_username || nested.username
      void message.success(
        name
          ? `${L('Connected', 'متصل است')}: @${String(name).replace(/^@/, '')}`
          : L('Connection OK', 'اتصال برقرار است'),
      )
    },
    onError: (e) => void message.error(errText(e, L('Failed', 'انجام نشد'))),
  })

  const connectManager = useMutation({
    mutationFn: () => post<{ command: string; bot_username?: string }>('/api/settings/bot/connect-code', {}),
    onSuccess: (res) => setConnectInfo(res),
    onError: (e) => void message.error(errText(e, L('Failed', 'انجام نشد'))),
  })

  const allowed = gamingOnlyPlans(bot.data?.allowed_plans)
  const botName = bot.data?.bot_username || bot.data?.username
  const enabled = bot.data?.enabled ?? false

  // Card-to-card only: legacy payment keys from an older config are
  // stripped on save; there is no method/provider/instruction setting.
  // Returns undefined until the saved config has loaded: sending an
  // empty cfgForm before load would wipe the stored config (including
  // the support contact) on the server.
  const buildConfig = () => {
    if (!initialized.current || Object.keys(cfgForm).length === 0) return undefined
    const { payment_mode: _pm, payment_provider: _pp, payment_instructions_fa: _pif, payment_instructions_en: _pie, ...rest } = cfgForm
    return { ...rest, trial_profile: 'gaming' }
  }

  // The support-contact field on the connection card writes into
  // cfgForm.renewal_contact, so the connection save must carry the
  // built config too — otherwise that field can never be saved from
  // the connection card (e.g. BotWebPanel part="connection").
  const saveConnection = (nextEnabled: boolean) => {
    if (!bot.data || saveBot.isPending) return
    const config = buildConfig()
    saveBot.mutate({
      enabled: nextEnabled,
      token: botToken,
      channel_id: botChannel,
      ...(config ? { config } : {}),
    })
  }

  // The switch alone must not smuggle unsaved token/channel/config
  // edits into a save: it sends only the new enabled state.
  const toggleEnabled = (nextEnabled: boolean) => {
    if (!bot.data || saveBot.isPending) return
    saveBot.mutate({ enabled: nextEnabled })
  }

  const saveConfig = () => {
    if (!bot.data) return
    if (cfgForm.trial_days === null || cfgForm.trial_quota_gb === null) {
      void message.error(L('Enter the trial duration and volume (0 GB = unlimited).', 'مدت و حجم تست را وارد کنید (۰ گیگ = نامحدود).'))
      return
    }
    const config = buildConfig()
    if (!config) return
    saveBot.mutate({
      enabled,
      token: botToken,
      // The channel-id field lives on the texts card, whose save
      // is this one: omitting channel_id silently dropped the
      // edit behind a "Saved" toast.
      channel_id: botChannel,
      config,
    })
  }

  const statusText = [
    !bot.data ? '—' : enabled ? L('On', 'روشن') : L('Off', 'خاموش'),
    botName ? `@${botName.replace(/^@/, '')}` : null,
    bot.data && !bot.data.has_token ? L('No token saved', 'توکنی ثبت نشده') : null,
    bot.data?.webhook_connected === true ? L('Webhook connected', 'Webhook وصل است') : null,
    bot.data?.webhook_connected === false && bot.data.has_token ? L('Webhook not connected', 'Webhook وصل نیست') : null,
  ]
    .filter(Boolean)
    .join(' · ')

  const show = (p: SalesBotPart) => part === 'all' || part === p
  return (
    <>
    {bot.error && !bot.data && <LoadError error={bot.error} onRetry={() => void bot.refetch()} />}
    <fieldset disabled={!bot.data} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      {show('connection') && (
      <Card title={L('Sales bot', 'ربات فروش')} loading={bot.isLoading}>
        <div style={{ maxWidth: 560, display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <Switch checked={enabled} loading={saveBot.isPending} disabled={saveBot.isPending} onChange={toggleEnabled} aria-label={L('Sales bot enabled', 'فعال بودن ربات فروش')} />
            <Typography.Text>{L('Enabled', 'فعال')}</Typography.Text>
            <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
              {statusText}
            </Typography.Text>
          </div>
          {bot.data?.last_error && <Alert type="error" showIcon title={friendlyApiError(bot.data.last_error)} />}
          {field(
            L('Bot token', 'توکن ربات'),
            <>
              <Input.Password
                placeholder={bot.data?.has_token ? bot.data.token_masked : L('Bot token', 'توکن ربات')}
                value={botToken}
                onChange={(e) => { dirty.current = true; setBotToken(e.target.value) }}
                dir="ltr"
                style={{ textAlign: 'left' }}
              />
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {L(
                  'No cron needed — saving the token connects the webhook automatically.',
                  'بدون کرون؛ با ذخیره توکن Webhook خودکار وصل می‌شود.',
                )}
              </Typography.Text>
            </>,
          )}
          <div>
            <Typography.Text strong>{L('Telegram manager', 'مدیر تلگرام')}</Typography.Text>
            <div>
              <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
                {bot.data?.manager_connected
                  ? L(
                      `Connected${bot.data.manager_username ? `: ${bot.data.manager_username}` : ''} — order approvals, alerts, renewal reminders and backups all go to this account.`,
                      `وصل است${bot.data.manager_username ? `: ${bot.data.manager_username}` : ''} — تأیید سفارش‌ها، هشدارها، یادآوری تمدید و بکاپ همه به همین حساب می‌روند.`,
                    )
                  : L(
                      'Not connected yet. Tap connect, open the bot, press /start and send the one-time code. No numeric ID to type.',
                      'هنوز وصل نیست. دکمهٔ اتصال را بزنید، ربات را باز کنید، /start بزنید و کد یک‌بارمصرف را بفرستید. آیدی عددی لازم نیست.',
                    )}
              </Typography.Text>
            </div>
            <Space wrap style={{ marginTop: 10 }}>
              <Button loading={connectManager.isPending} onClick={() => connectManager.mutate()}>
                {L('Connect / reconnect manager', 'اتصال / اتصال دوبارهٔ مدیر')}
              </Button>
            </Space>
            {connectInfo && (
              <div style={{ marginTop: 10 }}>
                <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
                  {L(
                    `Open ${connectInfo.bot_username ? '@' + connectInfo.bot_username.replace(/^@/, '') : 'the bot'}, press /start, then send this within one hour:`,
                    `ربات ${connectInfo.bot_username ? '@' + connectInfo.bot_username.replace(/^@/, '') : ''} را باز کنید، /start بزنید و این را ظرف یک ساعت بفرستید:`,
                  )}
                </Typography.Text>
                <div dir="ltr" style={{ textAlign: 'left', fontFamily: 'monospace', border: '1px dashed rgba(148,163,184,0.35)', borderRadius: 10, padding: '10px 12px', marginTop: 6, overflowWrap: 'anywhere' }}>
                  {connectInfo.command}
                </div>
              </div>
            )}
          </div>
          {field(
            L('Public support contact (shown to buyers)', 'آیدی تماس عمومی پشتیبانی (به خریدار نشان داده می‌شود)'),
            <>
              <Input
                value={String(cfgForm.renewal_contact ?? '')}
                placeholder="@YourSupport"
                dir="ltr"
                style={{ textAlign: 'left' }}
                onChange={(e) => cfgSet('renewal_contact', e.target.value)}
              />
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {L('One field only; the manager above receives everything.', 'فقط همین یک فیلد است؛ دریافت همه‌چیز با مدیر تلگرام بالاست.')}
              </Typography.Text>
            </>,
          )}
          <Space wrap>
            <Button type="primary" loading={saveBot.isPending} onClick={() => saveConnection(enabled)}>
              {L('Save & connect automatically', 'ذخیره و وصل‌کردن خودکار')}
            </Button>
            <Button type="text" loading={testBot.isPending} onClick={() => testBot.mutate()}>
              {L('Test connection', 'تست اتصال')}
            </Button>
            {bot.data?.has_token && (
              <Popconfirm
                title={L('Remove the bot token?', 'توکن ربات حذف شود؟')}
                description={L('The webhook is removed and the bot turns off until a new token is saved.', 'Webhook حذف و ربات تا ذخیرهٔ توکن تازه خاموش می‌شود.')}
                okText={L('Remove token', 'حذف توکن')}
                okButtonProps={{ danger: true }}
                cancelText={L('Cancel', 'انصراف')}
                onConfirm={() => { if (!saveBot.isPending) saveBot.mutate({ enabled: false, clear_token: true }) }}
              >
                <Button danger type="text">
                  {L('Remove token', 'حذف توکن')}
                </Button>
              </Popconfirm>
            )}
          </Space>
        </div>
      </Card>
      )}
      {show('plans') && (
      <Card title={L('Sale packages', 'بسته‌های فروش')} loading={bot.isLoading} onChangeCapture={() => { dirty.current = true }}>
        <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
          {L(
            'The only place prices live: the bot and /setprice read and write these same cards.',
            'تنها جای قیمت‌ها همین‌جاست؛ ربات و /setprice همین کارت‌ها را می‌خوانند و می‌نویسند.',
          )}
        </Typography.Text>
        <Space orientation="vertical" size={14} style={{ width: '100%', marginTop: 14 }}>
          {plans.length === 0 && (
            <Typography.Text type="secondary">{L('No sale package yet.', 'هنوز بستهٔ فروشی نیست.')}</Typography.Text>
          )}
          {plans.map((p, i) => {
            const upd = (patch: Partial<PlanDraft>) => setPlans(plans.map((x, j) => (j === i ? { ...x, ...patch } : x)))
            const profileOptions = gamingOnlyPlans(allowed)
            const durationTitle = p.days === null
              ? '—'
              : p.days <= 0
                ? L('Lifetime', 'مادام‌العمر')
                : p.days % 30 === 0
                  ? `${p.days / 30} ${L(p.days === 30 ? 'month' : 'months', 'ماه')}`
                  : `${p.days} ${L('days', 'روز')}`
            const volumeTitle = p.traffic_gb === null ? '—' : p.traffic_gb > 0 ? `${p.traffic_gb} GB` : L('unlimited volume', 'حجم نامحدود')
            const priceTitle = p.price !== null && p.price > 0 ? `${fmtNum(fa, p.price)} ${L('Toman', 'تومان')}` : L('no price', 'بدون قیمت')
            const title = `${profileLabel(p.profile_plan, fa)} • ${durationTitle} • ${volumeTitle} • ${priceTitle}`
            // Exact buyer wording from the bot (sbPlanButton/sbPlanLine).
            const botDays = p.days === null ? '—' : p.days <= 0 ? L('lifetime', 'مادام‌العمر') : `${p.days} ${L('days', 'روز')}`
            const botVolume = p.traffic_gb === null ? '—' : p.traffic_gb > 0 ? `${p.traffic_gb} GB` : L('unlimited', 'نامحدود')
            // A cleared price is an incomplete draft (dash), never
            // "free"; a stored 0 on a disabled package is "no price"
            // and an enabled one cannot be saved without a price.
            const botPrice = p.price === null ? '—' : p.price > 0 ? `${p.price.toLocaleString('en-US')} ${L('Toman', 'تومان')}` : L('no price', 'بدون قیمت')
            const botButton = `${botDays} · ${botVolume} · ${botPrice}`
            const displayName = (fa ? p.label_fa : p.label_en) || p.name
            const botLine = displayName && displayName !== profileLabel(p.profile_plan, fa) ? `${displayName} — ${botButton}` : botButton
            const dupKey = (x: PlanDraft) => [x.profile_plan, x.days, x.traffic_gb, x.price].join('|')
            const errors: string[] = []
            if (!p.profile_plan) errors.push(L('Pick a plan.', 'یک پلن انتخاب کنید.'))
            else if (allowed.length && !allowed.includes(p.profile_plan)) errors.push(L('This plan is not allowed by your subscription.', 'این پلن در اشتراک شما مجاز نیست.'))
            if (p.days === null) errors.push(L('Enter the duration, or turn on Lifetime.', 'مدت را وارد کنید یا «مادام‌العمر» را روشن کنید.'))
            if (p.traffic_gb === null) errors.push(L('Enter the volume cap, or turn on Unlimited.', 'سقف حجم را وارد کنید یا «نامحدود» را روشن کنید.'))
            if (p.enabled && (p.price === null || p.price <= 0)) errors.push(L('An enabled package needs a price.', 'بستهٔ فعال باید قیمت داشته باشد.'))
            if (p.price !== null && p.price > 0 && !Number.isInteger(p.price)) errors.push(L('Price must be a whole number of Toman; a decimal price is not accepted.', 'قیمت باید عدد صحیح تومان باشد؛ قیمت اعشاری پذیرفته نمی‌شود.'))
            if (plans.some((x, j) => j < i && dupKey(x) === dupKey(p))) errors.push(L('Duplicate package — change or delete one.', 'این بسته تکراری است؛ یکی را تغییر دهید یا حذف کنید.'))
            const chip = (active: boolean): React.CSSProperties => ({
              padding: '9px 18px',
              borderRadius: 999,
              cursor: 'pointer',
              fontSize: 14,
              fontWeight: active ? 800 : 600,
              border: `1px solid ${active ? 'var(--ant-color-primary, #22d3ee)' : 'rgba(148,163,184,0.35)'}`,
              background: active ? 'var(--ant-color-primary, #22d3ee)' : 'transparent',
              color: active ? 'var(--on-neon, #02141a)' : 'inherit',
            })
            return (
              <div
                key={p.id || i}
                data-plan-card
                style={{
                  border: `1px solid ${errors.length ? 'rgba(255,82,109,0.65)' : 'rgba(148,163,184,0.25)'}`,
                  borderRadius: 14,
                  padding: 16,
                  minWidth: 0,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                  <Typography.Text strong style={{ fontSize: 15, flex: '1 1 220px', minWidth: 0 }}>{title}</Typography.Text>
                  <Space size={8}>
                    <Switch checked={p.enabled} onChange={(v) => upd({ enabled: v })} aria-label={`${L('Package enabled', 'فعال بودن بسته')}: ${title}`} />
                    <span aria-hidden="true" onClick={() => upd({ enabled: !p.enabled })} style={{ cursor: 'pointer' }}>
                      <Typography.Text>{L('Enabled', 'فعال')}</Typography.Text>
                    </span>
                  </Space>
                </div>

                <div style={{ marginTop: 14 }}>
                  {field(
                    L('Allowed plan', 'پلن مجاز'),
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      {profileOptions.map((x) => (
                        <button
                          key={x}
                          type="button"
                          aria-pressed={p.profile_plan === x}
                          style={chip(p.profile_plan === x)}
                          onClick={() => {
                            const autoNames = [profileLabel(p.profile_plan, true), profileLabel(p.profile_plan, false)]
                            upd({ profile_plan: x, name: autoNames.includes(p.name) || !p.name.trim() ? profileLabel(x, fa) : p.name })
                          }}
                        >
                          {profileLabel(x, fa)}
                        </button>
                      ))}
                    </div>,
                  )}
                </div>

                <div style={{ marginTop: 14 }}>
                  {field(
                    L('Duration', 'مدت'),
                    <>
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
                        {[1, 3, 6, 12].map((m) => (
                          <Button key={m} size="small" type={p.days === m * 30 ? 'primary' : 'default'} onClick={() => upd({ days: m * 30 })}>
                            {m} {L('mo', 'ماه')}
                          </Button>
                        ))}
                        <Button size="small" type={p.days !== null && p.days <= 0 ? 'primary' : 'default'} onClick={() => upd({ days: 0 })}>
                          {L('Lifetime', 'مادام‌العمر')}
                        </Button>
                      </div>
                      <CapInput
                        value={p.days}
                        onChange={(v) => upd({ days: v })}
                        fa={fa}
                        integer
                        max={36500}
                        unit={L('days', 'روز')}
                        ariaLabel={L('Duration (days)', 'مدت (روز)')}
                        unlimitedLabel={L('Lifetime', 'مادام‌العمر')}
                      />
                    </>,
                  )}
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(170px, 100%), 1fr))', gap: 16, marginTop: 14 }}>
                  {field(
                    L('Volume cap', 'سقف حجم'),
                    <CapInput
                      value={p.traffic_gb}
                      onChange={(v) => upd({ traffic_gb: v })}
                      fa={fa}
                      unit="GB"
                      ariaLabel={L('Volume (GB)', 'حجم (گیگ)')}
                    />,
                  )}
                  {field(
                    L('Price (Toman)', 'قیمت (تومان)'),
                    <>
                    <InputNumber
                      value={p.price}
                      min={0}
                      step={1}
                      precision={0}
                      placeholder={fa ? '۱۵۰٬۰۰۰' : '150,000'}
                      {...localeNumberProps(fa)}
                      style={{ width: '100%' }}
                      status={p.price === null || (p.enabled && p.price <= 0) || (p.price !== null && !Number.isInteger(p.price)) ? 'error' : undefined}
                      aria-invalid={p.price === null || (p.enabled && p.price <= 0) || (p.price !== null && !Number.isInteger(p.price)) || undefined}
                      onChange={(v) => upd({ price: typeof v === 'number' ? v : null })}
                      aria-label={L('Price (Toman)', 'قیمت (تومان)')}
                    />
                    {p.price !== null && p.price > 0 && !Number.isInteger(p.price) && (
                      <Typography.Text type="danger" role="alert" style={{ fontSize: 12 }}>
                        {L('Price must be a whole number of Toman; a decimal price is not accepted.', 'قیمت باید عدد صحیح تومان باشد؛ قیمت اعشاری پذیرفته نمی‌شود.')}
                      </Typography.Text>
                    )}
                    </>,
                  )}
                </div>

                <Collapse
                  ghost
                  size="small"
                  style={{ marginTop: 8 }}
                  items={[{
                    key: 'name',
                    label: L('Display name (optional)', 'نام نمایشی (اختیاری)'),
                    children: (
                      <Input
                        value={displayName}
                        placeholder={profileLabel(p.profile_plan, fa)}
                        onChange={(e) => upd({ name: e.target.value, label_fa: e.target.value, label_en: e.target.value })}
                        aria-label={L('Display name', 'نام نمایشی')}
                      />
                    ),
                  }]}
                />

                <div style={{ marginTop: 10, border: '1px dashed rgba(148,163,184,0.35)', borderRadius: 12, padding: '12px 14px' }}>
                  <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
                    {L('What the buyer sees in the bot', 'چیزی که خریدار در ربات می‌بیند')}
                  </Typography.Text>
                  <div style={{ fontWeight: 700, margin: '6px 0', overflowWrap: 'anywhere' }}>
                    {profileLabel(p.profile_plan, fa)}
                  </div>
                  <div style={{ border: '1px solid rgba(148,163,184,0.35)', borderRadius: 10, padding: '7px 12px', textAlign: 'center', overflowWrap: 'anywhere' }}>
                    {botLine}
                  </div>
                  {!p.enabled && (
                    <Typography.Text type="warning" style={{ fontSize: 12.5 }}>
                      {L('Disabled — not shown in the bot', 'غیرفعال است؛ در ربات نشان داده نمی‌شود')}
                    </Typography.Text>
                  )}
                </div>

                {errors.length > 0 && (
                  <Alert type="error" showIcon style={{ marginTop: 12 }} title={errors.join(' ')} />
                )}

                <Space wrap style={{ marginTop: 14 }}>
                  <Button
                    onClick={() => {
                      const copy = { ...p, id: `plan-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}` }
                      setPlans([...plans.slice(0, i + 1), copy, ...plans.slice(i + 1)])
                    }}
                  >
                    {L('Copy', 'کپی')}
                  </Button>
                  <Popconfirm
                    title={L(`Delete package “${title}”?`, `بستهٔ «${title}» حذف شود؟`)}
                    okText={L('Delete', 'حذف')}
                    okButtonProps={{ danger: true }}
                    cancelText={L('Cancel', 'انصراف')}
                    onConfirm={() => setPlans(plans.filter((_, j) => j !== i))}
                  >
                    <Button danger icon={<DeleteOutlined />} aria-label={`${L('Delete package', 'حذف بسته')}: ${title}`}>
                      {L('Delete', 'حذف')}
                    </Button>
                  </Popconfirm>
                </Space>
              </div>
            )
          })}
          <Space wrap>
            <Button
              type="primary"
              loading={saveBot.isPending}
              onClick={() => {
                const seen = new Set<string>()
                for (const x of plans) {
                  const key = [x.profile_plan, x.days, x.traffic_gb, x.price].join('|')
                  if (!x.profile_plan || (allowed.length && !allowed.includes(x.profile_plan)) || x.days === null || x.traffic_gb === null || (x.enabled && (x.price === null || x.price <= 0)) || seen.has(key)) {
                    void message.error(L('Fix the highlighted package first.', 'اول بستهٔ مشخص‌شده را درست کنید.'))
                    return
                  }
                  seen.add(key)
                }
                if (!bot.data) return
                // Plans plus the stored enabled state: the endpoint
                // reads a missing enabled as false, so omitting it
                // would switch the bot off. Channel/config from an
                // unloaded or stale form are never sent. The single
                // display-name field is the truth, so both labels
                // follow it instead of a stale label overriding it.
                saveBot.mutate({
                  enabled,
                  plans: plans.map((x) => {
                    const name = ((fa ? x.label_fa : x.label_en) || x.name).trim() || profileLabel('gaming', fa)
                    // Null drafts were rejected above; a cleared
                    // price on a disabled package saves as 0.
                    return { ...x, days: x.days ?? 0, traffic_gb: x.traffic_gb ?? 0, price: x.price ?? 0, profile_plan: 'gaming', name, label_fa: name, label_en: name }
                  }),
                })
              }}
            >
              {L('Save packages', 'ذخیره بسته‌ها')}
            </Button>
            <Button
              icon={<PlusOutlined />}
              onClick={() => {
                const profile = 'gaming'
                setPlans([
                  ...plans,
                  { id: `plan-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`, name: profileLabel(profile, fa), profile_plan: profile, days: 30, traffic_gb: null, price: null, currency: 'تومان', enabled: false },
                ])
              }}
            >
              {L('Add package', 'افزودن بسته')}
            </Button>
          </Space>
        </Space>
      </Card>
      )}
      {show('orders') && (
      <Card title={L('Recent bot orders', 'سفارش‌های اخیر ربات')} loading={bot.isLoading}>
        <Space orientation="vertical" size={8} style={{ width: '100%' }}>
          {(bot.data?.orders ?? []).length === 0 ? <Typography.Text type="secondary">{L('No orders yet.', 'هنوز سفارشی نیست.')}</Typography.Text> : (bot.data?.orders ?? []).map((o) => (
            <div key={o.id} style={{ display: 'flex', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap', borderBottom: '1px solid rgba(148,163,184,0.12)', paddingBottom: 8 }}>
              <span>{o.kind === 'renewal' ? L('Renewal', 'تمدید') : L('New', 'خرید')} · {profileLabel(o.profile, fa)} · {fmtNum(fa, o.days)} {L('days', 'روز')} · {o.quota_gb || '∞'} GB</span>
              <span>{fmtNum(fa, o.price)} {L('Toman', 'تومان')} · {statusLabel(fa, o.status)}{o.created_at ? ` · ${fmtUnixDateTime(fa, o.created_at)}` : ''}{o.has_receipt_file ? ' · 🧾' : ''}</span>
            </div>
          ))}
        </Space>
      </Card>
      )}
      {show('card') && (
      <Card title={L('Card-to-card payment', 'پرداخت کارت‌به‌کارت')} loading={bot.isLoading}>
        <div style={{ maxWidth: 560, display: 'flex', flexDirection: 'column', gap: 16 }}>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
            {L(
              'Buyers pay card-to-card to this card and send the receipt in the bot; the subscription is created after your approval.',
              'خریدار به این کارت کارت‌به‌کارت می‌کند و رسید را در ربات می‌فرستد؛ اشتراک بعد از تأیید شما ساخته می‌شود.',
            )}
          </Typography.Text>
          {cfgField('card_number', L('Card number', 'شماره کارت'), false, true)}
          {cfgField('card_holder', L('Card holder', 'نام صاحب کارت'))}
          <div>
            <Button type="primary" loading={saveBot.isPending} onClick={saveConfig}>
              {L('Save card', 'ذخیره کارت')}
            </Button>
          </div>
        </div>
      </Card>
      )}
      {show('texts') && (
      <Card title={L('Bot texts', 'متن‌های ربات')} loading={bot.isLoading}>
        <Space orientation="vertical" size={16} style={{ width: '100%' }}>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
            {L(
              'Each box shows the text the bot sends now. Untouched defaults stay defaults when saved.',
              'هر کادر متن فعلی ربات را نشان می‌دهد؛ پیش‌فرضِ دست‌نخورده با ذخیره همان پیش‌فرض می‌ماند.',
            )}
          </Typography.Text>
          <Segmented
            value={textLang}
            onChange={(v) => setTextLang(v as 'fa' | 'en')}
            options={[
              { label: 'فارسی', value: 'fa' },
              { label: 'English', value: 'en' },
            ]}
          />
          <div style={{ maxWidth: 560 }}>{cfgField('brand_name', L('Brand name', 'نام برند'))}</div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(260px, 100%), 1fr))', gap: 16 }}>
            {templates.map((t) => textField(t.base, t.en, t.fa))}
          </div>
          <Space wrap align="center">
            <Switch checked={Boolean(cfgForm.trial_enabled)} onChange={(v) => cfgSet('trial_enabled', v)} aria-label={L('Trial', 'تست رایگان')} />
            <Typography.Text>{L('Trial', 'تست رایگان')}</Typography.Text>
            <InputNumber {...localeNumberParserProps} value={cfgForm.trial_days === null ? null : Number(cfgForm.trial_days ?? 1)} min={0} step={1} precision={0} addonAfter={L('days', 'روز')} onChange={(v) => cfgSet('trial_days', typeof v === 'number' ? v : null)} aria-label={L('Trial duration (days)', 'مدت تست (روز)')} />
            <InputNumber {...localeNumberParserProps} value={cfgForm.trial_quota_gb === null ? null : Number(cfgForm.trial_quota_gb ?? 0)} min={0} addonAfter="GB" onChange={(v) => cfgSet('trial_quota_gb', typeof v === 'number' ? v : null)} aria-label={L('Trial volume (GB, 0 = unlimited)', 'حجم تست (گیگ، ۰ = نامحدود)')} />
            <Select
              aria-label={L('Trial profile', 'پروفایل تست')}
              value="gaming"
              style={{ width: 150, maxWidth: '100%' }}
              options={gamingOnlyPlans(allowed).map((x) => ({ value: x, label: profileLabel(x, fa) }))}
              onChange={() => cfgSet('trial_profile', 'gaming')}
            />
          </Space>
          <Collapse
            ghost
            items={[
              {
                key: 'advanced',
                label: L('Advanced (optional destination overrides)', 'پیشرفته (مقصدهای جایگزین اختیاری)'),
                forceRender: true,
                children: (
                  <Space orientation="vertical" size={16} style={{ width: '100%' }}>
                    <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
                      {L('Leave empty to use the Telegram manager for everything.', 'خالی بگذارید تا همه‌چیز به مدیر تلگرام برود.')}
                    </Typography.Text>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(240px, 100%), 1fr))', gap: 16 }}>
                      {cfgField('order_telegram_id', L('Order-approval chat override (empty = manager)', 'مقصد جایگزین تأیید سفارش (خالی = مدیر)'), false, true)}
                      {cfgField('alert_telegram_id', L('Alert chat override (empty = manager)', 'مقصد جایگزین هشدارها (خالی = مدیر)'), false, true)}
                      {cfgField('renewal_telegram_id', L('Renewal-reminder chat override (empty = manager)', 'مقصد جایگزین یادآوری تمدید (خالی = مدیر)'), false, true)}
                      {field(
                        L('Channel id override', 'آیدی کانال (اختیاری)'),
                        <Input value={botChannel} dir="ltr" style={{ textAlign: 'left' }} onChange={(e) => { dirty.current = true; setBotChannel(e.target.value) }} />,
                      )}
                    </div>
                  </Space>
                ),
              },
            ]}
          />
          <div>
            <Button type="primary" loading={saveBot.isPending} onClick={saveConfig}>
              {L('Save texts & contact', 'ذخیره متن‌ها و تماس')}
            </Button>
          </div>
        </Space>
      </Card>
      )}
    </Space>
    </fieldset>
    </>
  )
}
