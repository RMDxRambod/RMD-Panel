import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert,
  App,
  Button,
  Card,
  Col,
  Descriptions,
  Empty,
  Input,
  InputNumber,
  Popconfirm,
  Row,
  Select,
  Space,
  Statistic,
  Switch,
  Table,
  Tag,
  Typography,
  Upload,
} from 'antd'
import { cloneElement, isValidElement, useEffect, useId, useMemo, useRef, useState, type ReactElement, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import { ADMIN_BASE, api, downloadBlob, friendlyApiError, getToken, post, request, throwIf401 } from '../api/client'
import ReauthModal, { type Reauth } from '../components/ReauthModal'
import { PageHeader } from '../components/ui'
import { errText } from '../lib/panel'
import { SALES_TREE, salesHref } from '../lib/salesTree'
import { EFFECT_CATEGORIES, EFFECT_CATEGORIES_EN, EFFECT_SECTIONS, TELEGRAM_EFFECTS, TELEGRAM_REACTIONS } from '../lib/telegramEffects'
import { fmtNum, fmtUnixDateTime, localeNumberProps, statusLabel, localeNumberParserProps } from '../lib/locale'
import SalesBotSection from './settings/panelSections/SalesBotSection'
import CapInput from '../components/CapInput'
import {
  PANEL_PRODUCT_LIMITS, newPanelProduct, normalizePanelProducts, panelModelLabel,
  panelProductEffectivePrice, panelProductPreview, panelProductValid, serializePanelProduct,
  type PanelBillingMode, type PanelProduct,
} from '../lib/panelModels'

// Bot web panel: the host panel's Faoxima tree, every page real —
// all state comes from /api/sales-panel (the same records the bot
// runtime uses) and every save changes the live bot.
type Shop = Record<string, any>
interface GatewayField {
  name: string
  label_fa: string
  label_en: string
  secret?: boolean
  value?: string
  has_value: boolean
}
interface Gateway {
  id: string
  label_fa: string
  label_en: string
  custom?: boolean
  enabled: boolean
  configured: boolean
  webhook_url?: string
  panel_webhook?: boolean
  fields: GatewayField[]
}
interface Panel {
  bot: any
  shop: Shop
  gateways: Gateway[]
  users: any[]
  orders: any[]
  coupons: any[]
  tickets: any[]
  wallet_txns: any[]
  payg: any
  resellers: any[]
  public_origin: string
  miniapp_url: string
  summary: any
  stats: Record<string, any>
}

const fmt = fmtNum
const date = fmtUnixDateTime
// unix seconds -> <input type="datetime-local"> value in LOCAL time
// (toISOString is UTC and shifts the displayed campaign end).
const unixToLocalInput = (unix?: number) => {
  if (!unix) return ''
  const d = new Date(unix * 1000)
  if (isNaN(d.getTime())) return ''
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
}

export default function BotWebPanel() {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const L = (en: string, faText: string) => (fa ? faText : en)
  const [params] = useSearchParams()
  const tab = params.get('tab') ?? 'readiness'
  const sub = params.get('sub') ?? ''
  const key = sub ? `${tab}&sub=${sub}` : tab
  const title = SALES_TREE.flatMap((g) => g.items).find((i) => i.key === key)
  const { message } = App.useApp()
  const qc = useQueryClient()
  const panel = useQuery({
    queryKey: ['sales-panel'],
    queryFn: () => request<Panel>('/api/sales-panel'),
    staleTime: 3000,
  })
  const [shop, setShop] = useState<Shop>({})
  const shopDirty = useRef(false)
  useEffect(() => {
    if (panel.data && !shopDirty.current) setShop(panel.data.shop ?? {})
  }, [panel.data])
  const set = (patch: Shop) => {
    shopDirty.current = true
    setShop((s) => ({ ...s, ...patch }))
  }
  // The PAYG/product draft also lives HERE, not inside a tab page:
  // switching tabs unmounts the page component, and a draft kept
  // there was silently wiped and reseeded from the server. Kept at
  // page level it survives tab switches until saved (the unsaved
  // warnings say so); only a successful save clears it.
  const [paygDraft, setPaygDraft] = useState<any>(null)
  const [paygDirty, setPaygDirty] = useState(false)
  useEffect(() => {
    if (panel.data && !paygDirty) setPaygDraft(panel.data.payg ?? null)
  }, [panel.data, paygDirty])
  const setPaygDraftDirty = (next: any) => {
    setPaygDirty(true)
    setPaygDraft(next)
  }
  const act = useMutation({
    mutationFn: (body: { action: string; data?: unknown; silent?: boolean }) =>
      post<{ ok: boolean; result: any; panel: Panel }>('/api/sales-panel', body),
    onSuccess: (r, vars) => {
      // Only a successful shop save clears the dirty flag: any other
      // action must not discard unsaved shop edits when panel data
      // is replaced below.
      if (vars.action === 'save_shop') shopDirty.current = false
      qc.setQueryData(['sales-panel'], r.panel)
      void qc.invalidateQueries({ queryKey: ['sales-bot'] })
      // Test/report actions show their real result, never a fake
      // "Saved" toast.
      if (vars.action === 'join_test') {
        const results: any[] = r.result?.results ?? []
        if (!results.length) void message.warning(L('No join channels configured', 'کانال جوین اجباری تنظیم نشده است'))
        for (const ch of results) {
          const line = `${ch.chat}: ${ch.detail ?? (ch.ok ? 'OK' : L('failed', 'ناموفق'))}`
          if (ch.ok) void message.success(line)
          else void message.error(line)
        }
      } else if (vars.action === 'report_now') {
        if (r.result?.sent) void message.success(L('Daily report sent', 'گزارش روزانه ارسال شد'))
        else void message.warning(L('Daily report was not sent (check the report group/manager)', 'گزارش روزانه ارسال نشد (گروه گزارش/مدیر را بررسی کنید)'))
      } else if (vars.action === 'bulk_users') {
        const charged = Number(r.result?.charged ?? 0)
        const extended = Number(r.result?.extended ?? 0)
        const failed = Number(r.result?.failed ?? 0)
        const failedUsers = Number(r.result?.failed_users_count ?? r.result?.failed_users?.length ?? 0)
        const failedSubs = Number(r.result?.failed_subs_count ?? Math.max(0, failed - failedUsers))
        if (failed > 0) {
          // Round 80/86: failed renewals and failed charges are
          // not done — warn with the real counts; retrying the
          // same action resumes and retries only the failed ones.
          void message.warning(
            L(`Bulk partly failed — charged ${charged} users, extended ${extended} subscriptions, but ${failedUsers} charges and ${failedSubs} renewals failed and were not applied. Run it again to retry only the failed ones.`,
              `عملیات همگانی کامل نشد — ${fmt(true, charged)} کاربر شارژ و ${fmt(true, extended)} اشتراک تمدید شد، ولی شارژ ${fmt(true, failedUsers)} کاربر و تمدید ${fmt(true, failedSubs)} اشتراک ناموفق بود و انجام نشد. دوباره اجرا کنید تا فقط ناموفق‌ها تلاش شوند.`),
          )
        } else {
          void message.success(
            r.result?.replayed
              ? L(`Already applied earlier — charged ${charged}, extended ${extended}; nobody was charged twice.`,
                  `قبلاً اعمال شده بود — شارژ ${fmt(true, charged)} نفر و تمدید ${fmt(true, extended)} اشتراک؛ کسی دوباره شارژ نشد.`)
              : L(`Bulk done — charged ${charged} users, extended ${extended} subscriptions.`,
                  `عملیات همگانی انجام شد — ${fmt(true, charged)} کاربر شارژ و ${fmt(true, extended)} اشتراک تمدید شد.`),
          )
        }
      } else if (vars.action === 'broadcast_send') {
        // Queued is not delivered, and a full queue drops
        // recipients: report both counts, never a fake "Saved".
        const queued = Number(r.result?.queued ?? r.result?.sent ?? 0)
        const dropped = Number(r.result?.dropped ?? 0)
        if (dropped > 0) {
          void message.warning(
            L(`Queued for ${queued} recipients; ${dropped} were dropped (queue full) and did not get it. The text is kept — sending again also re-sends to the queued recipients.`,
              `برای ${fmt(fa, queued)} گیرنده در صف قرار گرفت؛ ${fmt(fa, dropped)} نفر جا ماندند (صف پر بود) و پیام را نگرفتند. متن نگه داشته شد — ارسال دوباره به گیرندگان در صف هم دوباره می‌رسد.`),
          )
        } else if (queued > 0) {
          void message.success(
            L(`Queued for ${queued} recipients; delivery is in progress.`,
              `برای ${fmt(fa, queued)} گیرنده در صف ارسال قرار گرفت؛ تحویل در حال انجام است.`),
          )
        } else {
          void message.warning(L('No recipients were queued; nothing was sent.', 'هیچ گیرنده‌ای در صف قرار نگرفت؛ چیزی ارسال نشد.'))
        }
      } else if (vars.action === 'broadcast_cancel') {
        // Round 78: a partially-queued broadcast still delivers to
        // the queued part; only the pending tail is cancelled.
        // Report both counts, never a plain "Saved".
        const queued = Number(r.result?.queued ?? 0)
        const dropped = Number(r.result?.pending_dropped ?? 0)
        if (queued > 0) {
          void message.warning(
            L(`Cancelled for ${dropped} pending recipients; ${queued} were already queued and will still receive it.`,
              `${fmt(fa, queued)} نفر در صف بودند و پیام را می‌گیرند؛ ${fmt(fa, dropped)} نفر لغو شدند.`),
          )
        } else {
          void message.success(
            L(`Scheduled broadcast cancelled; ${dropped} pending recipients will not receive it.`,
              `پیام زمان‌بندی‌شده لغو شد؛ ${fmt(fa, dropped)} نفر آن را نمی‌گیرند.`),
          )
        }
      } else if (vars.action === 'ticket_reply' || vars.action === 'ticket_close' || vars.action === 'wallet_adjust') {
        // Round 78: the state change saved, but the Telegram
        // notice may not have landed — delivered is the truth.
        if (r.result?.delivered === false) {
          void message.warning(
            vars.action === 'ticket_reply'
              ? L('Reply saved, but the Telegram message to the buyer failed — they have not seen it yet.',
                  'پاسخ ذخیره شد، ولی ارسال پیام تلگرام به خریدار ناموفق بود؛ هنوز آن را ندیده است.')
              : vars.action === 'ticket_close'
                ? L('Ticket closed, but the Telegram notice to the buyer failed.',
                    'تیکت بسته شد، ولی اطلاع‌رسانی تلگرام به خریدار ناموفق بود.')
                : L('Wallet adjusted, but the Telegram notice to the user failed.',
                    'کیف پول تغییر کرد، ولی اطلاع‌رسانی تلگرام به کاربر ناموفق بود.'),
          )
        } else {
          void message.success(L('Saved', 'ذخیره شد'))
        }
      } else if (vars.action === 'bulk_price') {
        // Round 78: changed=0 is not a success — say so plainly.
        const changed = Number(r.result?.changed ?? 0)
        if (changed === 0) {
          void message.warning(L('No plan changed.', 'هیچ پلن تغییر نکرد.'))
        } else {
          void message.success(
            L(`Prices updated for ${changed} plans.`, `قیمت ${fmt(fa, changed)} پلن به‌روز شد.`),
          )
        }
      } else if (vars.action === 'order_decide') {
        // The backend answers ok:true even when the decision did
        // not land (a provisioning order cannot be rejected; a
        // failed provision/settle leaves the order pending). The
        // returned status is the truth — never toast "Saved".
        const want = (vars.data as { action?: string } | undefined)?.action === 'reject' ? 'rejected' : 'approved'
        const status = String(r.result?.status ?? '')
        if (status === want) {
          void message.success(want === 'rejected' ? L('Order rejected', 'سفارش رد شد') : L('Order approved', 'سفارش تأیید شد'))
        } else if (status === 'provisioning') {
          void message.warning(
            L('Not done — the order is being provisioned and cannot be rejected; approve again to finish it.',
              'انجام نشد — سفارش در حال ساخت است و رد آن ممکن نیست؛ برای تکمیل، دوباره «تأیید» را بزنید.'),
          )
        } else {
          void message.warning(
            L(`Not done — the order is still “${statusLabel(false, status)}”; nothing was ${want === 'rejected' ? 'rejected' : 'approved'}. Check it and try again.`,
              `انجام نشد — وضعیت سفارش همچنان «${statusLabel(true, status)}» است و ${want === 'rejected' ? 'رد' : 'تأیید'} نشد. بررسی کنید و دوباره تلاش کنید.`),
          )
        }
      } else if (vars.action === 'gateway_test') {
        if (r.result?.pay_url) void message.success(L('Test payment link created', 'لینک پرداخت تست ساخته شد'))
        // Card-note gateways (Residesh) return no pay_url: the
        // note IS the payment instruction. Show it plainly
        // (strip our <code> markup) instead of claiming a link
        // was created.
        else if (r.result?.note) void message.info(String(r.result.note).replace(/<\/?code>/g, ''))
        else void message.warning(L('Gateway test returned no payment link', 'تست درگاه لینک پرداختی برنگرداند'))
      } else if (!vars.silent) {
        void message.success(L('Saved', 'ذخیره شد'))
      }
    },
    onError: (e, vars) => {
      // Silent callers (saveAll) report the outcome themselves, so
      // a partial save is never dressed up as a plain "Saved".
      if (vars.silent) return
      // Reauth-gated actions show the reason inside ReauthModal.
      const data = vars.data as { current_password?: unknown } | undefined
      if (!data?.current_password) void message.error(errText(e, L('Failed', 'انجام نشد')))
    },
  })
  const doAct = (action: string, data?: unknown, onOk?: (r: { ok: boolean; result: any; panel: Panel }) => void) => {
    // One action at a time across the whole page: a double click on
    // approve/charge/broadcast must not submit twice.
    if (act.isPending) return
    act.mutate({ action, data }, onOk ? { onSuccess: onOk } : undefined)
  }
  const actAsync = (action: string, data?: unknown, silent = false) => act.mutateAsync({ action, data, silent })
  const saveShop = () => doAct('save_shop', shop)

  if (panel.isLoading) return <Card loading />
  if (panel.error || !panel.data)
    return (
      <Alert
        type="error"
        showIcon
        title={errText(panel.error, L('Failed to load', 'بارگذاری نشد'))}
        action={<Button size="small" onClick={() => void panel.refetch()}>{L('Retry', 'تلاش مجدد')}</Button>}
      />
    )
  const d = panel.data
  const ctx: Ctx = {
    d, shop, set, saveShop, doAct, actAsync, busy: act.isPending, fa, L,
    paygDraft, paygDirty, setPaygDraft: setPaygDraftDirty,
    clearPaygDraft: (fresh: any) => { setPaygDirty(false); setPaygDraft(fresh ?? null) },
  }
  const page = renderPage(key, ctx)
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <PageHeader
        title={title ? (fa ? title.fa : title.en) : L('Bot web panel', 'پنل تحت وب ربات')}
        subtitle={L('Bot web panel', 'پنل تحت وب ربات')}
      />
      {page}
    </Space>
  )
}

interface Ctx {
  d: Panel
  shop: Shop
  set: (patch: Shop) => void
  paygDraft: any
  paygDirty: boolean
  setPaygDraft: (next: any) => void
  clearPaygDraft: (fresh: any) => void
  saveShop: () => void
  doAct: (action: string, data?: unknown, onOk?: (r: { ok: boolean; result: any; panel: Panel }) => void) => void
  actAsync: (action: string, data?: unknown, silent?: boolean) => Promise<{ result: any; panel: Panel }>
  busy: boolean
  fa: boolean
  L: (en: string, faText: string) => string
}

function SaveBar({ ctx }: { ctx: Ctx }) {
  return (
    <div>
      <Button type="primary" loading={ctx.busy} disabled={ctx.busy} onClick={ctx.saveShop}>
        {ctx.L('Save', 'ذخیره')}
      </Button>
    </div>
  )
}

function Field({ label, children, help }: { label: string; children: ReactNode; help?: string }) {
  const id = useId()
  const childProps = isValidElement(children) ? (children.props as Record<string, unknown>) : {}
  const child = isValidElement(children) && !childProps['aria-label'] && !childProps['aria-labelledby']
    ? cloneElement(children as ReactElement<Record<string, unknown>>, { 'aria-labelledby': id })
    : children
  return (
    <div style={{ minWidth: 0 }}>
      <span id={id}>
        <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
          {label}
        </Typography.Text>
      </span>
      <div style={{ marginTop: 6 }}>{child}</div>
      {help && (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {help}
        </Typography.Text>
      )}
    </div>
  )
}

const grid = (children: ReactNode) => (
  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(220px, 100%), 1fr))', gap: 16 }}>{children}</div>
)

function Num({ ctx, k, label, min, max, suffix }: { ctx: Ctx; k: string; label: string; min?: number; max?: number; suffix?: string }) {
  return (
    <Field label={label}>
      <InputNumber {...localeNumberParserProps}
        value={ctx.shop[k] === null || ctx.shop[k] === undefined ? null : Number(ctx.shop[k])}
        min={min}
        max={max}
        step={1}
        precision={0}
        addonAfter={suffix}
        style={{ width: '100%' }}
        onChange={(v) => ctx.set({ [k]: typeof v === 'number' ? v : null })}
      />
    </Field>
  )
}

function Toggle({ ctx, k, label, def = false }: { ctx: Ctx; k: string; label: string; def?: boolean }) {
  const v = ctx.shop[k] === undefined || ctx.shop[k] === null ? def : Boolean(ctx.shop[k])
  return (
    <Space>
      <Switch checked={v} onChange={(x) => ctx.set({ [k]: x })} aria-label={label} />
      {/* Caption toggles for mouse users only: aria-hidden span, not
          a second button — a screen reader gets ONE control (the
          switch, with its label and state), not a stateless twin. */}
      <span aria-hidden="true" onClick={() => ctx.set({ [k]: !v })} style={{ cursor: 'pointer' }}>
        <Typography.Text>{label}</Typography.Text>
      </span>
    </Space>
  )
}

function Text({ ctx, k, label, area, ltr, placeholder, maxLength }: { ctx: Ctx; k: string; label: string; area?: boolean; ltr?: boolean; placeholder?: string; maxLength?: number }) {
  const v = String(ctx.shop[k] ?? '')
  return (
    <Field label={label}>
      {area ? (
        <Input.TextArea value={v} rows={3} dir={ltr ? 'ltr' : undefined} placeholder={placeholder} onChange={(e) => ctx.set({ [k]: e.target.value })} />
      ) : (
        <Input value={v} dir={ltr ? 'ltr' : undefined} placeholder={placeholder} maxLength={maxLength} onChange={(e) => ctx.set({ [k]: e.target.value })} />
      )}
    </Field>
  )
}

function renderPage(key: string, ctx: Ctx): ReactNode {
  switch (key) {
    case 'readiness':
      return <Readiness ctx={ctx} />
    case 'stats':
      return <Stats ctx={ctx} />
    case 'users':
      return <Users ctx={ctx} />
    case 'tickets':
      return <Tickets ctx={ctx} />
    case 'bcast':
      return <Broadcast ctx={ctx} />
    case 'sales':
      return <SalesMode ctx={ctx} />
    case 'plans':
      return <Plans ctx={ctx} />
    case 'panel':
      return <PanelPage ctx={ctx} />
    case 'pay':
      return <Pay ctx={ctx} />
    case 'wallet':
      return <Wallet ctx={ctx} />
    case 'discount':
      return <Discount ctx={ctx} />
    case 'join':
      return <Join ctx={ctx} />
    case 'admins':
      return <Admins ctx={ctx} />
    case 'education':
      return <Education ctx={ctx} />
    case 'features':
      return <Features ctx={ctx} />
    case 'tools':
      return <Tools ctx={ctx} />
    case 'texts':
      return <Texts ctx={ctx} />
    case 'appearance&sub=keyboard':
      return <LayoutPage ctx={ctx} kind="menu" />
    case 'appearance&sub=menu':
      return <CustomMenu ctx={ctx} />
    case 'appearance&sub=account':
      return <LayoutPage ctx={ctx} kind="profile" />
    case 'appearance&sub=colors':
      return <Colors ctx={ctx} />
    case 'appearance&sub=look':
      return <Look ctx={ctx} />
    case 'appearance&sub=misc':
      return <Misc ctx={ctx} />
    case 'appearance&sub=trust':
      return <Trust ctx={ctx} />
    case 'appearance&sub=banners':
      return <Banners ctx={ctx} />
    default:
      if (key.startsWith('pay&sub=')) return <GatewayPage ctx={ctx} id={key.slice('pay&sub='.length)} />
      return <Readiness ctx={ctx} />
  }
}

function Readiness({ ctx }: { ctx: Ctx }) {
  const nav = useNavigate()
  const { d, L, fa } = ctx
  const bot = d.bot ?? {}
  const plans = (bot.plans ?? []).filter((p: any) => p.enabled && p.price > 0)
  const cardOK = Boolean(bot.config?.card_number)
  const gwOK = d.gateways.some((g) => g.enabled && g.configured)
  const joinChannels = (ctx.shop.join_channels ?? []) as any[]
  const checks: Array<[boolean | null, string, string]> = [
    [Boolean(bot.has_token && bot.enabled), L('Bot token saved & bot on', 'توکن ربات ثبت و ربات روشن است'), '/sales?tab=sales'],
    [Boolean(bot.webhook_connected), L('Webhook connected', 'Webhook وصل است'), '/settings?tab=bot'],
    [Boolean(bot.manager_connected), L('Telegram manager connected', 'مدیر تلگرام وصل است'), '/settings?tab=bot'],
    [plans.length > 0, L('At least one priced enabled plan', 'دست‌کم یک پلن فعال قیمت‌دار'), '/sales?tab=plans'],
    [cardOK || gwOK, L('A payment method is ready (card or gateway)', 'یک روش پرداخت آماده است (کارت یا درگاه)'), '/sales?tab=pay'],
    [!ctx.shop.pause_dns && !ctx.shop.pause_panel, L('Sales are not paused', 'فروش متوقف نیست'), '/sales?tab=sales'],
    [Boolean(d.public_origin?.startsWith('https://')), L('HTTPS domain for mini-app / online payment', 'دامنهٔ HTTPS برای مینی‌اپ و پرداخت آنلاین'), '/settings?tab=advanced'],
    // No (enabled) channel is "not set", not a green Ready: every()
    // on an empty list is vacuously true.
    [!joinChannels.some((c) => c.enabled)
      ? null
      : joinChannels.every((c) => !c.enabled || String(c.chat ?? '').trim() !== ''),
     L('Forced-join channels configured (optional)', 'کانال‌های جوین اجباری (اختیاری)'), '/sales?tab=join'],
  ]
  return (
    <Card>
      <Space orientation="vertical" size={10} style={{ width: '100%' }}>
        {checks.map(([ok, label, href], i) => (
          <div key={i} style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
            <Tag color={ok === null ? 'default' : ok ? 'green' : 'red'}>{ok === null ? L('Not set', 'تنظیم نشده') : ok ? L('Ready', 'آماده') : L('Not ready', 'آماده نیست')}</Tag>
            <span style={{ flex: 1 }}>{label}</span>
            <Button size="small" type="link" aria-label={`${fa ? 'تنظیم' : 'Set up'}: ${label}`} onClick={() => nav(href)}>
              {fa ? 'تنظیم' : 'Set up'}
            </Button>
          </div>
        ))}
        <Descriptions size="small" column={{ xs: 1, sm: 3 }}>
          <Descriptions.Item label={L('Pending orders', 'سفارش در انتظار')}>{fmt(ctx.fa, d.summary.pending)}</Descriptions.Item>
          <Descriptions.Item label={L('Bot users', 'کاربران ربات')}>{fmt(ctx.fa, d.summary.users)}</Descriptions.Item>
          <Descriptions.Item label={L('Open tickets', 'تیکت باز')}>{fmt(ctx.fa, d.summary.open_tickets)}</Descriptions.Item>
        </Descriptions>
      </Space>
    </Card>
  )
}

function Stats({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  const { message } = App.useApp()
  const [range, setRange] = useState('all')
  const [csvBusy, setCsvBusy] = useState(false)
  const s = d.stats[range] ?? {}
  const ranges: Array<[string, string]> = [
    ['all', L('All', 'کل')],
    ['hour', L('Last hour', 'ساعت اخیر')],
    ['today', L('Today', 'امروز')],
    ['yesterday', L('Yesterday', 'دیروز')],
    ['month', L('This month', 'ماه جاری')],
    ['prev_month', L('Prev month', 'ماه قبل')],
  ]
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <Card>
        <Space wrap style={{ marginBottom: 14 }}>
          {ranges.map(([k, label]) => (
            <Button key={k} type={range === k ? 'primary' : 'default'} aria-pressed={range === k} onClick={() => setRange(k)}>
              {label}
            </Button>
          ))}
          <Button loading={ctx.busy} disabled={ctx.busy} onClick={() => ctx.doAct('report_now')}>{L('Send daily report now', 'ارسال گزارش روزانه')}</Button>
          <Button
            loading={csvBusy}
            disabled={csvBusy}
            onClick={async () => {
              if (csvBusy) return
              setCsvBusy(true)
              try {
                const res = await fetch(api('/api/sales-panel/export.csv'), {
                  headers: { Authorization: `Bearer ${getToken()}` },
                })
                throwIf401(res)
                if (!res.ok) {
                  const body = await res.json().catch(() => null)
                  throw new Error(friendlyApiError(body?.error ?? res.statusText, res.status))
                }
                downloadBlob(await res.blob(), 'rmd-sales-orders.csv')
              } catch (e) {
                void message.error(errText(e, L('CSV download failed', 'دانلود CSV انجام نشد')))
              } finally {
                setCsvBusy(false)
              }
            }}
          >
            CSV
          </Button>
        </Space>
        <Row gutter={[16, 16]}>
          {[
            [L('Users', 'کاربران'), s.users],
            [L('Buyers', 'خریداران'), s.buyers],
            [L('Trials', 'تست‌ها'), s.trials],
            [L('Sales', 'فروش'), s.sales],
            [L('Revenue (Toman)', 'درآمد (تومان)'), fmt(ctx.fa, s.revenue)],
            [L('Renewals', 'تمدیدها'), s.renewals],
            [L('Conversion %', 'نرخ تبدیل ٪'), Number(s.conversion_percent ?? 0).toFixed(1)],
            [L('Avg purchase', 'میانگین خرید'), fmt(ctx.fa, s.avg_purchase)],
            [L('Month forecast', 'پیش‌بینی ماه'), fmt(ctx.fa, s.forecast_month)],
          ].map(([label, v]) => (
            <Col key={String(label)} xs={12} md={8} xl={6}>
              <Statistic title={label} value={v as any} />
            </Col>
          ))}
        </Row>
      </Card>
      <OrdersTable ctx={ctx} />
    </Space>
  )
}

function OrdersTable({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  const [receipt, setReceipt] = useState<{ url: string; text: string } | null>(null)
  const [receiptBusy, setReceiptBusy] = useState('')
  const openReceipt = async (o: any) => {
    if (!o.receipt_file_id) {
      setReceipt({ url: '', text: o.receipt_text || '' })
      return
    }
    setReceiptBusy(o.id)
    try {
      const res = await fetch(api(`/api/sales-panel/receipt?order=${encodeURIComponent(o.id)}`), {
        headers: { Authorization: `Bearer ${getToken()}` },
      })
      if (!res.ok) {
        let msg = ''
        try { msg = (await res.json())?.error ?? '' } catch { /* keep empty */ }
        throw new Error(msg || friendlyApiError('', res.status))
      }
      const blob = await res.blob()
      setReceipt({ url: URL.createObjectURL(blob), text: o.receipt_text || '' })
    } catch (e: any) {
      setReceipt({ url: '', text: e?.message || L('Receipt could not be loaded.', 'رسید بارگذاری نشد.') })
    } finally {
      setReceiptBusy('')
    }
  }
  return (
    <Card title={L('Orders', 'سفارش‌ها')}>
      <Table
        size="small"
        rowKey="id"
        dataSource={d.orders}
        pagination={{ pageSize: 15 }}
        scroll={{ x: 'max-content' }}
        columns={[
          { title: L('Code', 'کد'), dataIndex: 'id', render: (v: string) => <code dir="ltr">{v.slice(0, 8)}</code> },
          { title: L('Buyer', 'خریدار'), render: (_: any, o: any) => o.username || o.telegram_user_id },
          { title: L('Kind', 'نوع'), dataIndex: 'kind', render: (v: string) => statusLabel(ctx.fa, v) },
          { title: L('Price', 'مبلغ'), dataIndex: 'price', render: (v: number) => fmt(ctx.fa, v) },
          { title: L('Method', 'روش'), render: (_: any, o: any) => statusLabel(ctx.fa, o.gateway_id || o.pay_method) },
          {
            title: L('Status', 'وضعیت'),
            dataIndex: 'status',
            render: (v: string) => <Tag color={v === 'approved' ? 'green' : v === 'rejected' ? 'red' : 'orange'}>{statusLabel(ctx.fa, v)}</Tag>,
          },
          { title: L('Date', 'تاریخ'), dataIndex: 'created_at', render: (v: number) => date(ctx.fa, v) },
          {
            title: L('Receipt', 'رسید'),
            render: (_: any, o: any) =>
              o.receipt_file_id || o.receipt_text ? (
                <Button size="small" loading={receiptBusy === o.id} onClick={() => openReceipt(o)}>
                  {o.receipt_file_id ? L('🧾 View receipt photo', '🧾 مشاهده عکس رسید') : L('🧾 View receipt', '🧾 مشاهده رسید')}
                </Button>
              ) : (
                <Typography.Text type="secondary">{L('No receipt', 'بدون رسید')}</Typography.Text>
              ),
          },
          {
            title: '',
            render: (_: any, o: any) => (
              <Space wrap>
                {o.callback_attempts ? (
                  <Space wrap>
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      {fmt(ctx.fa, o.callback_attempts)} {L('callback attempts', 'تلاش کال‌بک')}
                    </Typography.Text>
                    <Button size="small" loading={ctx.busy} disabled={ctx.busy} aria-label={`${L('Reset callback attempts for order', 'بازنشانی تلاش کال‌بک سفارش')} ${String(o.id).slice(0, 8)}`} onClick={() => ctx.doAct('callback_reset', { id: o.id })}>
                      {L('Reset callback attempts', 'بازنشانی تلاش کال‌بک')}
                    </Button>
                  </Space>
                ) : null}
              {['pending', 'awaiting_payment', 'provisioning'].includes(o.status) ? (
                <Space wrap>
                  <Button size="small" type="primary" loading={ctx.busy} disabled={ctx.busy} aria-label={`${L('Approve order', 'تأیید سفارش')} ${String(o.id).slice(0, 8)}`} onClick={() => ctx.doAct('order_decide', { id: o.id, action: 'approve' })}>
                    {L('Approve', 'تأیید')}
                  </Button>
                  {/* A provisioning order may already have created/
                      extended the subscription; the backend refuses
                      to reject it, so no dead Reject button. */}
                  {o.status === 'provisioning' ? (
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      {L('Being provisioned — cannot be rejected; approve to finish', 'در حال ساخت — رد ممکن نیست؛ برای تکمیل تأیید کنید')}
                    </Typography.Text>
                  ) : (
                  <Popconfirm
                    title={L('Reject this order?', 'این سفارش رد شود؟')}
                    okText={L('Reject', 'رد')}
                    okButtonProps={{ danger: true, loading: ctx.busy, disabled: ctx.busy }}
                    cancelText={L('Cancel', 'انصراف')}
                    onConfirm={() => ctx.doAct('order_decide', { id: o.id, action: 'reject', reason: 'other' })}
                  >
                    <Button size="small" danger loading={ctx.busy} disabled={ctx.busy} aria-label={`${L('Reject order', 'رد سفارش')} ${String(o.id).slice(0, 8)}`}>
                      {L('Reject', 'رد')}
                    </Button>
                  </Popconfirm>
                  )}
                </Space>
              ) : null}
              </Space>
            ),
          },
        ]}
      />
      {receipt ? (
        <div style={{ marginTop: 12 }}>
          <Space orientation="vertical" size={8}>
            {receipt.url ? (
              <img src={receipt.url} alt={L('Payment receipt', 'رسید پرداخت')} style={{ maxWidth: '100%', maxHeight: 520, borderRadius: 8 }} />
            ) : null}
            {receipt.text ? <Typography.Text style={{ whiteSpace: 'pre-wrap' }}>{receipt.text}</Typography.Text> : null}
            <Button size="small" onClick={() => { if (receipt.url) URL.revokeObjectURL(receipt.url); setReceipt(null) }}>
              {L('Close receipt', 'بستن رسید')}
            </Button>
          </Space>
        </div>
      ) : null}
    </Card>
  )
}

// Round 71 wallet_adjust idempotency: one key per confirmed
// adjust intent (user+delta), kept across a failed/lost attempt
// so a retry replays server-side instead of moving money twice
// (debits included); success clears it so the next deliberate
// adjust of the same amount is a new intent.
function useWalletAdjustKeys() {
  const keys = useRef<Map<string, string>>(new Map())
  const keyFor = (userId: number, delta: number) => {
    const fingerprint = `${userId}|${delta}`
    let key = keys.current.get(fingerprint)
    if (!key) {
      key = globalThis.crypto?.randomUUID?.() ??
        `adjust-${Date.now()}-${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`
      keys.current.set(fingerprint, key)
    }
    return key
  }
  const clear = (userId: number, delta: number) => {
    keys.current.delete(`${userId}|${delta}`)
  }
  return { keyFor, clear }
}

function Users({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  const adjustKeys = useWalletAdjustKeys()
  const [q, setQ] = useState('')
  const [filter, setFilter] = useState('all')
  const [bulk, setBulk] = useState({ mode: 'bot', amount: 0, days: 0 })
  // Mandatory idempotency_key: one key per confirmed bulk intent,
  // kept across a failed/lost attempt so a retry resumes the same
  // batch server-side instead of charging everyone again. Changing
  // mode/amount/days is a new intent and mints a new key; a run
  // with no failed renewals clears it so the next deliberate bulk
  // run charges again (round 80: failures keep the key).
  const bulkKey = useRef<{ fingerprint: string; key: string } | null>(null)
  const bulkIdempotencyKey = () => {
    const fingerprint = `${bulk.mode}|${bulk.amount}|${bulk.days}`
    if (bulkKey.current?.fingerprint !== fingerprint) {
      const key = globalThis.crypto?.randomUUID?.() ??
        `bulk-${Date.now()}-${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`
      bulkKey.current = { fingerprint, key }
    }
    return bulkKey.current.key
  }
  // Bulk audience as the backend applies it: every non-blocked
  // bot user (panel/smart modes skip users with no panel wallet).
  const bulkUsers = d.users.filter((u: any) => !u.blocked)
  const bulkSubs = bulkUsers.reduce((n: number, u: any) => n + Number(u.subs ?? 0), 0)
  const bulkModeLabel = bulk.mode === 'panel'
    ? L('Panel wallet', 'کیف پول پنل')
    : bulk.mode === 'smart'
      ? L('Smart (panel, else bot)', 'هوشمند (پنل، وگرنه ربات)')
      : L('Bot wallet', 'کیف پول ربات')
  const rows = d.users.filter((u: any) => {
    if (q && !String(u.id).includes(q) && !(u.username ?? '').toLowerCase().includes(q.toLowerCase())) return false
    if (filter === 'balance' && !(u.wallet_balance > 0)) return false
    if (filter === 'invited' && !(u.invited > 0)) return false
    if (filter === 'subs' && !(u.subs > 0)) return false
    if (filter === 'blocked' && !u.blocked) return false
    return true
  })
  const foundOrders = q
    ? d.orders.filter((o: any) => String(o.telegram_user_id) === q || (o.username ?? '').toLowerCase() === q.toLowerCase())
    : []
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <Card>
        <Space wrap>
          <Input.Search value={q} onChange={(e) => setQ(e.target.value)} onSearch={(v) => setQ(v)} onPressEnter={(e) => e.preventDefault()} aria-label={L('Search users by Telegram ID / username', 'جست‌وجوی کاربر با آیدی عددی / نام کاربری')} placeholder={L('Telegram ID / username', 'آیدی عددی / نام کاربری')} style={{ width: '100%', maxWidth: 260 }} />
          <Select
            aria-label={L('User filter', 'فیلتر کاربر')}
            value={filter}
            onChange={setFilter}
            style={{ width: '100%', maxWidth: 200 }}
            options={[
              { value: 'all', label: L('All', 'همه') },
              { value: 'balance', label: L('With balance', 'دارای موجودی') },
              { value: 'invited', label: L('With invitees', 'زیرمجموعه‌دار') },
              { value: 'subs', label: L('Active subscription', 'اشتراک فعال') },
              { value: 'blocked', label: L('Blocked', 'مسدود') },
            ]}
          />
        </Space>
        <Table
          size="small"
          rowKey="id"
          dataSource={rows}
          pagination={{ pageSize: 15 }}
          scroll={{ x: 'max-content' }}
          style={{ marginTop: 12 }}
          columns={[
            { title: 'ID', dataIndex: 'id', render: (v: number) => <code dir="ltr">{v}</code> },
            { title: L('Username', 'نام کاربری'), dataIndex: 'username', render: (v: string) => (v ? `@${v}` : '—') },
            { title: L('Wallet', 'کیف پول'), dataIndex: 'wallet_balance', render: (v: number) => fmt(ctx.fa, v) },
            { title: L('Subs', 'اشتراک'), dataIndex: 'subs' },
            { title: L('Orders', 'سفارش'), dataIndex: 'orders' },
            { title: L('Spent', 'مجموع خرج'), dataIndex: 'spent', render: (v: number) => fmt(ctx.fa, v) },
            { title: L('Invitees', 'زیرمجموعه'), dataIndex: 'invited' },
            {
              title: L('Status', 'وضعیت'),
              render: (_: any, u: any) => (u.blocked ? <Tag color="red">{L('Blocked', 'مسدود')}</Tag> : <Tag color="green">{L('Active', 'فعال')}</Tag>),
            },
            {
              title: '',
              render: (_: any, u: any) => (
                <Space wrap>
                  {[10000, -10000].map((delta) => (
                    <Popconfirm
                      key={delta}
                      title={L(
                        `${delta > 0 ? 'Credit' : 'Debit'} 10,000 Toman ${delta > 0 ? 'to' : 'from'} ${u.username ? '@' + u.username : u.id}?`,
                        `${delta > 0 ? 'شارژ' : 'کسر'} ۱۰٬۰۰۰ تومان ${delta > 0 ? 'به' : 'از'} کیف پول ${u.username ? '@' + u.username : u.id}؟`,
                      )}
                      okText={L('Yes, do it', 'بله، انجام بده')}
                      cancelText={L('Cancel', 'انصراف')}
                      okButtonProps={{ danger: delta < 0, loading: ctx.busy, disabled: ctx.busy }}
                      onConfirm={() => { if (!ctx.busy) ctx.doAct('wallet_adjust', { user_id: u.id, delta, idempotency_key: adjustKeys.keyFor(u.id, delta) }, () => adjustKeys.clear(u.id, delta)) }}
                    >
                      <Button size="small" loading={ctx.busy} disabled={ctx.busy} aria-label={`${delta > 0 ? L('Credit', 'شارژ') : L('Debit', 'کسر')} 10,000: ${u.username ? '@' + u.username : u.id}`}>
                        {delta > 0 ? '+10,000' : '−10,000'}
                      </Button>
                    </Popconfirm>
                  ))}
                  <Popconfirm
                    title={L(
                      `${u.blocked ? 'Unblock' : 'Block'} ${u.username ? '@' + u.username : u.id}?`,
                      `${u.blocked ? 'رفع مسدودی' : 'مسدود کردن'} ${u.username ? '@' + u.username : u.id}؟`,
                    )}
                    okText={L('Yes', 'بله')}
                    cancelText={L('Cancel', 'انصراف')}
                    okButtonProps={{ danger: !u.blocked, loading: ctx.busy, disabled: ctx.busy }}
                    onConfirm={() => { if (!ctx.busy) ctx.doAct('user_block', { user_id: u.id, blocked: !u.blocked }) }}
                  >
                    <Button size="small" danger={!u.blocked} loading={ctx.busy} disabled={ctx.busy} aria-label={`${u.blocked ? L('Unblock', 'رفع مسدودی') : L('Block', 'مسدود')}: ${u.username ? '@' + u.username : u.id}`}>
                      {u.blocked ? L('Unblock', 'رفع مسدودی') : L('Block', 'مسدود')}
                    </Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
        {foundOrders.length > 0 && (
          <Typography.Text type="secondary">
            {L('Orders of this user', 'سفارش‌های این کاربر')}: {foundOrders.map((o: any) => `${o.id.slice(0, 8)} (${statusLabel(ctx.fa, o.status)})`).join('، ')}
          </Typography.Text>
        )}
      </Card>
      <Card title={L('Bulk actions', 'عملیات همگانی')}>
        <Space wrap align="end">
          <Field label={L('Charge mode', 'حالت شارژ')}>
            <Select
              value={bulk.mode}
              onChange={(v) => setBulk({ ...bulk, mode: v })}
              style={{ width: 220 }}
              options={[
                { value: 'bot', label: L('Bot wallet', 'کیف پول ربات') },
                { value: 'panel', label: L('Panel wallet', 'کیف پول پنل') },
                { value: 'smart', label: L('Smart (panel, else bot)', 'هوشمند (پنل، وگرنه ربات)') },
              ]}
            />
          </Field>
          <Field label={L('Amount per user (Toman)', 'مبلغ هر کاربر (تومان)')}>
            <InputNumber {...localeNumberParserProps} value={bulk.amount} min={0} step={1} precision={0} onChange={(v) => setBulk({ ...bulk, amount: v ?? 0 })} />
          </Field>
          <Field label={L('Extend subscriptions (days)', 'تمدید اشتراک‌ها (روز)')}>
            <InputNumber {...localeNumberParserProps} value={bulk.days} min={0} step={1} precision={0} onChange={(v) => setBulk({ ...bulk, days: v ?? 0 })} />
          </Field>
          <Popconfirm
            title={L(
              `Apply to all bot users (${bulkUsers.length} non-blocked, mode: ${bulkModeLabel})? Charge ${bulk.amount} Toman each — ${bulk.amount * bulkUsers.length} Toman in total — and extend ${bulkSubs} subscriptions by ${bulk.days} days each.`,
              `روی همهٔ کاربران ربات اعمال شود؟ مخاطب: ${fmt(ctx.fa, bulkUsers.length)} کاربر غیرمسدود، حالت: ${bulkModeLabel}. شارژ هر کاربر ${fmt(ctx.fa, bulk.amount)} تومان — مجموع ${fmt(ctx.fa, bulk.amount * bulkUsers.length)} تومان — و تمدید ${fmt(ctx.fa, bulkSubs)} اشتراک، هرکدام ${fmt(ctx.fa, bulk.days)} روز.${bulk.mode === 'bot' ? '' : ' در حالت پنل/هوشمند فقط کاربر دارای کیف پول پنل شارژ می‌شود، پس مجموع واقعی کمتر است.'}`,
            )}
            okText={L('Apply', 'اعمال')}
            cancelText={L('Cancel', 'انصراف')}
            okButtonProps={{ loading: ctx.busy, disabled: ctx.busy || (bulk.amount <= 0 && bulk.days <= 0) }}
            onConfirm={() => {
              if (ctx.busy || (bulk.amount <= 0 && bulk.days <= 0)) return
              ctx.doAct(
                'bulk_users',
                { ...bulk, confirm: true, idempotency_key: bulkIdempotencyKey() },
                // Round 80/86: keep the key while renewals or
                // charges failed, so running again resumes the
                // same batch and retries only the failed ones
                // instead of charging/extending everyone again.
                (r) => { if (Number(r.result?.failed ?? 0) === 0) bulkKey.current = null },
              )
            }}
          >
            <Button type="primary" loading={ctx.busy} disabled={ctx.busy || (bulk.amount <= 0 && bulk.days <= 0)}>
              {L('Apply bulk', 'اعمال همگانی')}
            </Button>
          </Popconfirm>
        </Space>
      </Card>
    </Space>
  )
}

function Tickets({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  const [status, setStatus] = useState('all')
  const [reply, setReply] = useState<Record<number, string>>({})
  const depts: string[] = ctx.shop.ticket_departments ?? []
  const rows = d.tickets.filter((t: any) => status === 'all' || t.status === status)
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <Card title={L('Ticket departments', 'دپارتمان‌های تیکت')}>
        <Space orientation="vertical" size={10} style={{ width: '100%' }}>
          <Select
            aria-label={L('Ticket departments', 'دپارتمان‌های تیکت')}
            mode="tags"
            value={depts}
            onChange={(v) => ctx.set({ ticket_departments: v })}
            placeholder={L('Type a department and press Enter', 'نام دپارتمان را بنویسید و Enter بزنید')}
            style={{ width: '100%', maxWidth: 560 }}
          />
          <SaveBar ctx={ctx} />
        </Space>
      </Card>
      <Card>
        <Select
          aria-label={L('Ticket status filter', 'فیلتر وضعیت تیکت')}
          value={status}
          onChange={setStatus}
          style={{ width: 200, marginBottom: 12 }}
          options={[
            { value: 'all', label: L('All', 'همه') },
            { value: 'open', label: L('Open', 'باز') },
            { value: 'answered', label: L('Answered', 'پاسخ‌داده‌شده') },
            { value: 'closed', label: L('Closed', 'بسته') },
          ]}
        />
        {rows.length === 0 ? (
          <Empty description={L('No tickets', 'تیکتی نیست')} />
        ) : (
          <Space orientation="vertical" size={14} style={{ width: '100%' }}>
            {rows.map((t: any) => (
              <Card key={t.id} size="small" title={`#${t.id} · ${t.username ? '@' + t.username : t.telegram_user_id}${t.department ? ' · ' + t.department : ''}`} extra={<Tag>{statusLabel(ctx.fa, t.status)}</Tag>}>
                <Space orientation="vertical" size={6} style={{ width: '100%' }}>
                  {(t.messages ?? []).map((m: any, i: number) => (
                    <div key={i}>
                      <Tag color={m.from === 'admin' ? 'blue' : 'default'}>{m.from === 'admin' ? L('Admin', 'ادمین') : L('Buyer', 'خریدار')}</Tag>
                      <span style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{m.text}</span>
                    </div>
                  ))}
                  {t.status !== 'closed' && (
                    <Space.Compact style={{ width: '100%' }}>
                      <Input
                        value={reply[t.id] ?? ''}
                        onChange={(e) => setReply({ ...reply, [t.id]: e.target.value })}
                        placeholder={L('Reply…', 'پاسخ…')}
                        onPressEnter={() => {
                          const text = (reply[t.id] ?? '').trim()
                          if (text && !ctx.busy)
                            ctx.doAct('ticket_reply', { id: t.id, text }, () => setReply((r) => ({ ...r, [t.id]: '' })))
                        }}
                      />
                      <Button
                        type="primary"
                        loading={ctx.busy}
                        disabled={ctx.busy || !(reply[t.id] ?? '').trim()}
                        onClick={() => {
                          const text = (reply[t.id] ?? '').trim()
                          if (text) ctx.doAct('ticket_reply', { id: t.id, text }, () => setReply((r) => ({ ...r, [t.id]: '' })))
                        }}
                      >
                        {L('Send', 'ارسال')}
                      </Button>
                      <Popconfirm
                        title={L(
                          `Close ticket #${t.id} (${t.username ? '@' + t.username : t.telegram_user_id})?`,
                          `تیکت #${t.id} (${t.username ? '@' + t.username : t.telegram_user_id}) بسته شود؟`,
                        )}
                        okText={L('Close ticket', 'بستن تیکت')}
                        cancelText={L('Cancel', 'انصراف')}
                        okButtonProps={{ danger: true, loading: ctx.busy, disabled: ctx.busy }}
                        onConfirm={() => { if (!ctx.busy) ctx.doAct('ticket_close', { id: t.id }) }}
                      >
                        <Button danger loading={ctx.busy} disabled={ctx.busy}>
                          {L('Close', 'بستن')}
                        </Button>
                      </Popconfirm>
                    </Space.Compact>
                  )}
                </Space>
              </Card>
            ))}
          </Space>
        )}
      </Card>
    </Space>
  )
}

function Broadcast({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  const [audience, setAudience] = useState('all')
  const [text, setText] = useState('')
  const [delay, setDelay] = useState(1)
  const scheduled: any[] = ctx.shop.scheduled_broadcasts ?? []
  const audienceOptions = [
    { value: 'all', label: L('All bot users', 'همهٔ کاربران ربات') },
    { value: 'buyers', label: L('Subscription buyers', 'خریداران اشتراک') },
    { value: 'resellers', label: L('Resellers', 'نماینده‌ها') },
  ]
  const audienceLabel = audienceOptions.find((o) => o.value === audience)?.label ?? audience
  // Recipient count for the chosen audience, from the same panel
  // data the backend resolves it from (all = rules-accepted,
  // non-blocked; buyers = non-blocked with a subscription;
  // resellers = enabled resellers, an upper bound — only those
  // with a Telegram id actually receive it).
  const recipientCount = audience === 'buyers'
    ? d.users.filter((u: any) => !u.blocked && Number(u.subs ?? 0) > 0).length
    : audience === 'resellers'
      ? (d.resellers ?? []).filter((r: any) => r.enabled).length
      : Number(d.summary.broadcast_recipients ?? 0)
  const audienceLine = audience === 'resellers'
    ? L(
        `Audience: ${audienceLabel} — up to ${recipientCount} recipients (only those with a Telegram id receive it).`,
        `مخاطب: ${audienceLabel} — حداکثر ${fmt(ctx.fa, recipientCount)} گیرنده (فقط نماینده‌های دارای آیدی تلگرام می‌گیرند).`,
      )
    : L(
        `Audience: ${audienceLabel} — ${recipientCount} recipients.`,
        `مخاطب: ${audienceLabel} — ${fmt(ctx.fa, recipientCount)} گیرنده.`,
      )
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <Card>
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <Typography.Text type="secondary">
            {L('Recipients now', 'گیرندگان فعلی')}: {fmt(ctx.fa, recipientCount)} · {audienceLabel}
          </Typography.Text>
          <Select
            value={audience}
            onChange={setAudience}
            style={{ width: '100%', maxWidth: 280 }}
            aria-label={L('Broadcast audience', 'مخاطب پیام همگانی')}
            options={audienceOptions}
          />
          <Input.TextArea value={text} onChange={(e) => setText(e.target.value)} rows={5} placeholder={L('Message…', 'متن پیام…')} />
          <Space wrap align="end">
            <Popconfirm
              title={L(`Send now? ${audienceLine}`, `همین حالا ارسال شود؟ ${audienceLine}`)}
              okText={L('Send', 'ارسال')}
              cancelText={L('Cancel', 'انصراف')}
              onConfirm={() => { if (!ctx.busy) ctx.doAct('broadcast_send', { audience, text }, (r) => { if (Number(r.result?.queued ?? r.result?.sent ?? 0) > 0 && Number(r.result?.dropped ?? 0) === 0) setText('') }) }}
            >
              <Button type="primary" disabled={!text.trim()} loading={ctx.busy}>
                {L('Send now', 'ارسال الان')}
              </Button>
            </Popconfirm>
            <Field label={L('Delay (hours)', 'تأخیر (ساعت)')}>
              <InputNumber {...localeNumberParserProps} value={delay} min={0} max={1440} step={1} precision={0} onChange={(v) => setDelay(v ?? 0)} />
            </Field>
            <Popconfirm
              title={delay <= 0
                ? L(`Delay is zero: this sends immediately, not later. ${audienceLine} Send now?`,
                    `تأخیر صفر است؛ پیام همین حالا ارسال می‌شود، نه بعداً. ${audienceLine} ارسال شود؟`)
                : L(`Schedule for ${delay} hour(s) from now? ${audienceLine}`,
                    `برای ${fmt(ctx.fa, delay)} ساعت دیگر زمان‌بندی شود؟ ${audienceLine}`)}
              okText={delay <= 0 ? L('Send now', 'ارسال الان') : L('Schedule', 'زمان‌بندی')}
              cancelText={L('Cancel', 'انصراف')}
              okButtonProps={{ loading: ctx.busy, disabled: ctx.busy || !text.trim() }}
              onConfirm={() => { if (!ctx.busy && text.trim()) ctx.doAct('broadcast_schedule', { audience, text, delay_hours: delay }, () => setText('')) }}
            >
              <Button disabled={!text.trim() || ctx.busy} loading={ctx.busy}>
                {L('Schedule', 'زمان‌بندی')}
              </Button>
            </Popconfirm>
          </Space>
        </Space>
      </Card>
      <Card title={L('Scheduled', 'زمان‌بندی‌شده‌ها')}>
        {scheduled.length === 0 ? (
          <Empty description={L('Nothing scheduled', 'چیزی زمان‌بندی نشده است')} />
        ) : (
          <Space orientation="vertical" size={8} style={{ width: '100%' }}>
            {scheduled.map((s: any) => (
              <div key={s.id} style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                <span style={{ flex: 1, overflowWrap: 'anywhere' }}>{s.text}</span>
                <Tag>{audienceOptions.find((o) => o.value === s.audience)?.label ?? s.audience}</Tag>
                {/* Round 78: sent/pending counts always visible —
                    a partially-queued item (sent_count > 0, still
                    pending) must not look untouched. */}
                <span>
                  {s.sent_at ? `${L('Sent', 'ارسال شد')} · ${date(ctx.fa, s.sent_at)}` : date(ctx.fa, s.send_at)}
                  {` · ${L('sent', 'ارسال‌شده')} ${fmt(ctx.fa, Number(s.sent_count ?? 0))}`}
                  {` · ${L('pending', 'در انتظار')} ${fmt(ctx.fa, Number(s.pending_ids?.length ?? s.dropped_count ?? 0))}`}
                </span>
                {!s.sent_at && (
                  <Button size="small" danger loading={ctx.busy} disabled={ctx.busy} onClick={() => ctx.doAct('broadcast_cancel', { id: s.id })}>
                    {L('Cancel', 'لغو')}
                  </Button>
                )}
              </div>
            ))}
          </Space>
        )}
      </Card>
    </Space>
  )
}

// Local PAYG edits seeded from the panel; after a save the fresh
// server values replace the local snapshot (never a stale one).
function usePayg(ctx: Ctx) {
  const { message } = App.useApp()
  // Draft state is page-level (see BotWebPanel): this hook is just
  // the save orchestration over it, so a tab switch mid-edit keeps
  // every product/PAYG change instead of reseeding from the server.
  const p = ctx.paygDraft ?? ctx.d.payg ?? {}
  const setPayg = ctx.setPaygDraft
  // One save for the whole card: shop fields first, then PAYG
  // fields. The two calls are reported as what they are — shop
  // saved + panel settings rejected is a partial save with the
  // reason, never a green "Saved" followed by a stray error.
  // Returns true only when both halves landed.
  const saveAll = async (paygOverride?: any): Promise<boolean> => {
    const payload = paygOverride ?? p
    try {
      await ctx.actAsync('save_shop', ctx.shop, true)
    } catch (e) {
      void message.error(
        ctx.L(
          `Nothing was saved: ${errText(e, 'shop settings were rejected')}`,
          `چیزی ذخیره نشد: ${errText(e, 'تنظیمات فروشگاه رد شد')}`,
        ),
      )
      return false
    }
    try {
      const r = await ctx.actAsync('save_payg', payload, true)
      ctx.clearPaygDraft(r.panel?.payg ?? payload)
      void message.success(ctx.L('Saved', 'ذخیره شد'))
      return true
    } catch (e) {
      void message.warning(
        ctx.L(
          `Shop settings were saved, but the panel settings/products were NOT saved: ${errText(e, 'rejected by the server')}. Your edits are still here — fix and save again.`,
          `تنظیمات فروشگاه ذخیره شد، ولی تنظیمات/محصول‌های پنل ذخیره نشد: ${errText(e, 'سرور رد کرد')}. ویرایش‌ها همین‌جا مانده‌اند؛ اصلاح کنید و دوباره ذخیره کنید.`,
        ),
      )
      return false
    }
  }
  return { p, setPayg, saveAll }
}

function SalesMode({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  const { p, setPayg, saveAll } = usePayg(ctx)
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <SalesBotSection part="connection" />
      <Card title={L('Sell mode & pauses', 'حالت فروش و توقف‌ها')}>
        <Space orientation="vertical" size={14} style={{ width: '100%' }}>
          {ctx.paygDirty && (
            <Alert type="warning" showIcon
              title={L('Unsaved panel/product changes — kept if you switch tabs; press “Save all” to apply them.', 'تغییرات پنل/محصول ذخیره نشده‌اند — با جابه‌جایی تب هم نگه داشته می‌شوند؛ برای اعمال «ذخیره همه» را بزنید.')} />
          )}
          {grid(
            <>
              <Field label={L('Sell mode', 'حالت فروش')}>
                <Select
                  value={p.sell_mode ?? 'both'}
                  onChange={(v) => setPayg({ ...p, sell_mode: v })}
                  style={{ width: '100%' }}
                  options={[
                    { value: 'both', label: L('Both (subscription + panel)', 'هر دو (اشتراک + پنل)') },
                    { value: 'dns', label: L('Subscription only', 'فقط اشتراک') },
                    { value: 'panel', label: L('Panel only', 'فقط پنل') },
                  ]}
                />
              </Field>
              <Num ctx={ctx} k="panel_trial_days" label={L('Free panel trial duration (days, 0 = disabled)', 'مدت تست رایگان پنل (روز، ۰ = غیرفعال)')} min={0} max={36500} />
              <Num ctx={ctx} k="panel_trial_max_users" label={L('Free panel trial user cap (users)', 'سقف کاربر تست رایگان پنل (کاربر)')} min={1} />
              <Field label={L('Pending order cap per buyer (0 = unlimited)', 'سقف سفارش در انتظار هر خریدار (۰ = نامحدود)')}>
                <InputNumber {...localeNumberParserProps}
                  value={ctx.shop.pending_limit === null ? null : (ctx.shop.pending_limit ?? 3)}
                  min={0}
                  step={1}
                  precision={0}
                  status={ctx.shop.pending_limit === null ? 'error' : undefined}
                  style={{ width: '100%' }}
                  onChange={(v) => ctx.set({ pending_limit: typeof v === 'number' ? v : null })}
                />
              </Field>
              <Field label={L('Expiry reminder days', 'روزهای یادآوری انقضا')}>
                <Select
                  mode="tags"
                  value={(ctx.shop.reminder_days ?? [7, 3, 1]).map(String)}
                  onChange={(v) => ctx.set({ reminder_days: v.map(Number).filter((n: number) => n > 0) })}
                  style={{ width: '100%' }}
                />
              </Field>
              <Text ctx={ctx} k="miniapp_button_text" label={L('Mini-app button text', 'متن دکمهٔ مینی‌اپ')} />
            </>,
          )}
          <Space wrap size={20}>
            <Toggle ctx={ctx} k="pause_dns" label={L('Pause subscription sales', 'توقف فروش اشتراک')} />
            <Toggle ctx={ctx} k="pause_panel" label={L('Pause panel sales', 'توقف فروش پنل')} />
            <Toggle ctx={ctx} k="daily_report" label={L('Daily report', 'گزارش روزانه')} def />
            <Toggle ctx={ctx} k="miniapp_enabled" label={L('Mini-app enabled', 'مینی‌اپ فعال')} def />
          </Space>
          <Typography.Text type="secondary">
            {L('Mini-app URL', 'آدرس مینی‌اپ')}: <code dir="ltr">{d.miniapp_url || '—'}</code>
          </Typography.Text>
          <div>
            <Button type="primary" loading={ctx.busy} disabled={ctx.busy || ctx.shop.pending_limit === null} onClick={() => void saveAll()}>
              {L('Save all', 'ذخیره همه')}
            </Button>
          </div>
        </Space>
      </Card>
    </Space>
  )
}

function Plans({ ctx }: { ctx: Ctx }) {
  const { L } = ctx
  const [percent, setPercent] = useState(0)
  const [enabledOnly, setEnabledOnly] = useState(true)
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <SalesBotSection part="plans" />
      <Card title={L('Bulk price change', 'تغییر گروهی قیمت')}>
        <Space wrap align="end">
          <Field label={L('Percent (+/-)', 'درصد (مثبت/منفی)')}>
            <InputNumber {...localeNumberParserProps} value={percent} min={-90} max={500} step={1} precision={0} onChange={(v) => setPercent(v ?? 0)} />
          </Field>
          <Space>
            <Switch checked={enabledOnly} onChange={setEnabledOnly} aria-label={L('Enabled plans only', 'فقط پلن‌های فعال')} />
            <span>{L('Enabled plans only', 'فقط پلن‌های فعال')}</span>
          </Space>
          <Popconfirm
            title={L(`Apply ${percent}% to plan prices?`, `تغییر ${percent}٪ روی قیمت پلن‌ها اعمال شود؟`)}
            okText={L('Apply', 'اعمال')}
            cancelText={L('Cancel', 'انصراف')}
            okButtonProps={{ loading: ctx.busy, disabled: ctx.busy || percent === 0 }}
            onConfirm={() => { if (percent !== 0) ctx.doAct('bulk_price', { percent, enabled_only: enabledOnly }) }}
          >
            <Button type="primary" loading={ctx.busy} disabled={ctx.busy || percent === 0}>{L('Apply', 'اعمال')}</Button>
          </Popconfirm>
        </Space>
      </Card>
    </Space>
  )
}

function PanelPage({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  const { p, setPayg, saveAll } = usePayg(ctx)
  const setP = (patch: any) => setPayg({ ...p, ...patch })
  const active = (d.resellers ?? []).filter((r: any) => r.enabled).length
  const totalPanels = (d.resellers ?? []).length
  const cap = Number(p.panel_sales_cap ?? 0)
  const trialDays = ctx.shop.panel_trial_days === null || ctx.shop.panel_trial_days === undefined ? 1 : Number(ctx.shop.panel_trial_days)
  const trialUsers = Number(ctx.shop.panel_trial_max_users ?? 5) || 5
  const num = (k: string, label: string) => (
    <Field label={label}>
      <InputNumber
        value={p[k] === null || p[k] === undefined ? null : Number(p[k])}
        min={0}
        step={1}
        precision={0}
        status={p[k] === null || (typeof p[k] === 'number' && !Number.isInteger(p[k])) ? 'error' : undefined}
        aria-invalid={p[k] === null || (typeof p[k] === 'number' && !Number.isInteger(p[k])) || undefined}
        style={{ width: '100%' }}
        {...localeNumberProps(ctx.fa)}
        onChange={(v) => setP({ [k]: typeof v === 'number' ? v : null })}
      />
    </Field>
  )
  const numericKeys = ['panel_sales_cap', 'panel_min_balance', 'display_dns_price', 'fixed_hourly', 'user_hourly', 'min_charge']
  const numericError = numericKeys.some((k) => p[k] === null || p[k] === undefined)
    ? L('Fill every numeric field; clearing a field does not make it unlimited or zero.', 'همهٔ فیلدهای عددی را وارد کنید؛ خالی‌کردن فیلد آن را نامحدود یا صفر نمی‌کند.')
    : numericKeys.some((k) => typeof p[k] !== 'number' || !Number.isInteger(p[k]) || p[k] < 0)
      ? L('Amounts and the panel sales cap must be non-negative integers; decimal amounts are not accepted.', 'مبلغ‌ها و سقف فروش پنل باید عدد صحیح نامنفی باشند؛ مبلغ اعشاری پذیرفته نمی‌شود.')
      : ''
  // Admin-defined panel products, in the backend's exact shape
  // (name, no per-product hourly price, PAYG has no traffic cap or
  // fixed price). Server rows are normalized on the way in:
  // omitempty fields (traffic_cap_gb: 0) arrive absent and must
  // read back as unlimited, not undefined/NaN.
  const products: PanelProduct[] = normalizePanelProducts(p.panel_products)
  const prices = {
    fixed_hourly: p.fixed_hourly ?? null,
    user_hourly: p.user_hourly ?? null,
    panel_min_balance: p.panel_min_balance ?? null,
    min_charge: p.min_charge ?? null,
  }
  const [newProductMode, setNewProductMode] = useState<PanelBillingMode | null>(null)
  const [addingProduct, setAddingProduct] = useState(false)
  // Product edits are a draft until "Save all" (kept across tab
  // switches at page level). Dirtiness is DERIVED from draft vs
  // saved catalogue, so returning to this tab still warns instead
  // of presenting the unsaved draft as the live catalogue.
  const productsDirty =
    JSON.stringify(products.map(serializePanelProduct)) !==
    JSON.stringify(normalizePanelProducts(ctx.d.payg?.panel_products).map(serializePanelProduct))
  const addButtonRef = useRef<HTMLButtonElement | null>(null)
  const chooserRef = useRef<HTMLDivElement | null>(null)
  const productRefs = useRef<Record<string, HTMLDivElement | null>>({})
  const focusSoon = (el: HTMLElement | null | undefined) => {
    if (el) requestAnimationFrame(() => el.focus())
  }
  const setProducts = (next: PanelProduct[]) => {
    setP({
      panel_products: next.map(serializePanelProduct),
      panel_products_set: true,
    })
  }
  const updProduct = (id: string, patch: Partial<PanelProduct>) =>
    setProducts(products.map((x) => (x.id === id ? { ...x, ...patch } : x)))
  const invalidProducts = products.filter((x) => !panelProductValid(x))
  const productsError = invalidProducts.length
    ? L(
        `Complete every panel product before saving (${invalidProducts.map((x) => x.name.trim() || panelModelLabel(x.billing_mode, false)).join(', ')}): caps need a number or Unlimited, a Manual product needs a positive duration, traffic cap and fixed price, a Pay as you go product needs its duration and user cap. The backend validates disabled products too, so an incomplete one must be completed or deleted.`,
        `قبل از ذخیره همهٔ محصول‌های پنل را کامل کنید (${invalidProducts.map((x) => x.name.trim() || panelModelLabel(x.billing_mode, true)).join('، ')}): سقف‌ها عدد یا «نامحدود» می‌خواهند، محصول دستی مدت مثبت و سقف حجم و قیمت ثابت و محصول Pay as you go مدت و سقف کاربر می‌خواهد. سرور محصول غیرفعال را هم بررسی می‌کند؛ محصول ناقص باید کامل یا حذف شود.`,
      )
    : ''
  const productLabel = (x: PanelProduct) =>
    x.name.trim() || `${panelModelLabel(x.billing_mode, ctx.fa)} (${x.id.slice(0, 12)})`
  const productFields = (x: PanelProduct) => (
    <>
      {grid(
        <>
          <Field
            label={L('Product name (optional)', 'نام محصول (اختیاری)')}
            help={L(`At most ${PANEL_PRODUCT_LIMITS.nameRunes} characters.`, `حداکثر ${fmt(ctx.fa, PANEL_PRODUCT_LIMITS.nameRunes)} نویسه.`)}
          >
            <Input
              value={x.name}
              maxLength={PANEL_PRODUCT_LIMITS.nameRunes}
              onChange={(e) => updProduct(x.id, { name: e.target.value })}
            />
          </Field>
          {x.billing_mode === 'manual' ? (
            <>
              <Field label={L('Duration', 'مدت')}>
                <CapInput fa={ctx.fa} integer allowUnlimited={false} max={PANEL_PRODUCT_LIMITS.durationDays} unit={L('days', 'روز')} ariaLabel={L('Manual duration (days)', 'مدت پنل دستی (روز)')}
                  value={x.duration_days} onChange={(v) => updProduct(x.id, { duration_days: v })} />
              </Field>
              <Field label={L('Duration (calendar months)', 'مدت (ماه تقویمی)')}>
                <InputNumber value={x.duration_months} min={0} max={PANEL_PRODUCT_LIMITS.durationMonths} step={1} precision={0}
                  style={{ width: '100%' }} {...localeNumberProps(ctx.fa)}
                  aria-label={L('Manual duration (calendar months)', 'مدت پنل دستی (ماه تقویمی)')}
                  onChange={(v) => updProduct(x.id, { duration_months: typeof v === 'number' ? v : null })} />
              </Field>
              <Field label={L('Price per user per month (Toman, 0 = fixed price)', 'قیمت هر کاربر در ماه (تومان، ۰ = قیمت ثابت)')}>
                <InputNumber value={x.price_per_user_month} min={0} max={PANEL_PRODUCT_LIMITS.price} step={1} precision={0}
                  style={{ width: '100%' }} {...localeNumberProps(ctx.fa)}
                  aria-label={L('Price per user per month', 'قیمت هر کاربر در ماه')}
                  onChange={(v) => updProduct(x.id, { price_per_user_month: typeof v === 'number' ? v : null })} />
                {(x.price_per_user_month ?? 0) > 0 && (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    {L(
                      `Total price: ${fmt(ctx.fa, panelProductEffectivePrice(x))} Toman (rate × user cap × months; needs a positive user cap and months).`,
                      `قیمت نهایی: ${fmt(ctx.fa, panelProductEffectivePrice(x))} تومان (نرخ × سقف کاربر × ماه؛ سقف کاربر و ماه مثبت لازم است).`,
                    )}
                  </Typography.Text>
                )}
              </Field>
              <Field label={L('Fixed price (Toman)', 'قیمت ثابت (تومان)')}>
                <InputNumber value={x.price} min={0} max={PANEL_PRODUCT_LIMITS.price} step={1} precision={0}
                  status={x.price === null || x.price <= 0 || !Number.isInteger(x.price) ? 'error' : undefined}
                  aria-invalid={x.price === null || x.price <= 0 || !Number.isInteger(x.price) || undefined}
                  style={{ width: '100%' }} {...localeNumberProps(ctx.fa)}
                  onChange={(v) => updProduct(x.id, { price: typeof v === 'number' ? v : null })} />
                {(x.price === null || x.price <= 0) && (
                  <Typography.Text type="danger" style={{ fontSize: 12 }}>
                    {L('A Manual product needs a fixed price above zero; clearing it does not make it free.', 'محصول دستی قیمت ثابت بالای صفر می‌خواهد؛ خالی‌کردن قیمت آن را رایگان نمی‌کند.')}
                  </Typography.Text>
                )}
                {x.price !== null && x.price > 0 && !Number.isInteger(x.price) && (
                  <Typography.Text type="danger" role="alert" style={{ fontSize: 12 }}>
                    {L('Price must be a whole number of Toman; a decimal price is not accepted.', 'قیمت باید عدد صحیح تومان باشد؛ قیمت اعشاری پذیرفته نمی‌شود.')}
                  </Typography.Text>
                )}
              </Field>
              <Field label={L('Traffic cap', 'سقف حجم ترافیک')}>
                <CapInput fa={ctx.fa} unit="GB" max={PANEL_PRODUCT_LIMITS.trafficGB} ariaLabel={L('Product traffic cap (GB)', 'سقف حجم محصول (گیگ)')}
                  value={x.traffic_cap_gb} onChange={(v) => updProduct(x.id, { traffic_cap_gb: v })} />
              </Field>
            </>
          ) : (
            <>
              <Field label={L('Duration', 'مدت')}>
                <CapInput fa={ctx.fa} integer max={PANEL_PRODUCT_LIMITS.durationDays} unit={L('days', 'روز')}
                  unlimitedLabel={L('No fixed term (while balance remains)', 'بدون مدت ثابت (تا وقتی موجودی هست)')}
                  ariaLabel={L('Pay as you go duration (days)', 'مدت Pay as you go (روز)')}
                  value={x.duration_days} onChange={(v) => updProduct(x.id, { duration_days: v })} />
              </Field>
              <Field label={L('Duration (calendar months)', 'مدت (ماه تقویمی)')}>
                <InputNumber value={x.duration_months} min={0} max={PANEL_PRODUCT_LIMITS.durationMonths} step={1} precision={0}
                  style={{ width: '100%' }} {...localeNumberProps(ctx.fa)}
                  aria-label={L('Pay as you go duration (calendar months)', 'مدت Pay as you go (ماه تقویمی)')}
                  onChange={(v) => updProduct(x.id, { duration_months: typeof v === 'number' ? v : null })} />
              </Field>
              <Field label={L('Wallet prices (global)', 'قیمت‌های کیف پول (سراسری)')}>
                <Typography.Text type="secondary">
                  {L(
                    `Fixed ${fmt(ctx.fa, Number(p.fixed_hourly ?? 0))} + per active user ${fmt(ctx.fa, Number(p.user_hourly ?? 0))} Toman/hour, min starting balance ${fmt(ctx.fa, Number(p.panel_min_balance ?? 0))} Toman — set in the fields above; a Pay as you go product has no own price and no traffic cap.`,
                    `هزینهٔ ثابت ${fmt(ctx.fa, Number(p.fixed_hourly ?? 0))} + هر کاربر فعال ${fmt(ctx.fa, Number(p.user_hourly ?? 0))} تومان/ساعت و حداقل موجودی شروع ${fmt(ctx.fa, Number(p.panel_min_balance ?? 0))} تومان — در فیلدهای بالا تنظیم می‌شود؛ محصول Pay as you go قیمت جدا و سقف حجم ندارد.`,
                  )}
                </Typography.Text>
              </Field>
            </>
          )}
          <Field label={L('User cap', 'سقف کاربر')}>
            <CapInput fa={ctx.fa} integer max={PANEL_PRODUCT_LIMITS.maxUsers} unit={L('users', 'کاربر')} ariaLabel={L('Product user cap', 'سقف کاربر محصول')}
              value={x.max_users} onChange={(v) => updProduct(x.id, { max_users: v })} />
          </Field>
        </>,
      )}
      <div style={{ border: '1px dashed rgba(148,163,184,0.35)', borderRadius: 10, padding: '8px 12px', marginTop: 10, overflowWrap: 'anywhere' }}>
        <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>{L('Buyer preview', 'پیش‌نمایش خریدار')}: </Typography.Text>
        <span style={{ fontWeight: 700 }}>{panelProductPreview(x, ctx.fa, prices)}</span>
        {!x.enabled && (
          <Typography.Text type="warning" style={{ fontSize: 12.5 }}>
            {' '}{L('(disabled — buyers do not see it)', '(غیرفعال است؛ خریدار آن را نمی‌بیند)')}
          </Typography.Text>
        )}
      </div>
    </>
  )
  const save = async () => {
    // Always send the catalogue explicitly from this page: without
    // panel_products_set the backend treats a lone legacy product
    // as the old global offer and overwrites its duration/user cap
    // from the legacy fields, silently discarding product edits.
    await saveAll({
      ...p,
      panel_products: products.map(serializePanelProduct),
      panel_products_set: true,
    })
  }
  const enabledProducts = products.filter((x) => x.enabled)
  return (
    <Card>
      <Space orientation="vertical" size={14} style={{ width: '100%' }}>
        <Descriptions size="small" column={{ xs: 1, sm: 3 }}>
          <Descriptions.Item label={L('Active panels', 'پنل‌های فعال')}>{active}</Descriptions.Item>
          <Descriptions.Item label={L('Sales cap', 'سقف فروش')}>{cap || L('Unlimited', 'نامحدود')}</Descriptions.Item>
          <Descriptions.Item label={L('Free slots', 'جای خالی')}>{cap ? Math.max(0, cap - totalPanels) : '∞'}</Descriptions.Item>
          <Descriptions.Item label={L('Panel products on sale', 'محصول‌های پنل در فروش')}>
            {enabledProducts.length
              ? enabledProducts.map((x) => productLabel(x)).join('، ')
              : L('None — no panel product is on sale', 'هیچ‌کدام — محصول پنلی برای فروش نیست')}
          </Descriptions.Item>
          <Descriptions.Item label={L('Free trial', 'تست رایگان')}>{trialDays > 0 ? L(`${fmt(ctx.fa, trialDays)} day(s) · up to ${fmt(ctx.fa, trialUsers)} users`, `${fmt(ctx.fa, trialDays)} روز · حداکثر ${fmt(ctx.fa, trialUsers)} کاربر`) : L('Disabled', 'غیرفعال')}</Descriptions.Item>
        </Descriptions>
        {ctx.paygDirty && !productsDirty && (
          <Alert type="warning" showIcon
            title={L('Unsaved panel settings — kept if you switch tabs; press “Save all” to apply them.', 'تنظیمات پنل ذخیره نشده‌اند — با جابه‌جایی تب هم نگه داشته می‌شوند؛ برای اعمال «ذخیره همه» را بزنید.')} />
        )}
        {grid(
          <>
            {num('panel_sales_cap', L('Panel sales cap (0 = unlimited)', 'سقف فروش پنل (۰ = نامحدود)'))}
            <Num ctx={ctx} k="cap_alert_remaining" label={L('Alert when free slots ≤', 'هشدار وقتی جای خالی ≤')} min={0} />
            {num('panel_min_balance', L('Min bot wallet to create panel (Toman)', 'حداقل موجودی کیف پول برای ساخت پنل (تومان)'))}
            {num('display_dns_price', L('Displayed DNS price (Toman)', 'قیمت نمایشی DNS (تومان)'))}
            {num('fixed_hourly', L('Fixed hourly cost (Toman)', 'هزینهٔ ثابت ساعتی (تومان)'))}
            {num('user_hourly', L('Per active user / hour (Toman)', 'هر کاربر فعال در ساعت (تومان)'))}
            {num('min_charge', L('Min panel wallet charge (Toman)', 'حداقل شارژ کیف پول پنل (تومان)'))}
            <Field label={L('Monthly cost per active user', 'هزینهٔ ماهانهٔ هر کاربر فعال')}>
              <b>{fmt(ctx.fa, Number(p.user_hourly ?? 0) * 24 * 30)} {L('Toman', 'تومان')}</b>
            </Field>
            <Field label={L('Default node mode for new panels', 'حالت نود پیش‌فرض پنل‌های تازه')}>
              <Select
                value={p.panel_default_node_mode ?? 'own'}
                onChange={(v) => setP({ panel_default_node_mode: v })}
                style={{ width: '100%' }}
                options={[
                  { value: 'own', label: L('Own node', 'نود خودش') },
                  { value: 'master', label: L('Master nodes', 'نودهای مستر') },
                ]}
              />
            </Field>
          </>,
        )}
        <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
          {L(
            'The user cap lives on each product below (Pay as you go included); there is no separate global cap to drift out of sync with it.',
            'سقف کاربر روی هر محصول پایین است (Pay as you go هم شاملش است)؛ سقف سراسری جداگانه‌ای نیست که با آن ناهماهنگ شود.',
          )}
        </Typography.Text>
        <div>
          <Typography.Text strong>{L('Panel products for sale', 'محصول‌های پنل برای فروش')}</Typography.Text>
          <div>
            <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
              {L('Buyers see exactly the enabled products below. Add a Pay as you go product or a Manual (دستی) product — the type is never pre-selected. Product edits are a draft until “Save all”.', 'خریدار دقیقاً محصول‌های فعال پایین را می‌بیند. محصول Pay as you go یا دستی اضافه کنید؛ نوع هیچ‌وقت از قبل انتخاب‌شده نیست. ویرایش محصول تا «ذخیره همه» پیش‌نویس است و ذخیره نشده.')}
            </Typography.Text>
          </div>
          {productsDirty && (
            <Alert
              type="warning"
              showIcon
              style={{ marginTop: 10 }}
              title={L('Unsaved product changes — kept if you switch tabs; buyers still see the saved catalogue until you press “Save all”.', 'تغییرات محصول ذخیره نشده‌اند — با جابه‌جایی تب هم نگه داشته می‌شوند؛ تا «ذخیره همه» را نزنید، خریدار همان کاتالوگ ذخیره‌شده را می‌بیند.')}
            />
          )}
          <Space orientation="vertical" size={12} style={{ width: '100%', marginTop: 12 }}>
            {products.length === 0 && (
              <Typography.Text type="secondary">{L('No panel product at all: buyers cannot buy a panel until you add and save one.', 'هیچ محصول پنلی نیست: تا محصولی اضافه و ذخیره نکنید، خریدار نمی‌تواند پنل بخرد.')}</Typography.Text>
            )}
            {products.map((x, idx) => (
              <div
                key={x.id}
                ref={(el) => { productRefs.current[x.id] = el }}
                tabIndex={-1}
                aria-label={productLabel(x)}
                style={{ border: `1px solid ${panelProductValid(x) ? 'rgba(148,163,184,0.25)' : 'rgba(255,82,109,0.65)'}`, borderRadius: 14, padding: 16, minWidth: 0 }}
              >
                <Space wrap style={{ marginBottom: 12 }}>
                  <Tag color="blue">{panelModelLabel(x.billing_mode, ctx.fa)}</Tag>
                  <Switch
                    checked={x.enabled}
                    onChange={(v) => updProduct(x.id, { enabled: v })}
                    aria-label={`${L('Product enabled', 'فعال بودن محصول')}: ${productLabel(x)}`}
                  />
                  <span aria-hidden="true" onClick={() => updProduct(x.id, { enabled: !x.enabled })} style={{ cursor: 'pointer' }}>
                    <Typography.Text>{L('Enabled', 'فعال')}</Typography.Text>
                  </span>
                  <Popconfirm
                    title={L(`Delete product “${productLabel(x)}”?`, `محصول «${productLabel(x)}» حذف شود؟`)}
                    description={L('It leaves the draft now and the catalogue on “Save all”; panels already sold keep working.', 'همین حالا از پیش‌نویس و با «ذخیره همه» از کاتالوگ حذف می‌شود؛ پنل‌های فروخته‌شده سر جایشان می‌مانند.')}
                    okText={L('Delete product', 'حذف محصول')}
                    okButtonProps={{ danger: true }}
                    cancelText={L('Cancel', 'انصراف')}
                    onConfirm={() => {
                      const next = products.filter((y) => y.id !== x.id)
                      setProducts(next)
                      // Keep keyboard focus in the list, not on body.
                      const focusTarget = next[Math.min(idx, next.length - 1)]
                      focusSoon(focusTarget ? productRefs.current[focusTarget.id] : addButtonRef.current)
                    }}
                  >
                    <Button size="small" danger type="text" aria-label={`${L('Delete product', 'حذف محصول')}: ${productLabel(x)}`}>
                      {L('Delete product', 'حذف محصول')}
                    </Button>
                  </Popconfirm>
                </Space>
                {productFields(x)}
              </div>
            ))}
            {!addingProduct ? (
              <Button
                ref={addButtonRef}
                disabled={products.length >= PANEL_PRODUCT_LIMITS.count}
                onClick={() => {
                  setAddingProduct(true)
                  setNewProductMode(null)
                  focusSoon(chooserRef.current)
                }}
              >
                {L('Add panel product', 'افزودن محصول پنل')}
              </Button>
            ) : !newProductMode ? (
              <div ref={chooserRef} tabIndex={-1}>
                <Space orientation="vertical" size={10} style={{ width: '100%' }}>
                  <Typography.Text strong>{L('Choose the panel product type', 'نوع محصول پنل را انتخاب کنید')}</Typography.Text>
                  <Button block size="large" style={{ height: 'auto', padding: '12px 16px', textAlign: 'start' }}
                    onClick={() => { setNewProductMode('payg'); focusSoon(chooserRef.current) }}>
                    <div>
                      <div style={{ fontWeight: 800 }}>Pay as you go</div>
                      <Typography.Text type="secondary">{L('Wallet: global fixed fee + per active user, minimum starting balance, no traffic cap.', 'کیف پول: هزینهٔ ثابت سراسری + هر کاربر فعال، حداقل موجودی شروع، بدون سقف حجم.')}</Typography.Text>
                    </div>
                  </Button>
                  <Button block size="large" style={{ height: 'auto', padding: '12px 16px', textAlign: 'start' }}
                    onClick={() => { setNewProductMode('manual'); focusSoon(chooserRef.current) }}>
                    <div>
                      <div style={{ fontWeight: 800 }}>{L('Manual', 'دستی')}</div>
                      <Typography.Text type="secondary">{L('Fixed duration, user cap, traffic cap and a fixed price.', 'مدت ثابت، سقف کاربر، سقف حجم و قیمت ثابت.')}</Typography.Text>
                    </div>
                  </Button>
                  <Button type="text" onClick={() => { setAddingProduct(false); focusSoon(addButtonRef.current) }}>{L('Cancel', 'انصراف')}</Button>
                </Space>
              </div>
            ) : (
              <div ref={chooserRef} tabIndex={-1}>
                <Space wrap>
                  <Tag color="blue">{panelModelLabel(newProductMode, ctx.fa)}</Tag>
                  <Button type="primary" onClick={() => {
                    const created = newPanelProduct(newProductMode)
                    setProducts([...products, created])
                    setAddingProduct(false)
                    setNewProductMode(null)
                    // The draft card is where the admin works next;
                    // it is NOT saved until "Save all".
                    requestAnimationFrame(() => {
                      const el = productRefs.current[created.id]
                      el?.focus()
                      el?.querySelector<HTMLInputElement>('input')?.focus()
                    })
                  }}>
                    {L('Add to draft (not saved yet)', 'افزودن به پیش‌نویس (هنوز ذخیره نشده)')}
                  </Button>
                  <Button type="text" onClick={() => { setNewProductMode(null); focusSoon(chooserRef.current) }}>{L('Change type', 'تغییر نوع')}</Button>
                  <Button type="text" onClick={() => { setAddingProduct(false); setNewProductMode(null); focusSoon(addButtonRef.current) }}>{L('Cancel', 'انصراف')}</Button>
                </Space>
              </div>
            )}
            {products.length >= PANEL_PRODUCT_LIMITS.count && (
              <Typography.Text type="warning">
                {L(`At most ${PANEL_PRODUCT_LIMITS.count} panel products.`, `حداکثر ${fmt(ctx.fa, PANEL_PRODUCT_LIMITS.count)} محصول پنل.`)}
              </Typography.Text>
            )}
          </Space>
          {(productsError || numericError) && (
            <Alert type="error" showIcon style={{ marginTop: 12 }} title={productsError || numericError} />
          )}
        </div>
        <div style={{ border: '1px dashed rgba(148,163,184,0.35)', borderRadius: 12, padding: '12px 14px' }}>
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
            {L('What the buyer gets', 'چیزی که خریدار می‌گیرد')}
            {productsDirty ? L(' (from the unsaved draft)', ' (بر اساس پیش‌نویس ذخیره‌نشده)') : ''}
          </Typography.Text>
          {enabledProducts.length ? (
            <Space orientation="vertical" size={6} style={{ marginTop: 6, width: '100%' }}>
              {enabledProducts.map((x) => (
                <div key={x.id} style={{ fontWeight: 700, overflowWrap: 'anywhere' }}>{panelProductPreview(x, ctx.fa, prices)}</div>
              ))}
            </Space>
          ) : (
            <div style={{ fontWeight: 700, marginTop: 6, overflowWrap: 'anywhere' }}>
              {L(
                'No panel product is on sale: every product is disabled or deleted, so buyers are not offered a panel at all.',
                'هیچ محصول پنلی برای فروش نیست: همهٔ محصول‌ها غیرفعال یا حذف شده‌اند و به خریدار اصلاً پنلی پیشنهاد نمی‌شود.',
              )}
            </div>
          )}
          <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
            {trialDays > 0 ? L(`Free trial: ${fmt(ctx.fa, trialDays)} day(s), up to ${fmt(ctx.fa, trialUsers)} users.`, `تست رایگان: ${fmt(ctx.fa, trialDays)} روز، حداکثر ${fmt(ctx.fa, trialUsers)} کاربر.`) : L('Free trial: disabled.', 'تست رایگان: غیرفعال.')}
          </Typography.Text>
        </div>
        <div>
          <Button type="primary" loading={ctx.busy} disabled={ctx.busy || !!productsError || !!numericError} onClick={() => void save()}>
            {L('Save all', 'ذخیره همه')}
          </Button>
        </div>
      </Space>
    </Card>
  )
}

function GatewayCard({ ctx, gw }: { ctx: Ctx; gw: Gateway }) {
  const { L, fa } = ctx
  const { message } = App.useApp()
  const [enabled, setEnabled] = useState(gw.enabled)
  const [fields, setFields] = useState<Record<string, string>>({})
  useEffect(() => setEnabled(gw.enabled), [gw.enabled])
  return (
    <Card
      size="small"
      title={fa ? gw.label_fa : gw.label_en}
      extra={
        <Space>
          <Tag color={gw.configured ? 'green' : 'default'}>{gw.configured ? L('Configured', 'تنظیم‌شده') : L('Not set', 'تنظیم نشده')}</Tag>
          <Switch checked={enabled} onChange={setEnabled} aria-label={`${L('Enable gateway', 'فعال‌کردن درگاه')}: ${fa ? gw.label_fa : gw.label_en}`} />
        </Space>
      }
    >
      <Space orientation="vertical" size={10} style={{ width: '100%' }}>
        {gw.fields.map((f) => (
          <Field key={f.name} label={fa ? f.label_fa : f.label_en}>
            <Space.Compact style={{ width: '100%' }}>
              <Input
                dir="ltr"
                type={f.secret ? 'password' : 'text'}
                placeholder={f.secret ? (f.has_value ? '••••••••' : '') : f.value ?? ''}
                value={fields[f.name] ?? (f.secret ? '' : f.value ?? '')}
                onChange={(e) => setFields({ ...fields, [f.name]: e.target.value })}
              />
              {f.has_value && (
                <Popconfirm
                  title={L('Clear this stored value?', 'مقدار ذخیره‌شده پاک شود؟')}
                  okText={L('Clear', 'پاک‌کردن')}
                  cancelText={L('Cancel', 'انصراف')}
                  okButtonProps={{ danger: true, loading: ctx.busy, disabled: ctx.busy }}
                  onConfirm={() => { if (!ctx.busy) ctx.doAct('save_gateway', { id: gw.id, enabled: gw.enabled, fields: {}, clear: [f.name] }, () => setFields({})) }}
                >
                  <Button danger disabled={ctx.busy}>{L('Clear', 'پاک‌کردن')}</Button>
                </Popconfirm>
              )}
            </Space.Compact>
          </Field>
        ))}
        {enabled && !gw.configured && (
          <Alert
            type="warning"
            showIcon
            title={L(
              'Enabled but not configured — buyers do not see this gateway until every required field is saved.',
              'فعال است ولی تنظیم نشده — تا وقتی همهٔ فیلدهای لازم ذخیره نشوند، خریدار این درگاه را نمی‌بیند.',
            )}
          />
        )}
        {gw.webhook_url && (
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {gw.panel_webhook
              ? L('Register this webhook URL in the gateway panel: ', 'این آدرس وبهوک را در پنل خود درگاه ثبت کنید: ')
              : L('Callback URL (sent per order): ', 'آدرس بازگشت/کال‌بک (برای هر سفارش ارسال می‌شود): ')}
            <code dir="ltr" style={{ overflowWrap: 'anywhere' }}>{gw.webhook_url}</code>
          </Typography.Text>
        )}
        <Space wrap>
          <Button
            type="primary"
            size="small"
            loading={ctx.busy}
            disabled={ctx.busy}
            aria-label={`${L('Save gateway', 'ذخیره درگاه')}: ${fa ? gw.label_fa : gw.label_en}`}
            onClick={() => ctx.doAct('save_gateway', { id: gw.id, enabled, fields }, () => setFields({}))}
          >
            {L('Save gateway', 'ذخیره درگاه')}
          </Button>
          <Popconfirm
            title={L('Delete this gateway config entirely?', 'پیکربندی این درگاه کامل حذف شود؟')}
            okText={L('Delete', 'حذف')}
            cancelText={L('Cancel', 'انصراف')}
            okButtonProps={{ danger: true, loading: ctx.busy, disabled: ctx.busy }}
            onConfirm={() => { if (!ctx.busy) ctx.doAct('gateway_delete', { id: gw.id }, () => setFields({})) }}
          >
            <Button size="small" danger loading={ctx.busy} disabled={ctx.busy}>
              {L('Delete gateway', 'حذف درگاه')}
            </Button>
          </Popconfirm>
          <Button
            size="small"
            loading={ctx.busy}
            disabled={!gw.enabled || !gw.configured || ctx.busy}
            onClick={async () => {
              // Open the tab synchronously inside the click: opening
              // after the await is popup-blocked by the browser.
              const win = window.open('', '_blank')
              if (win) win.opener = null
              const r = await ctx.actAsync('gateway_test', { id: gw.id }).catch(() => null)
              const url = r?.result?.pay_url
              if (url && win) {
                win.location.href = url
              } else {
                win?.close()
                if (url) {
                  void message.warning(
                    L(`Popup blocked. Open the test link manually: ${url}`, `پاپ‌آپ مسدود شد. لینک تست را دستی باز کنید: ${url}`),
                  )
                }
              }
            }}
          >
            {gw.id === 'rialit'
              ? L('Test gateway (50,000 Toman link)', 'تست درگاه (لینک ۵۰٬۰۰۰ تومانی)')
              : L('Test gateway (1,000 Toman link)', 'تست درگاه (لینک ۱٬۰۰۰ تومانی)')}
          </Button>
        </Space>
      </Space>
    </Card>
  )
}

function GatewayPage({ ctx, id }: { ctx: Ctx; id: string }) {
  const gw = ctx.d.gateways.find((g) => g.id === id)
  if (!gw) return <Empty description={id} />
  return <GatewayCard ctx={ctx} gw={gw} />
}

function Pay({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <Card title={L('Card & wallet switches', 'سوئیچ‌های کارت و کیف پول')}>
        <Space orientation="vertical" size={14} style={{ width: '100%' }}>
          <Space wrap size={20}>
            <Toggle ctx={ctx} k="pay_card" label={L('Card-to-card', 'کارت‌به‌کارت')} def />
            <Toggle ctx={ctx} k="pay_wallet" label={L('Wallet payment', 'پرداخت از کیف پول')} def />
            <Toggle ctx={ctx} k="card_show_after_first" label={L('Show card only after first successful payment', 'نمایش شماره کارت فقط بعد از اولین پرداخت موفق')} />
          </Space>
          {grid(
            <>
              <Num ctx={ctx} k="min_charge" label={L('Min wallet charge (Toman)', 'حداقل شارژ کیف پول (تومان)')} min={0} />
              <Num ctx={ctx} k="max_charge" label={L('Max wallet charge (Toman)', 'حداکثر شارژ کیف پول (تومان)')} min={0} />
              <Field label={L('Preset charge amounts', 'مبلغ‌های آمادهٔ شارژ')}>
                <Select
                  mode="tags"
                  value={(ctx.shop.charge_amounts ?? []).map(String)}
                  onChange={(v) => ctx.set({ charge_amounts: v.map(Number).filter((n: number) => n > 0) })}
                  style={{ width: '100%' }}
                  placeholder="50000, 100000…"
                />
              </Field>
              <Field label={L('Card receipt review', 'بررسی رسید کارت')}>
                <Select
                  value={ctx.shop.card_review_mode ?? 'manual'}
                  onChange={(v) => ctx.set({ card_review_mode: v })}
                  style={{ width: '100%' }}
                  options={[
                    { value: 'manual', label: L('Manual approval', 'تأیید دستی') },
                    { value: 'none', label: L('No review (instant)', 'بدون بررسی (فوری)') },
                    { value: 'auto', label: L('Auto after delay', 'خودکار با تأخیر') },
                  ]}
                />
              </Field>
              <Num ctx={ctx} k="card_auto_minutes" label={L('Auto-approve after (minutes)', 'تأیید خودکار بعد از (دقیقه)')} min={0} />
              <Num ctx={ctx} k="card_cashback_percent" label={L('Card cashback %', 'کش‌بک کارت ٪')} min={0} max={100} />
            </>,
          )}
          <SaveBar ctx={ctx} />
        </Space>
      </Card>
      <SalesBotSection part="card" />
      <Row gutter={[16, 16]}>
        {d.gateways.map((gw) => (
          <Col key={gw.id} xs={24} md={12} xl={8}>
            <GatewayCard ctx={ctx} gw={gw} />
          </Col>
        ))}
      </Row>
    </Space>
  )
}

function Wallet({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  const adjustKeys = useWalletAdjustKeys()
  const [userId, setUserId] = useState<number | null>(null)
  const [delta, setDelta] = useState(0)
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <Card>
        <Row gutter={[16, 16]}>
          <Col xs={12} md={8}>
            <Statistic title={L('Total balances (Toman)', 'مجموع موجودی‌ها (تومان)')} value={fmt(ctx.fa, d.summary.wallet_total)} />
          </Col>
          <Col xs={12} md={8}>
            <Statistic title={L('Users with balance', 'کاربران دارای موجودی')} value={d.users.filter((u: any) => u.wallet_balance > 0).length} />
          </Col>
          <Col xs={12} md={8}>
            <Space>
              <Switch
                checked={!ctx.shop.wallet_disabled}
                onChange={(v) => ctx.set({ wallet_disabled: !v })}
                aria-label={L('Wallet enabled', 'کیف پول فعال')}
              />
              <span>{L('Wallet enabled', 'کیف پول فعال')}</span>
              <Button size="small" type="primary" loading={ctx.busy} disabled={ctx.busy} onClick={ctx.saveShop}>
                {L('Save', 'ذخیره')}
              </Button>
            </Space>
          </Col>
        </Row>
        <Space wrap align="end" style={{ marginTop: 16 }}>
          <Field label={L('Telegram user ID', 'آیدی عددی کاربر')}>
            <InputNumber {...localeNumberParserProps} value={userId} onChange={setUserId} style={{ width: '100%', maxWidth: 200 }} />
          </Field>
          <Field label={L('Delta (Toman, +/-)', 'مبلغ تغییر (تومان، +/-)')}>
            <InputNumber {...localeNumberParserProps} value={delta} step={1} precision={0} onChange={(v) => setDelta(v ?? 0)} style={{ width: '100%', maxWidth: 200 }} />
          </Field>
          <Popconfirm
            title={L(
              `${delta > 0 ? 'Credit' : 'Debit'} ${fmt(false, Math.abs(delta))} Toman ${delta > 0 ? 'to' : 'from'} user ${userId ?? ''}?`,
              `${delta > 0 ? 'شارژ' : 'کسر'} ${fmt(true, Math.abs(delta))} تومان ${delta > 0 ? 'به' : 'از'} کیف پول کاربر ${userId ?? ''}؟`,
            )}
            okText={L('Yes, do it', 'بله، انجام بده')}
            cancelText={L('Cancel', 'انصراف')}
            okButtonProps={{ danger: delta < 0, loading: ctx.busy, disabled: ctx.busy || !userId || !delta }}
            onConfirm={() => {
              if (!ctx.busy && userId && delta)
                ctx.doAct('wallet_adjust', { user_id: userId, delta, idempotency_key: adjustKeys.keyFor(userId, delta) }, () => { adjustKeys.clear(userId, delta); setUserId(null); setDelta(0) })
            }}
          >
            <Button type="primary" loading={ctx.busy} disabled={!userId || !delta || ctx.busy}>
              {L('Adjust wallet', 'شارژ/کسر دستی')}
            </Button>
          </Popconfirm>
        </Space>
      </Card>
      <Card title={L('Transactions', 'تراکنش‌ها')}>
        <Table
          size="small"
          rowKey={(_, i) => String(i)}
          dataSource={d.wallet_txns}
          pagination={{ pageSize: 15 }}
          scroll={{ x: 'max-content' }}
          columns={[
            { title: L('User', 'کاربر'), dataIndex: 'telegram_user_id' },
            { title: L('Kind', 'نوع'), dataIndex: 'kind', render: (v: string) => statusLabel(ctx.fa, v) },
            { title: L('Delta', 'مبلغ'), dataIndex: 'delta', render: (v: number) => fmt(ctx.fa, v) },
            { title: L('Balance after', 'موجودی بعد'), dataIndex: 'balance_after', render: (v: number) => fmt(ctx.fa, v) },
            { title: L('Date', 'تاریخ'), dataIndex: 'created_at', render: (v: number) => date(ctx.fa, v) },
          ]}
        />
      </Card>
    </Space>
  )
}

function Discount({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  const [coupon, setCoupon] = useState<any>({ code: '', kind: 'percent', value: 10, max_uses: 1, enabled: true })
  const topReferrers = useMemo(
    () => [...d.users].filter((u: any) => u.invited > 0).sort((a: any, b: any) => b.invited - a.invited).slice(0, 10),
    [d.users],
  )
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <Card title={L('Campaign & commission', 'کمپین و کمیسیون')}>
        <Space orientation="vertical" size={14} style={{ width: '100%' }}>
          <Toggle ctx={ctx} k="campaign_enabled" label={L('Timed campaign', 'کمپین زمان‌دار')} />
          {grid(
            <>
              <Num ctx={ctx} k="campaign_percent" label={L('Campaign %', 'درصد کمپین')} min={0} max={100} />
              <Text ctx={ctx} k="campaign_title" label={L('Campaign title (max 80)', 'عنوان کمپین (حداکثر ۸۰ نویسه)')} maxLength={80} />
              <Field label={L('Campaign starts', 'شروع کمپین')}>
                <Input
                  type="datetime-local"
                  dir="ltr"
                  value={unixToLocalInput(ctx.shop.campaign_starts_at)}
                  onChange={(e) => ctx.set({ campaign_starts_at: e.target.value ? Math.floor(new Date(e.target.value).getTime() / 1000) : 0 })}
                />
                {ctx.fa && ctx.shop.campaign_starts_at ? (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    معادل شمسی: {date(true, Number(ctx.shop.campaign_starts_at))} (تهران)
                  </Typography.Text>
                ) : null}
              </Field>
              <Field label={L('Campaign ends', 'پایان کمپین')}>
                <Input
                  type="datetime-local"
                  dir="ltr"
                  value={unixToLocalInput(ctx.shop.campaign_ends_at)}
                  onChange={(e) => ctx.set({ campaign_ends_at: e.target.value ? Math.floor(new Date(e.target.value).getTime() / 1000) : 0 })}
                />
                {ctx.fa && ctx.shop.campaign_ends_at ? (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    معادل شمسی: {date(true, Number(ctx.shop.campaign_ends_at))} (تهران)
                  </Typography.Text>
                ) : null}
              </Field>
              <Num ctx={ctx} k="first_buy_percent" label={L('First-buy discount %', 'تخفیف خرید اول ٪')} min={0} max={100} />
              <Num ctx={ctx} k="referral_percent" label={L('Referral commission %', 'درصد کمیسیون زیرمجموعه')} min={0} max={100} />
            </>,
          )}
          <SaveBar ctx={ctx} />
        </Space>
      </Card>
      <Card title={L('Discount / gift codes', 'کدهای تخفیف و هدیه')}>
        <Space wrap align="end" style={{ marginBottom: 12 }}>
          <Field label={L('Code', 'کد')}>
            <Input dir="ltr" value={coupon.code} onChange={(e) => setCoupon({ ...coupon, code: e.target.value })} />
          </Field>
          <Field label={L('Kind', 'نوع')}>
            <Select
              value={coupon.kind}
              onChange={(v) => setCoupon({ ...coupon, kind: v, value: v === 'percent' ? Math.min(coupon.value ?? 0, 100) : coupon.value })}
              style={{ width: 160 }}
              options={[
                { value: 'percent', label: L('Percent', 'درصدی') },
                { value: 'fixed', label: L('Fixed amount', 'مبلغ ثابت') },
                { value: 'gift', label: L('Gift (wallet)', 'هدیه (کیف پول)') },
              ]}
            />
          </Field>
          <Field label={L('Value', 'مقدار')}>
            <InputNumber {...localeNumberParserProps} value={coupon.value} min={1} step={1} precision={0} max={coupon.kind === 'percent' ? 100 : 1000000000000} onChange={(v) => setCoupon({ ...coupon, value: coupon.kind === 'percent' ? Math.min(v ?? 0, 100) : (v ?? 0) })} />
          </Field>
          <Field
            label={L('Max uses (0 = unlimited)', 'سقف استفاده (۰ = نامحدود)')}
            help={L(
              '0 = unlimited for percent/fixed codes. Gift codes are money: 0 is stored as 1, never unlimited.',
              'برای کد درصدی/ثابت، ۰ یعنی نامحدود. کد هدیه پول است؛ صفر آن ۱ ذخیره می‌شود و هرگز نامحدود نیست.',
            )}
          >
            <InputNumber {...localeNumberParserProps} value={coupon.max_uses ?? 0} min={0} max={1000000} step={1} precision={0} onChange={(v) => setCoupon({ ...coupon, max_uses: v ?? 0 })} />
          </Field>
          <Button type="primary" loading={ctx.busy} disabled={!coupon.code || ctx.busy || (coupon.kind === 'percent' && coupon.value > 100)} onClick={() => ctx.doAct('coupon_save', { ...coupon, max_uses: coupon.kind === 'gift' ? Math.max(1, Number(coupon.max_uses ?? 0)) : Number(coupon.max_uses ?? 0) }, () => setCoupon({ code: '', kind: 'percent', value: 10, max_uses: 0, enabled: true }))}>
            {L('Save code', 'ذخیره کد')}
          </Button>
        </Space>
        {coupon.kind === 'gift' && (
          <Alert
            type="warning"
            showIcon
            style={{ marginBottom: 12 }}
            title={L(
              `Gift code liability: ${fmt(ctx.fa, Number(coupon.value ?? 0))} Toman × ${fmt(ctx.fa, Math.max(1, Number(coupon.max_uses ?? 1)))} uses = ${fmt(ctx.fa, Number(coupon.value ?? 0) * Math.max(1, Number(coupon.max_uses ?? 1)))} Toman total wallet credit. Zero max-uses is stored as 1, never unlimited.`,
              `تعهد کد هدیه: ${fmt(ctx.fa, Number(coupon.value ?? 0))} تومان × ${fmt(ctx.fa, Math.max(1, Number(coupon.max_uses ?? 1)))} استفاده = مجموع ${fmt(ctx.fa, Number(coupon.value ?? 0) * Math.max(1, Number(coupon.max_uses ?? 1)))} تومان شارژ کیف پول. سقف صفر، ۱ ذخیره می‌شود و هرگز نامحدود نیست.`,
            )}
          />
        )}
        <Table
          size="small"
          rowKey="code"
          dataSource={d.coupons}
          pagination={false}
          scroll={{ x: 'max-content' }}
          columns={[
            { title: L('Code', 'کد'), dataIndex: 'code', render: (v: string) => <code dir="ltr">{v}</code> },
            { title: L('Kind', 'نوع'), dataIndex: 'kind', render: (v: string) => statusLabel(ctx.fa, v) },
            { title: L('Value', 'مقدار'), dataIndex: 'value', render: (v: number) => fmt(ctx.fa, v) },
            { title: L('Used', 'استفاده'), render: (_: any, c: any) => `${fmt(ctx.fa, c.used_count ?? 0)} / ${c.max_uses ? fmt(ctx.fa, c.max_uses) : c.kind === 'gift' ? '1' : L('unlimited', 'نامحدود')}` },
            { title: L('Enabled', 'فعال'), dataIndex: 'enabled', render: (v: boolean) => <Tag color={v ? 'green' : 'default'}>{v ? L('Enabled', 'فعال') : L('Disabled', 'غیرفعال')}</Tag> },
            {
              title: '',
              render: (_: any, c: any) => (
                <Space>
                  {c.max_uses || c.kind !== 'gift' ? (
                    <Button size="small" loading={ctx.busy} disabled={ctx.busy} aria-label={`${c.enabled ? L('Disable coupon', 'غیرفعال‌کردن کوپن') : L('Enable coupon', 'فعال‌کردن کوپن')}: ${c.code}`} onClick={() => ctx.doAct('coupon_save', { ...c, enabled: !c.enabled })}>
                      {c.enabled ? L('Disable', 'غیرفعال') : L('Enable', 'فعال')}
                    </Button>
                  ) : (
                    // Legacy gift with max_uses=0: re-saving clamps
                    // it to 1 server-side (gift is never unlimited)
                    // — warn before that happens silently.
                    <Popconfirm
                      title={L(
                        `“${c.code}” is a legacy gift code with max uses 0. Saving it now stores max uses as 1. Continue?`,
                        `«${c.code}» قدیمی و نامحدود است (سقف استفاده صفر). ذخیرهٔ الان سقف را ۱ می‌کند و دیگر نامحدود نخواهد بود. ادامه می‌دهید؟`,
                      )}
                      okText={L('Yes, cap it at 1', 'بله، سقف ۱ شود')}
                      cancelText={L('Cancel', 'انصراف')}
                      okButtonProps={{ danger: true, loading: ctx.busy, disabled: ctx.busy }}
                      onConfirm={() => { if (!ctx.busy) ctx.doAct('coupon_save', { ...c, max_uses: 1, enabled: !c.enabled }) }}
                    >
                      <Button size="small" loading={ctx.busy} disabled={ctx.busy} aria-label={`${c.enabled ? L('Disable coupon', 'غیرفعال‌کردن کوپن') : L('Enable coupon', 'فعال‌کردن کوپن')}: ${c.code}`}>
                        {c.enabled ? L('Disable', 'غیرفعال') : L('Enable', 'فعال')}
                      </Button>
                    </Popconfirm>
                  )}
                  <Popconfirm
                    title={L(`Delete coupon “${c.code}”?`, `کوپن «${c.code}» حذف شود؟`)}
                    okText={L('Yes, delete', 'بله، حذف کن')}
                    cancelText={L('Cancel', 'انصراف')}
                    okButtonProps={{ danger: true, loading: ctx.busy, disabled: ctx.busy }}
                    onConfirm={() => { if (!ctx.busy) ctx.doAct('coupon_delete', { code: c.code }) }}
                  >
                    <Button size="small" danger loading={ctx.busy} disabled={ctx.busy}>
                      {L('Delete', 'حذف')}
                    </Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>
      <Card title={L('Top referrers', 'برترین دعوت‌کننده‌ها')}>
        {topReferrers.length === 0 ? (
          <Empty description={L('No referrals yet', 'هنوز زیرمجموعه‌ای نیست')} />
        ) : (
          topReferrers.map((u: any) => (
            <div key={u.id} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0' }}>
              <span>{u.username ? `@${u.username}` : u.id}</span>
              <b>{u.invited}</b>
            </div>
          ))
        )}
      </Card>
    </Space>
  )
}

function Join({ ctx }: { ctx: Ctx }) {
  const { L, fa } = ctx
  const channels: any[] = ctx.shop.join_channels ?? []
  const [draft, setDraft] = useState({ chat: '', title: '', link: '' })
  const topics = ctx.shop.report_topics ?? {}
  const setTopic = (k: string, v: number | null) => ctx.set({ report_topics: { ...topics, [k]: v ?? 0 } })
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <Card title={L('Forced-join channels', 'کانال‌های جوین اجباری')}>
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <Alert
            type="info"
            showIcon
            title={L('The bot must be an admin of each channel for membership checks.', 'ربات باید ادمین هر کانال باشد تا عضویت بررسی شود.')}
          />
          {channels.map((ch, i) => (
            <div key={i} style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
              <code dir="ltr">{ch.chat}</code>
              <span style={{ flex: 1 }}>{ch.title}</span>
              <Button size="small" danger onClick={() => ctx.set({ join_channels: channels.filter((_, j) => j !== i) })}>
                {L('Remove', 'حذف')}
              </Button>
            </div>
          ))}
          {grid(
            <>
              <Field label={L('Channel (@name or ID)', 'کانال (@نام یا آیدی)')}>
                <Input dir="ltr" value={draft.chat} onChange={(e) => setDraft({ ...draft, chat: e.target.value })} placeholder="@channel" />
              </Field>
              <Field label={L('Title', 'عنوان')}>
                <Input value={draft.title} onChange={(e) => setDraft({ ...draft, title: e.target.value })} />
              </Field>
              <Field label={L('Link', 'لینک')}>
                <Input dir="ltr" value={draft.link} onChange={(e) => setDraft({ ...draft, link: e.target.value })} placeholder="https://t.me/…" />
              </Field>
            </>,
          )}
          <Space wrap>
            <Button
              disabled={!draft.chat.trim()}
              onClick={() => {
                ctx.set({ join_channels: [...channels, draft] })
                setDraft({ chat: '', title: '', link: '' })
              }}
            >
              {L('Add channel', 'افزودن کانال')}
            </Button>
            <Button
              loading={ctx.busy}
              disabled={ctx.busy || draft.chat.trim() !== '' || JSON.stringify(channels) !== JSON.stringify(ctx.d.shop?.join_channels ?? [])}
              title={
                draft.chat.trim() !== '' || JSON.stringify(channels) !== JSON.stringify(ctx.d.shop?.join_channels ?? [])
                  ? L('Save the channels first — the test checks the saved list', 'اول کانال‌ها را ذخیره کنید؛ تست فهرست ذخیره‌شده را بررسی می‌کند')
                  : undefined
              }
              onClick={() => ctx.doAct('join_test')}
            >
              {L('Test channels', 'تست کانال‌ها')}
            </Button>
            <SaveBar ctx={ctx} />
          </Space>
          {fa && <Typography.Text type="secondary">بعد از افزودن، «ذخیره» را بزنید تا در ربات اعمال شود.</Typography.Text>}
        </Space>
      </Card>
      <Card title={L('Report group & topics', 'گروه گزارش و تاپیک‌ها')}>
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          {grid(
            <>
              <Text ctx={ctx} k="report_chat" label={L('Report group (@name or ID)', 'گروه گزارش (@نام یا آیدی)')} ltr />
              {(['buy', 'ticket', 'error'] as const).map((k) => (
                <Field key={k} label={`${L('Topic', 'تاپیک')} ${k}`}>
                  <InputNumber {...localeNumberParserProps} value={Number(topics[k] ?? 0)} min={0} style={{ width: '100%' }} onChange={(v) => setTopic(k, v)} />
                </Field>
              ))}
            </>,
          )}
          <SaveBar ctx={ctx} />
        </Space>
      </Card>
    </Space>
  )
}

function Admins({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  const extras: number[] = ctx.shop.extra_admins ?? []
  return (
    <Card>
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <Descriptions size="small" column={1}>
          <Descriptions.Item label={L('Main admin', 'ادمین اصلی')}>
            {d.bot?.manager_connected ? `@${(d.bot.manager_username ?? '').replace(/^@/, '')} (${d.bot.admin_id})` : L('Not connected', 'وصل نیست')}
          </Descriptions.Item>
        </Descriptions>
        <Field label={L('Extra bot admins (Telegram IDs)', 'ادمین‌های اضافهٔ ربات (آیدی عددی)')}>
          <Select
            mode="tags"
            value={extras.map(String)}
            onChange={(v) => ctx.set({ extra_admins: v.map(Number).filter((n: number) => n > 0) })}
            style={{ width: '100%', maxWidth: 560 }}
            placeholder="123456789"
          />
        </Field>
        <Typography.Text type="secondary">
          {L(
            'Extra admins receive orders/tickets and manage inside the bot; backup and admin management stay with the main admin.',
            'ادمین‌های اضافه سفارش و تیکت می‌گیرند و داخل ربات مدیریت دارند؛ بکاپ و مدیریت ادمین‌ها فقط با ادمین اصلی است.',
          )}
        </Typography.Text>
        <SaveBar ctx={ctx} />
      </Space>
    </Card>
  )
}

function Education({ ctx }: { ctx: Ctx }) {
  const { L } = ctx
  const guides: any[] = ctx.shop.education ?? []
  const update = (i: number, patch: any) =>
    ctx.set({ education: guides.map((g, j) => (j === i ? { ...g, ...patch } : g)) })
  return (
    <Card>
      <Space orientation="vertical" size={14} style={{ width: '100%' }}>
        <Typography.Text type="secondary">
          {L('Guides appear in the bot menu under “Guides”.', 'آموزش‌ها در منوی ربات زیر «آموزش و راهنما» دیده می‌شوند.')}
        </Typography.Text>
        {guides.map((g, i) => (
          <Card key={i} size="small">
            <Space orientation="vertical" size={10} style={{ width: '100%' }}>
              <Space wrap>
                <Input value={g.title} onChange={(e) => update(i, { title: e.target.value })} placeholder={L('Title', 'عنوان')} style={{ width: '100%', maxWidth: 280 }} />
                <Switch checked={g.enabled !== false} onChange={(v) => update(i, { enabled: v })} aria-label={`${L('Guide enabled', 'فعال بودن آموزش')}: ${g.title || i + 1}`} />
                <Button danger size="small" onClick={() => ctx.set({ education: guides.filter((_, j) => j !== i) })}>
                  {L('Delete', 'حذف')}
                </Button>
              </Space>
              <Input.TextArea value={g.body} rows={4} onChange={(e) => update(i, { body: e.target.value })} placeholder={L('Guide text…', 'متن آموزش…')} />
            </Space>
          </Card>
        ))}
        <Space wrap>
          <Button onClick={() => ctx.set({ education: [...guides, { title: '', body: '', enabled: true }] })}>
            {L('Add guide', 'افزودن آموزش')}
          </Button>
          <SaveBar ctx={ctx} />
        </Space>
      </Space>
    </Card>
  )
}

const FEATURES: Array<[string, string, string]> = [
  ['rules', 'Rules gate', 'قوانین اجباری'],
  ['trial', 'Free trial', 'تست رایگان'],
  ['referral', 'Referral', 'زیرمجموعه‌گیری'],
  ['wallet', 'Wallet', 'کیف پول'],
  ['tickets', 'Tickets', 'تیکت‌ها'],
  ['miniapp', 'Mini-app', 'مینی‌اپ'],
  ['new_user_notify', 'New-user notify', 'اطلاع کاربر جدید'],
  ['support', 'Support', 'پشتیبانی'],
]
const REACTION_SECTIONS: Array<[string, string, string]> = [
  ['start', 'Start', 'شروع'],
  ['buy', 'Buy', 'خرید'],
  ['mysubs', 'My subscriptions', 'اشتراک‌های من'],
  ['wallet', 'Wallet', 'کیف پول'],
  ['support', 'Support', 'پشتیبانی'],
  ['message', 'Any message', 'هر پیام'],
]

// EffectPicker: per-section Telegram message effect, chosen from
// the full official animated-effect list (122) plus off/default,
// with search, category filter and a live preview. Premium effects
// may be refused for a non-Premium bot owner; the bot then sends
// the same message without the effect.
function EffectPicker({ ctx }: { ctx: Ctx }) {
  const { L, fa } = ctx
  const effects: Record<string, string> = ctx.shop.message_effects ?? {}
  const [q, setQ] = useState('')
  const [cat, setCat] = useState('')
  const ql = q.trim().toLowerCase()
  const visible = TELEGRAM_EFFECTS.filter(
    (e) =>
      (!cat || e.cat === cat) &&
      (!ql || e.fa.includes(q) || e.en.toLowerCase().includes(ql) || e.emoji.includes(q) || e.id.includes(q)),
  )
  const catLabel = (c: string) => (fa ? EFFECT_CATEGORIES[c] : EFFECT_CATEGORIES_EN[c] ?? c)
  const itemLabel = (e: (typeof TELEGRAM_EFFECTS)[number]) =>
    `${e.emoji} ${fa ? e.fa : e.en} · ${catLabel(e.cat)}${e.free ? '' : ' · Premium'}`
  const setEffect = (section: string, v: string) => {
    const next = { ...effects }
    if (v === '__default') delete next[section]
    else next[section] = v
    ctx.set({ message_effects: next })
  }
  return (
    <>
      <Typography.Text strong>{L('Message effects (per section)', 'افکت پیام تلگرام (برای هر بخش)')}</Typography.Text>
      <Typography.Text type="secondary">
        {L(
          'Default: fire on the main menu, off elsewhere. Premium effects need Telegram Premium on the bot owner account; if Telegram refuses one, the message is sent without the effect.',
          'پیش‌فرض: منوی اصلی 🔥 آتش و بقیهٔ بخش‌ها خاموش. افکت‌های پریمیوم به تلگرام پریمیوم صاحب ربات نیاز دارند؛ اگر تلگرام رد کند، پیام بدون افکت ارسال می‌شود.',
        )}
      </Typography.Text>
      <Space wrap>
        <Input.Search
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onSearch={(v) => setQ(v)}
          onPressEnter={(e) => e.preventDefault()}
          placeholder={L('Search effects…', 'جست‌وجوی افکت…')}
          aria-label={L('Search effects', 'جست‌وجوی افکت')}
          style={{ width: 220 }}
        />
        <Select
          value={cat}
          onChange={setCat}
          style={{ width: 180 }}
          aria-label={L('Effect category', 'دسته‌بندی افکت')}
          options={[
            { value: '', label: L('All categories', 'همهٔ دسته‌ها') },
            ...Object.keys(EFFECT_CATEGORIES).map((k) => ({ value: k, label: catLabel(k) })),
          ]}
        />
        <Typography.Text type="secondary">
          {visible.length} / {TELEGRAM_EFFECTS.length}
        </Typography.Text>
      </Space>
      {grid(
        <>
          {EFFECT_SECTIONS.map(([k, en, faText]) => {
            const stored = effects[k]
            const value = stored === undefined ? '__default' : stored
            const current =
              stored && stored !== 'off'
                ? TELEGRAM_EFFECTS.find((e) => e.id === stored)
                : stored === undefined && k === 'main_menu'
                  ? TELEGRAM_EFFECTS[0]
                  : undefined
            return (
              <Field key={k} label={fa ? faText : en}>
                <Space orientation="vertical" size={4} style={{ width: '100%' }}>
                  <Select
                    value={value}
                    onChange={(v) => setEffect(k, v)}
                    style={{ width: '100%' }}
                    showSearch
                    optionFilterProp="label"
                    aria-label={`${L('Message effect', 'افکت پیام')}: ${fa ? faText : en}`}
                    options={[
                      {
                        value: '__default',
                        label:
                          k === 'main_menu'
                            ? L('Default (🔥 Fire)', 'پیش‌فرض (🔥 آتش)')
                            : L('Default (off)', 'پیش‌فرض (خاموش)'),
                      },
                      { value: 'off', label: L('Off', 'خاموش') },
                      // The current selection stays visible even
                      // when the search/category filter excludes
                      // it — a filtered select must never look
                      // empty or lose the chosen value.
                      ...(current && stored && stored !== 'off' && !visible.some((e) => e.id === current.id)
                        ? [{ value: current.id, label: itemLabel(current) }]
                        : []),
                      ...visible.map((e) => ({ value: e.id, label: itemLabel(e) })),
                    ]}
                  />
                  <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
                    {current
                      ? `${L('Preview', 'پیش‌نمایش')}: ${current.emoji} ${fa ? current.fa : current.en}${current.free ? '' : ' · Premium'}`
                      : `${L('Preview', 'پیش‌نمایش')}: ${L('no effect', 'بدون افکت')}`}
                  </Typography.Text>
                </Space>
              </Field>
            )
          })}
        </>,
      )}
    </>
  )
}

// ReactionPicker: the full ReactionTypeEmoji list (73) with search,
// category filter, Persian names and preview.
function ReactionPicker({ ctx }: { ctx: Ctx }) {
  const { L, fa } = ctx
  const reactions: Record<string, string> = ctx.shop.reactions ?? {}
  const [q, setQ] = useState('')
  const [cat, setCat] = useState('')
  const ql = q.trim().toLowerCase()
  const visible = TELEGRAM_REACTIONS.filter(
    (r) =>
      (!cat || r.cat === cat) &&
      (!ql || r.fa.includes(q) || r.en.toLowerCase().includes(ql) || r.emoji.includes(q)),
  )
  const catLabel = (c: string) => (fa ? EFFECT_CATEGORIES[c] : EFFECT_CATEGORIES_EN[c] ?? c)
  const itemLabel = (r: (typeof TELEGRAM_REACTIONS)[number]) =>
    `${r.emoji} ${fa ? r.fa : r.en} · ${catLabel(r.cat)}`
  return (
    <>
      <Typography.Text strong>{L('Reactions on user messages', 'ری‌اکشن ربات روی پیام کاربر')}</Typography.Text>
      <Space wrap>
        <Input.Search
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onSearch={(v) => setQ(v)}
          onPressEnter={(e) => e.preventDefault()}
          placeholder={L('Search reactions…', 'جست‌وجوی ری‌اکشن…')}
          aria-label={L('Search reactions', 'جست‌وجوی ری‌اکشن')}
          style={{ width: 220 }}
        />
        <Select
          value={cat}
          onChange={setCat}
          style={{ width: 180 }}
          aria-label={L('Reaction category', 'دسته‌بندی ری‌اکشن')}
          options={[
            { value: '', label: L('All categories', 'همهٔ دسته‌ها') },
            ...Object.keys(EFFECT_CATEGORIES).map((k) => ({ value: k, label: catLabel(k) })),
          ]}
        />
        <Typography.Text type="secondary">
          {visible.length} / {TELEGRAM_REACTIONS.length}
        </Typography.Text>
      </Space>
      {grid(
        <>
          {REACTION_SECTIONS.map(([k, en, faText]) => {
            const current = TELEGRAM_REACTIONS.find((r) => r.emoji === reactions[k])
            return (
              <Field key={k} label={fa ? faText : en}>
                <Space orientation="vertical" size={4} style={{ width: '100%' }}>
                  <Select
                    value={reactions[k] ?? ''}
                    onChange={(v) => ctx.set({ reactions: { ...reactions, [k]: v } })}
                    style={{ width: '100%' }}
                    showSearch
                    optionFilterProp="label"
                    aria-label={`${L('Reaction', 'ری‌اکشن')}: ${fa ? faText : en}`}
                    options={[
                      { value: '', label: L('None', 'هیچ‌کدام') },
                      ...(current && !visible.some((r) => r.emoji === current.emoji)
                        ? [{ value: current.emoji, label: itemLabel(current) }]
                        : []),
                      ...visible.map((r) => ({ value: r.emoji, label: itemLabel(r) })),
                    ]}
                  />
                  <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
                    {current
                      ? `${L('Preview', 'پیش‌نمایش')}: ${current.emoji} ${fa ? current.fa : current.en}`
                      : `${L('Preview', 'پیش‌نمایش')}: ${L('no reaction', 'بدون ری‌اکشن')}`}
                  </Typography.Text>
                </Space>
              </Field>
            )
          })}
        </>,
      )}
    </>
  )
}

function Features({ ctx }: { ctx: Ctx }) {
  const { L, fa } = ctx
  const features = ctx.shop.features ?? {}
  return (
    <Card>
      <Space orientation="vertical" size={16} style={{ width: '100%' }}>
        <Row gutter={[16, 12]}>
          {FEATURES.map(([k, en, faText]) => (
            <Col key={k} xs={12} md={6}>
              <Space>
                <Switch
                  checked={features[k] !== false}
                  onChange={(v) => ctx.set({ features: { ...features, [k]: v } })}
                  aria-label={fa ? faText : en}
                />
                <span>{fa ? faText : en}</span>
              </Space>
            </Col>
          ))}
        </Row>
        {grid(
          <>
            <Num ctx={ctx} k="antispam_max" label={L('Antispam: max messages', 'آنتی‌اسپم: سقف پیام')} min={0} />
            <Num ctx={ctx} k="antispam_window" label={L('Antispam: window (seconds)', 'آنتی‌اسپم: بازه (ثانیه)')} min={0} />
          </>,
        )}
        <EffectPicker ctx={ctx} />
        <ReactionPicker ctx={ctx} />
        <SaveBar ctx={ctx} />
      </Space>
    </Card>
  )
}

function Tools({ ctx }: { ctx: Ctx }) {
  const { d, L } = ctx
  const { message } = App.useApp()
  const [restoreText, setRestoreText] = useState('')
  const [backupBusy, setBackupBusy] = useState(false)
  const [reauthFor, setReauthFor] = useState<{
    title: string
    danger?: boolean
    run: (r: Reauth) => Promise<void>
  } | null>(null)
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <Card title={L('Bot settings backup', 'بکاپ تنظیمات ربات')}>
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <Typography.Text type="secondary">
            {L(
              'Settings, plans, coupons and admins — no bot token or gateway secrets. Orders and wallets are untouched on restore.',
              'تنظیمات، پلن‌ها، کدهای تخفیف و ادمین‌ها — بدون توکن ربات و رمز درگاه‌ها. سفارش و کیف پول هنگام بازگردانی دست نمی‌خورد.',
            )}
          </Typography.Text>
          <Space wrap>
            <Button
              type="primary"
              loading={backupBusy}
              disabled={backupBusy}
              onClick={() => {
                if (backupBusy) return
                setReauthFor({
                  title: L('Download backup', 'دانلود بکاپ'),
                  run: async (r) => {
                    setBackupBusy(true)
                    try {
                      const res = await post<{ result: any }>('/api/sales-panel', {
                        action: 'backup_export',
                        data: { ...r },
                      })
                      downloadBlob(new Blob([JSON.stringify(res.result, null, 2)], { type: 'application/json' }), 'rmd-sales-backup.json')
                    } finally {
                      setBackupBusy(false)
                    }
                  },
                })
              }}
            >
              {L('Download backup', 'دانلود بکاپ')}
            </Button>
            <Upload
              accept=".json,application/json"
              showUploadList={false}
              beforeUpload={async (file) => {
                if (file.size > 2 * 1024 * 1024) {
                  void message.error(L('Max 2 MiB', 'حداکثر ۲ مگابایت'))
                  return false
                }
                setRestoreText(await file.text())
                return false
              }}
            >
              <Button>{L('Load restore file', 'خواندن فایل بازگردانی')}</Button>
            </Upload>
            <Popconfirm
              title={L('Restore settings from this file?', 'تنظیمات از این فایل بازگردانده شود؟')}
              okText={L('Restore', 'بازگردانی')}
              cancelText={L('Cancel', 'انصراف')}
              okButtonProps={{ danger: true, loading: ctx.busy, disabled: ctx.busy }}
              onConfirm={() => {
                let parsed: Record<string, unknown>
                try {
                  parsed = JSON.parse(restoreText)
                } catch {
                  void message.error(L('Invalid JSON file', 'فایل JSON معتبر نیست'))
                  return
                }
                setReauthFor({
                  title: L('Restore settings from this file?', 'تنظیمات از این فایل بازگردانده شود؟'),
                  danger: true,
                  run: async (r) => { await ctx.actAsync('backup_restore', { ...parsed, confirm: true, ...r }) },
                })
              }}
            >
              <Button danger loading={ctx.busy} disabled={!restoreText || ctx.busy}>
                {L('Restore', 'بازگردانی')}
              </Button>
            </Popconfirm>
          </Space>
          <Button
            onClick={async () => {
              try {
                await post('/api/settings/bot/test', {})
                void message.success(L('Bot connection OK', 'اتصال ربات برقرار است'))
              } catch (e) {
                void message.error(errText(e, L('Failed', 'انجام نشد')))
              }
            }}
          >
            {L('Test bot connection', 'تست اتصال ربات')}
          </Button>
        </Space>
      </Card>
      <Card title={L('Recent orders (log)', 'سفارش‌های اخیر (لاگ)')}>
        <Space orientation="vertical" size={6} style={{ width: '100%' }}>
          {d.orders.slice(0, 10).map((o: any) => (
            <div key={o.id} style={{ display: 'flex', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
              <code dir="ltr">{o.id.slice(0, 8)}</code>
              <span>
                {statusLabel(ctx.fa, o.kind)} · {fmt(ctx.fa, o.price)} · {statusLabel(ctx.fa, o.status)}
              </span>
              <span>{date(ctx.fa, o.created_at)}</span>
            </div>
          ))}
          {d.bot?.last_error && <Alert type="error" showIcon title={friendlyApiError(d.bot.last_error)} />}
        </Space>
      </Card>
      <ReauthModal
        open={!!reauthFor}
        danger={reauthFor?.danger}
        title={reauthFor?.title ?? ''}
        body={L(
          'Backup actions need your current password (and the two-factor code when it is on).',
          'برای کارهای بکاپ، رمز فعلی‌تان لازم است (و کد دومرحله‌ای اگر فعال باشد).',
        )}
        okText={L('Confirm', 'تأیید')}
        onCancel={() => setReauthFor(null)}
        onSubmit={async (r) => {
          if (!reauthFor) return
          await reauthFor.run(r)
          setReauthFor(null)
        }}
      />
    </Space>
  )
}

const TEXT_CATALOG: Array<[string, string, string]> = [
  ['pause_message', 'Pause message', 'پیام توقف فروش'],
  ['buy_intro', 'Buy intro', 'مقدمهٔ خرید'],
  ['renew_intro', 'Renew intro', 'مقدمهٔ تمدید'],
  ['trial_intro', 'Trial intro', 'مقدمهٔ تست'],
  ['wallet_intro', 'Wallet intro', 'مقدمهٔ کیف پول'],
  ['mysubs_intro', 'My subscriptions intro', 'مقدمهٔ اشتراک‌های من'],
  ['orders_intro', 'Orders intro', 'مقدمهٔ سفارش‌ها'],
  ['education_intro', 'Education intro', 'مقدمهٔ آموزش'],
  ['referral_intro', 'Referral intro', 'مقدمهٔ زیرمجموعه‌گیری'],
  ['panel_intro', 'Panel intro', 'مقدمهٔ پنل'],
  ['trust_intro', 'Trust intro', 'مقدمهٔ کانال اعتماد'],
  ['delivery_footer', 'Delivery footer', 'پانویس تحویل'],
  ['menu_dns_text', 'DNS section menu text', 'متن بخش خرید اشتراک DNS'],
  ['menu_panel_text', 'Panel section menu text', 'متن بخش خرید پنل'],
]

function Texts({ ctx }: { ctx: Ctx }) {
  const { L, fa } = ctx
  const [q, setQ] = useState('')
  const texts = ctx.shop.texts ?? {}
  const rows = TEXT_CATALOG.filter(([k, en, faText]) => !q || k.includes(q) || en.toLowerCase().includes(q.toLowerCase()) || faText.includes(q))
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <SalesBotSection part="texts" />
      <Card title={L('Section texts', 'متن‌های بخش‌ها')}>
        <Space orientation="vertical" size={14} style={{ width: '100%' }}>
          <Input.Search value={q} onChange={(e) => setQ(e.target.value)} aria-label={L('Search texts', 'جست‌وجو در متن‌ها')} placeholder={L('Search texts…', 'جست‌وجو در متن‌ها…')} style={{ maxWidth: 360 }} />
          {grid(
            <>
              {rows.map(([k, en, faText]) => (
                <Field key={k} label={fa ? faText : en}>
                  <Input.TextArea
                    value={texts[k] ?? ''}
                    rows={2}
                    onChange={(e) => ctx.set({ texts: { ...texts, [k]: e.target.value } })}
                    placeholder={L('Default', 'پیش‌فرض')}
                  />
                  <Space size={4}>
                    <Button size="small" type="text" onClick={() => ctx.set({ texts: { ...texts, [k]: '' } })}>
                      {L('Reset', 'بازگردانی پیش‌فرض')}
                    </Button>
                  </Space>
                </Field>
              ))}
              <Text ctx={ctx} k="donate_url" label={L('Donate URL', 'لینک حمایت مالی')} ltr />
            </>,
          )}
          <SaveBar ctx={ctx} />
        </Space>
      </Card>
    </Space>
  )
}

const MENU_ITEMS: Array<[string, string, string]> = [
  ['miniapp', 'Mini-app', 'مینی‌اپ'],
  ['buy', 'Buy DNS subscription', 'خرید اشتراک DNS'],
  ['mysubs', 'My subscriptions', 'اشتراک‌های من'],
  ['trial', 'Free trial', 'تست رایگان'],
  ['panel', 'Panel', 'پنل نمایندگی'],
  ['wallet', 'Wallet & charge', 'کیف پول و شارژ'],
  ['referral', 'Referral', 'زیرمجموعه‌گیری'],
  ['education', 'Guides', 'آموزش و راهنما'],
  ['support', 'Support', 'پشتیبانی'],
  ['faq', 'FAQ', 'سؤالات متداول'],
  ['trust', 'Trust channel', 'کانال اعتماد'],
  ['donate', 'Donate', 'حمایت مالی'],
  ['language', 'Language', 'زبان'],
]
const PROFILE_ITEMS: Array<[string, string, string]> = [
  ['id', 'ID', 'آیدی'],
  ['referral_code', 'Referral code', 'کد دعوت'],
  ['username', 'Username', 'نام کاربری'],
  ['subs', 'Subscriptions', 'اشتراک‌ها'],
  ['orders', 'Orders', 'سفارش‌ها'],
  ['invited', 'Invitees', 'زیرمجموعه‌ها'],
  ['balance', 'Balance', 'موجودی'],
  ['transactions', 'Transactions', 'تراکنش‌ها'],
]

function LayoutPage({ ctx, kind, hideSave }: { ctx: Ctx; kind: 'menu' | 'profile'; hideSave?: boolean }) {
  const { L, fa } = ctx
  const items = kind === 'menu' ? MENU_ITEMS : PROFILE_ITEMS
  const layoutKey = kind === 'menu' ? 'menu_layout' : 'profile_layout'
  const layout = ctx.shop[layoutKey] ?? {}
  // Silently drop unknown keys from a stored layout (e.g. the
  // removed pricing button) so an old layout never breaks or
  // resurrects a dead entry.
  const known = new Set(items.map(([k]) => k))
  const storedOrder: string[] = (layout.order ?? []).filter((k: string) => known.has(k))
  const order: string[] = storedOrder.length ? storedOrder : items.map(([k]) => k)
  const hidden: string[] = (layout.hidden ?? []).filter((k: string) => known.has(k))
  const labelOf = (k: string) => {
    const it = items.find(([x]) => x === k)
    return it ? (fa ? it[2] : it[1]) : k
  }
  const move = (i: number, dir: -1 | 1) => {
    const next = [...order]
    const j = i + dir
    if (j < 0 || j >= next.length) return
    ;[next[i], next[j]] = [next[j], next[i]]
    ctx.set({ [layoutKey]: { ...layout, order: next } })
  }
  const toggle = (k: string, show: boolean) =>
    ctx.set({
      [layoutKey]: {
        ...layout,
        order,
        hidden: show ? hidden.filter((x) => x !== k) : [...hidden, k],
      },
    })
  const visible = order.filter((k) => !hidden.includes(k))
  const cols = layout.columns ?? 2
  const sectionRows: string[][] = [
    ['buy'],
    ['mysubs', 'wallet'],
    ['support', 'trial'],
    ['panel'],
    ['education', 'faq'],
    ['referral'],
    ['miniapp'],
    ['language'],
  ]
  return (
    <Card>
      <Space orientation="vertical" size={14} style={{ width: '100%' }}>
        {kind === 'menu' && (
          <Typography.Text type="secondary">
            {L(
              'The main menu has two fixed sections (DNS subscription by default, panel section one tap away; reseller bots show only the subscription section). A stored legacy order/columns value is kept but no longer reshuffles these rows; hidden items and button styles still apply.',
              'منوی اصلی دو بخش ثابت دارد (پیش‌فرض بخش خرید اشتراک DNS و بخش خرید پنل با یک لمس؛ ربات نماینده فقط بخش اشتراک را نشان می‌دهد). ترتیب/ستون ذخیره‌شدهٔ قدیمی حفظ می‌شود ولی دیگر این ردیف‌ها را جابه‌جا نمی‌کند؛ آیتم‌های مخفی و استایل دکمه‌ها همچنان اعمال می‌شوند.',
            )}
          </Typography.Text>
        )}
        {kind === 'menu' && (
          <Field label={L('Columns', 'تعداد ستون')}>
            <Select
              value={cols}
              onChange={(v) => ctx.set({ [layoutKey]: { ...layout, order, columns: v } })}
              style={{ width: 140 }}
              options={[1, 2, 3].map((n) => ({ value: n, label: String(n) }))}
            />
          </Field>
        )}
        {order.map((k, i) => (
          <div key={k} style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <span style={{ flex: 1 }}>{labelOf(k)}</span>
            <Button size="small" onClick={() => move(i, -1)}>
              ↑
            </Button>
            <Button size="small" onClick={() => move(i, 1)}>
              ↓
            </Button>
            <Switch checked={!hidden.includes(k)} onChange={(v) => toggle(k, v)} aria-label={labelOf(k)} />
          </div>
        ))}
        <div>
          <Typography.Text type="secondary">{L('Live preview', 'پیش‌نمایش زنده')}</Typography.Text>
          {kind === 'menu' && (
            <div style={{ display: 'grid', gap: 8, marginTop: 8, maxWidth: 520 }}>
              {sectionRows.map((row, ri) => (
                <div key={ri} style={{ display: 'grid', gridTemplateColumns: `repeat(${row.length}, 1fr)`, gap: 8 }}>
                  {row
                    .filter((k) => !hidden.includes(k))
                    .map((k) => (
                      <div
                        key={k}
                        style={{
                          border: '1px solid rgba(148,163,184,0.4)',
                          borderRadius: 10,
                          padding: '8px 10px',
                          textAlign: 'center',
                        }}
                      >
                        {k === 'buy' ? '⚡ ' : ''}
                        {labelOf(k)}
                      </div>
                    ))}
                </div>
              ))}
            </div>
          )}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: `repeat(${kind === 'menu' ? cols : 1}, 1fr)`,
              gap: 8,
              marginTop: 8,
              maxWidth: 520,
            }}
          >
            {visible.map((k) => (
              <div
                key={k}
                style={{
                  border: '1px solid rgba(148,163,184,0.4)',
                  borderRadius: 10,
                  padding: '8px 10px',
                  textAlign: 'center',
                  background: ctx.shop.button_styles?.[k] === 'primary' ? '#2563eb' : ctx.shop.button_styles?.[k] === 'success' ? '#16a34a' : ctx.shop.button_styles?.[k] === 'danger' ? '#dc2626' : undefined,
                  color: ctx.shop.button_styles?.[k] ? '#fff' : undefined,
                }}
              >
                {labelOf(k)}
              </div>
            ))}
          </div>
        </div>
        {!hideSave && <SaveBar ctx={ctx} />}
      </Space>
    </Card>
  )
}

function CustomMenu({ ctx }: { ctx: Ctx }) {
  const { L } = ctx
  const buttons: any[] = ctx.shop.custom_buttons ?? []
  const update = (i: number, patch: any) =>
    ctx.set({ custom_buttons: buttons.map((b, j) => (j === i ? { ...b, ...patch } : b)) })
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <LayoutPage ctx={ctx} kind="menu" hideSave />
      <Card title={L('Custom buttons', 'دکمه‌های سفارشی')}>
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          {buttons.map((b, i) => (
            <Space key={i} wrap>
              <Input value={b.label} onChange={(e) => update(i, { label: e.target.value })} placeholder={L('Label', 'برچسب')} style={{ width: '100%', maxWidth: 200 }} />
              <Input dir="ltr" value={b.url ?? ''} onChange={(e) => update(i, { url: e.target.value })} placeholder="https://…" style={{ width: '100%', maxWidth: 240 }} />
              <Input value={b.text ?? ''} onChange={(e) => update(i, { text: e.target.value })} placeholder={L('Or reply text', 'یا متن پاسخ')} style={{ width: '100%', maxWidth: 240 }} />
              <Switch checked={b.enabled !== false} onChange={(v) => update(i, { enabled: v })} aria-label={`${L('Button enabled', 'فعال بودن دکمه')}: ${b.label || i + 1}`} />
              <Button danger size="small" onClick={() => ctx.set({ custom_buttons: buttons.filter((_, j) => j !== i) })}>
                {L('Delete', 'حذف')}
              </Button>
            </Space>
          ))}
          <Space wrap>
            <Button onClick={() => ctx.set({ custom_buttons: [...buttons, { label: '', url: '', text: '', enabled: true }] })}>
              {L('Add button', 'افزودن دکمه')}
            </Button>
            <SaveBar ctx={ctx} />
          </Space>
        </Space>
      </Card>
    </Space>
  )
}

const STYLE_OPTIONS = (L: Ctx['L']) => [
  { value: '', label: L('Default', 'پیش‌فرض') },
  { value: 'primary', label: L('Primary (blue)', 'اصلی (آبی)') },
  { value: 'success', label: L('Success (green)', 'موفق (سبز)') },
  { value: 'danger', label: L('Danger (red)', 'خطر (قرمز)') },
]

function Colors({ ctx }: { ctx: Ctx }) {
  const { L, fa } = ctx
  const styles = ctx.shop.button_styles ?? {}
  return (
    <Card>
      <Space orientation="vertical" size={14} style={{ width: '100%' }}>
        <Field label={L('Global button style', 'استایل کلی دکمه‌ها')}>
          <Select
            value={ctx.shop.button_style ?? ''}
            onChange={(v) => ctx.set({ button_style: v })}
            style={{ width: '100%', maxWidth: 240 }}
            options={STYLE_OPTIONS(L)}
          />
        </Field>
        {grid(
          <>
            {MENU_ITEMS.map(([k, en, faText]) => (
              <Field key={k} label={fa ? faText : en}>
                <Select
                  value={styles[k] ?? ''}
                  onChange={(v) => ctx.set({ button_styles: { ...styles, [k]: v } })}
                  style={{ width: '100%' }}
                  options={STYLE_OPTIONS(L)}
                />
              </Field>
            ))}
          </>,
        )}
        <SaveBar ctx={ctx} />
      </Space>
    </Card>
  )
}

function ImageField({ ctx, k, label }: { ctx: Ctx; k: string; label: string }) {
  const { L, message } = { L: ctx.L, message: App.useApp().message }
  const value: string = ctx.shop[k] ?? ''
  return (
    <Field label={label} help={L('PNG/JPG/WebP up to ~600 KiB', 'PNG/JPG/WebP تا حدود ۶۰۰ کیلوبایت')}>
      <Space wrap>
        {value && <img src={value} alt="" width={56} height={56} style={{ objectFit: 'contain', borderRadius: 8 }} />}
        <Upload
          accept="image/png,image/jpeg,image/webp"
          showUploadList={false}
          beforeUpload={async (file) => {
            if (file.size > 600 * 1024) {
              void message.error(L('Max ~600 KiB', 'حداکثر حدود ۶۰۰ کیلوبایت'))
              return false
            }
            const reader = new FileReader()
            reader.onload = () => ctx.set({ [k]: String(reader.result) })
            reader.readAsDataURL(file)
            return false
          }}
        >
          <Button>{L('Upload', 'آپلود')}</Button>
        </Upload>
        {value && (
          <Button danger onClick={() => ctx.set({ [k]: '' })}>
            {L('Remove', 'حذف')}
          </Button>
        )}
      </Space>
    </Field>
  )
}

function Look({ ctx }: { ctx: Ctx }) {
  const { L } = ctx
  return (
    <Card>
      <Space orientation="vertical" size={16} style={{ width: '100%' }}>
        {grid(
          <>
            <Field label={L('Accent color (mini-app)', 'رنگ تأکیدی (مینی‌اپ)')}>
              <Space>
                <Input
                  type="color"
                  value={ctx.shop.accent_color || '#22d3ee'}
                  onChange={(e) => ctx.set({ accent_color: e.target.value })}
                  style={{ width: 64, padding: 2 }}
                />
                <code dir="ltr">{ctx.shop.accent_color || '#22d3ee'}</code>
              </Space>
            </Field>
            <ImageField ctx={ctx} k="logo_data" label={L('Bot logo', 'لوگوی ربات')} />
            <ImageField ctx={ctx} k="panel_logo_data" label={L('Panel / mini-app logo', 'لوگوی پنل و مینی‌اپ')} />
          </>,
        )}
        <SaveBar ctx={ctx} />
      </Space>
    </Card>
  )
}

function Misc({ ctx }: { ctx: Ctx }) {
  const { L } = ctx
  return (
    <Card>
      <Space orientation="vertical" size={14} style={{ width: '100%' }}>
        <Toggle ctx={ctx} k="misc_receipt_to_topic" label={L('Send order notices to report topic', 'ارسال اعلان سفارش به تاپیک گروه گزارش')} />
        <Toggle ctx={ctx} k="misc_get_link_button" label={L('Show “get subscription link” button', 'نمایش دکمهٔ دریافت لینک اشتراک')} def />
        <Toggle ctx={ctx} k="misc_show_errors" label={L('Show recent errors in bot admin', 'نمایش خطاهای اخیر در مدیریت ربات')} />
        <SaveBar ctx={ctx} />
      </Space>
    </Card>
  )
}

function Trust({ ctx }: { ctx: Ctx }) {
  const { L } = ctx
  return (
    <Card>
      <Space orientation="vertical" size={14} style={{ width: '100%' }}>
        <Toggle ctx={ctx} k="trust_enabled" label={L('Trust channel enabled', 'کانال اعتماد فعال')} />
        {grid(
          <>
            <Text ctx={ctx} k="trust_chat" label={L('Channel (@name or ID)', 'کانال (@نام یا آیدی)')} ltr />
            <Text ctx={ctx} k="trust_title" label={L('Button title', 'عنوان دکمه')} />
            <Text ctx={ctx} k="trust_link" label={L('Channel link', 'لینک کانال')} ltr />
          </>,
        )}
        <Space wrap size={20}>
          <Toggle ctx={ctx} k="trust_post_purchases" label={L('Post anonymous successful purchases', 'انتشار خرید موفق ناشناس')} def />
          <Toggle ctx={ctx} k="trust_show_button" label={L('Show channel button in menu/mini-app', 'نمایش دکمهٔ کانال در منو و مینی‌اپ')} def />
        </Space>
        <SaveBar ctx={ctx} />
      </Space>
    </Card>
  )
}

const BANNER_SECTIONS: Array<[string, string, string]> = [
  ['start', 'Start', 'شروع'],
  ['buy', 'Buy', 'خرید'],
  ['renew', 'Renew', 'تمدید'],
  ['trial', 'Trial', 'تست'],
  ['mysubs', 'My subscriptions', 'اشتراک‌های من'],
  ['wallet', 'Wallet', 'کیف پول'],
  ['referral', 'Referral', 'زیرمجموعه‌گیری'],
  ['education', 'Education', 'آموزش'],
  ['support', 'Support', 'پشتیبانی'],
  ['faq', 'FAQ', 'سؤالات متداول'],
  ['orders', 'Orders', 'سفارش‌ها'],
  ['rules', 'Rules', 'قوانین'],
  ['panel', 'Panel', 'پنل'],
  ['trust', 'Trust', 'اعتماد'],
]

function Banners({ ctx }: { ctx: Ctx }) {
  const { L, fa } = ctx
  const banners = ctx.shop.section_banners ?? {}
  return (
    <Card>
      <Space orientation="vertical" size={16} style={{ width: '100%' }}>
        <Typography.Text type="secondary">
          {L('Section banners are sent as a photo when the buyer opens that section.', 'بنر هر بخش هنگام باز شدن آن بخش به‌صورت عکس برای خریدار ارسال می‌شود.')}
        </Typography.Text>
        {grid(
          <>
            {BANNER_SECTIONS.map(([k, en, faText]) => (
              <BannerField
                key={k}
                ctx={ctx}
                label={fa ? faText : en}
                value={banners[k] ?? ''}
                onChange={(v) => ctx.set({ section_banners: { ...banners, [k]: v } })}
              />
            ))}
          </>,
        )}
        <SaveBar ctx={ctx} />
      </Space>
    </Card>
  )
}

function BannerField({ ctx, label, value, onChange }: { ctx: Ctx; label: string; value: string; onChange: (v: string) => void }) {
  const { L } = ctx
  const { message } = App.useApp()
  return (
    <Field label={label}>
      <Space wrap>
        {value && <img src={value} alt="" width={72} height={44} style={{ objectFit: 'cover', borderRadius: 8 }} />}
        <Upload
          accept="image/png,image/jpeg,image/webp"
          showUploadList={false}
          beforeUpload={async (file) => {
            if (file.size > 600 * 1024) {
              void message.error(L('Max ~600 KiB', 'حداکثر حدود ۶۰۰ کیلوبایت'))
              return false
            }
            const reader = new FileReader()
            reader.onload = () => onChange(String(reader.result))
            reader.readAsDataURL(file)
            return false
          }}
        >
          <Button size="small">{L('Upload', 'آپلود')}</Button>
        </Upload>
        {value && (
          <Button size="small" danger onClick={() => onChange('')}>
            {L('Remove', 'حذف')}
          </Button>
        )}
      </Space>
    </Field>
  )
}

// Keep the admin base referenced for deep links from readiness checks.
export const _adminBase = ADMIN_BASE
export const _salesHref = salesHref
