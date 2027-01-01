import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert, App, Button, Card, Form, Input, InputNumber, Modal, Popconfirm,
  Radio, Select, Space, Switch, Table, Tag, Typography,
} from 'antd'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { post, request } from '../api/client'
import { LoadError } from '../components/ui'
import CapInput from '../components/CapInput'
import CopyButton from '../components/CopyButton'
import { PANEL_PRODUCT_LIMITS, panelModelLabel, resellerTerm, type PanelBillingMode } from '../lib/panelModels'
import { copyText, useRole, useSeedOnStoredChange } from '../lib/panel'
import {
  isFreshReinstallView, isReinstallActive, nodeReinstallCommand, nodeReinstallRequest,
  nodeReinstallView, nodeTokenState, type NodeReinstallFields, type NodeReinstallPhase,
  type NodeReinstallView,
} from '../lib/nodeReinstall'
import {
  isBenchmarkActive, nodeBenchmarkRequest, nodeBenchmarkView,
  type NodeBenchmarkFields, type NodeBenchmarkState, type NodeBenchmarkUpstream,
} from '../lib/nodeBenchmark'
import { acmeStatusLabel, fmtDate, fmtNum, fmtUnixDateTime, localeNumberProps } from '../lib/locale'

// Master pages: resellers (multi-tenant panels + PAYG wallet) and
// nodes (gateways joined outbound-only + logical nodes), mirroring
// the host panel sections. Management is admin-only on the server.

const fa = (lang: string) => lang.startsWith('fa')
const L = (f: boolean, faText: string, enText: string) => (f ? faText : enText)

// User-cap usage text shared by the reseller list and the edit form:
// "3 of 10 users", or the current count with an unlimited cap
// (max_users 0 = unlimited, PAYG panels included).
export const userCapText = (f: boolean, users: number, maxUsers?: number) =>
  maxUsers && maxUsers > 0
    ? L(f, `${fmtNum(f, users)} از ${fmtNum(f, maxUsers)} کاربر`, `${fmtNum(f, users)} of ${fmtNum(f, maxUsers)} users`)
    : L(f, `${fmtNum(f, users)} کاربر (نامحدود)`, `${fmtNum(f, users)} users (unlimited)`)

// A user cap is a non-negative integer; anything else is a clear
// form error, never a silent conversion to 0/unlimited.
export const userCapRule = (f: boolean) => ({
  validator: (_: unknown, v: unknown) =>
    typeof v === 'number' && Number.isInteger(v) && v >= 0
      ? Promise.resolve()
      : Promise.reject(new Error(L(f, 'سقف کاربر باید عدد صحیح نامنفی باشد (۰ = نامحدود)', 'User cap must be a non-negative integer (0 = unlimited)'))),
})

interface WalletView {
  billing_mode: string
  balance_micro: number
  balance_toman: string
  suspended: boolean
  trial_ends_at: number
}
interface ResellerRow {
  id: string
  username: string
  name?: string
  brand_name?: string
  sub_domain?: string
  enabled: boolean
  max_users?: number
  node_mode: string
  allowed_node_ids?: string[]
  telegram_user_id?: string
  sub_theme_id?: string
  allowed_theme_ids?: string[]
  sub_locked?: boolean
  neon_color?: string
  expires_at?: number
  // A Manual panel's real term end (expires_at is zeroed for
  // manual); the list/form must read this, not expires_at.
  panel_offer_expires_at?: number
  traffic_cap_bytes?: number
  manual_traffic_used_bytes?: number
  billing_mode?: string
  has_bot_token: boolean
  bot_username?: string
  wallet?: WalletView
  users: number
  service_active: boolean
}
interface PaygSettings {
  display_dns_price: number
  fixed_hourly: number
  user_hourly: number
  min_charge: number
  panel_min_balance: number
  panel_default_node_mode: string
  sell_mode: string
  panel_sales_cap: number
  panel_max_users?: number
  panel_products_set?: boolean
}
interface LogicalNode {
  id: string
  gateway_id: string
  tenant_id: string
  name: string
  enabled: boolean
  plan: string
  usage_bytes?: number
  last_client_count?: number
  is_internal?: boolean
}
interface RecentQuery {
  timestamp: string
  client_ip: string
  account_name?: string
  protocol?: string
  domain: string
  action?: string
  latency_ms?: number
  cached?: boolean
}
interface GatewayRow extends NodeReinstallFields, NodeBenchmarkFields {
  id: string
  name: string
  owner_reseller_id?: string
  enabled: boolean
  approval_status: string
  online: boolean
  status: string
  domain?: string
  server_ip?: string
  dns_primary?: string
  dns_secondary?: string
  dns_pair_status?: 'single' | 'none'
  version?: string
  usage_bytes?: number
  last_heartbeat_at?: number
  offline_grace_expires_at?: number
  config_version: number
  nodes: LogicalNode[]
  is_internal?: boolean
  active_users?: number
  engine_running?: boolean
  stats?: Record<string, number | boolean>
  recent_queries?: RecentQuery[]
  doh_enabled?: boolean
  dot_enabled?: boolean
  doh_running?: boolean
  dot_running?: boolean
  transports_available?: boolean
  transports_error?: string
  firewall_ok?: boolean
  firewall_error?: string
  // Round 29: the backend's honest ready verdicts. dot_ready is
  // computed server-side (fresh heartbeat + valid cert + serving
  // listener + fresh probes); the DoH twin is not in the gateway
  // view, so its probe fields ride along for the same verdict.
  dot_ready?: boolean
  doh_probe_ok?: boolean
  probe_checked_at?: number
  external_doh_probe_ok?: boolean
  external_doh_inconclusive?: boolean
  external_probe_checked_at?: number
  cert_not_after?: number
  acme_domain?: string
  acme_email?: string
  acme_status?: string
  last_error?: string
  update_version?: string
  update_url?: string
  update_sha256?: string
  update_status?: string
  // Non-secret token-rotation state (the credential itself is
  // blanked server-side): when a rotation was last recorded, and
  // until when the previous token stays valid while one is pending.
  credential_rotated_at?: number
  prev_expires_at?: number
}

// unix seconds -> <input type="datetime-local"> value ('' = lifetime)
const unixToLocalInput = (unix?: number) => {
  if (!unix) return ''
  const d = new Date(unix * 1000)
  if (isNaN(d.getTime())) return ''
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
}

const fmtBytes = (n?: number) => {
  if (!n) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++ }
  return `${v.toFixed(1)} ${units[i]}`
}

// Offline grace (72h): a separate node keeps serving its cached
// config for at most 72 hours after losing the panel, then stops
// until it reconnects. The deadline is the node's reported
// offline_grace_expires_at when present, else last heartbeat + 72h.
const OFFLINE_GRACE_HOURS = 72
const graceDeadline = (g: GatewayRow): number => {
  if (g.offline_grace_expires_at) return g.offline_grace_expires_at
  return g.last_heartbeat_at ? g.last_heartbeat_at + OFFLINE_GRACE_HOURS * 3600 : 0
}
const graceRemainingText = (f: boolean, deadline: number): string => {
  const secs = deadline - Math.floor(Date.now() / 1000)
  if (secs <= 0) return L(f, 'مهلت آفلاین تمام شده', 'Offline grace expired')
  const hours = Math.ceil(secs / 3600)
  if (hours >= 2) return L(f, `مهلت آفلاین: حدود ${hours} ساعت مانده`, `Offline grace: ~${hours}h left`)
  const mins = Math.max(1, Math.ceil(secs / 60))
  return L(f, `مهلت آفلاین: حدود ${mins} دقیقه مانده`, `Offline grace: ~${mins}m left`)
}

// The one node install command (round 29): exactly what node
// sellers already run; it must never drift from this string.
export const NODE_INSTALL_COMMAND =
  'curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- install'

// Round 29: a green DoH/DoT label means READY, not merely
// "listener process reported running". DoT uses the backend's
// dot_ready verdict verbatim; DoH mirrors the backend contract
// (private_dns.go): enabled + running + valid unexpired cert +
// fresh node probe + fresh external probe (ok or inconclusive).
const probeFresh = (checkedAt: number | undefined, now: number) =>
  !!checkedAt && checkedAt > now - 180 && checkedAt <= now + 300
export const dohReady = (g: GatewayRow, now = Math.floor(Date.now() / 1000)) =>
  g.online && g.enabled && g.doh_enabled === true && g.doh_running === true &&
  g.transports_available === true && !g.transports_error &&
  !!g.cert_not_after && g.cert_not_after > now &&
  g.doh_probe_ok === true && probeFresh(g.probe_checked_at, now) &&
  (g.external_doh_probe_ok === true || g.external_doh_inconclusive === true) &&
  probeFresh(g.external_probe_checked_at, now)
export const dotReady = (g: GatewayRow) => g.dot_ready === true

// Controlled ACME inputs, seeded once when the row is opened (mount);
// heartbeat refetches never wipe what is being typed.
function NodeAcmeForm({ g, f, busy, readOnly, subDomain, onSubmit }: { g: GatewayRow; f: boolean; busy: boolean; readOnly: boolean; subDomain?: string; onSubmit: (domain: string, email: string) => void }) {
  const [domain, setDomain] = useState(g.acme_domain ?? '')
  const [email, setEmail] = useState(g.acme_email ?? '')
  useEffect(() => {
    setDomain(g.acme_domain ?? '')
    setEmail(g.acme_email ?? '')
    // Seed on open (per gateway) only, not on every heartbeat refetch.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [g.id])
  const nodeIP = g.server_ip || ''
  const wanted = domain.trim().toLowerCase()
  // The subscription subdomain serves the portal over HTTPS; the
  // DoT hostname needs its own name with an A record to THIS node.
  // Reusing one for the other breaks one of the two services.
  const conflict = !!wanted && !!subDomain && wanted === subDomain.trim().toLowerCase()
  return (
    <Space orientation="vertical" size={8} style={{ width: '100%', minWidth: 0 }}>
      <Space wrap align="end">
        <span>
          <label htmlFor={`acme-domain-${g.id}`} style={{ display: 'block', fontSize: 12 }}>
            {L(f, 'نام میزبان DoT این نود', 'This node’s DoT hostname')}
          </label>
          <Input id={`acme-domain-${g.id}`} dir="ltr" placeholder="dns.example.com" value={domain} disabled={readOnly}
            status={conflict ? 'error' : undefined}
            onChange={(e) => setDomain(e.target.value)} style={{ width: '100%', maxWidth: 240 }} />
        </span>
        <span>
          <label htmlFor={`acme-email-${g.id}`} style={{ display: 'block', fontSize: 12 }}>
            {L(f, 'ایمیل گواهی (اختیاری)', 'Certificate email (optional)')}
          </label>
          <Input id={`acme-email-${g.id}`} dir="ltr" placeholder="you@example.com" value={email} disabled={readOnly}
            onChange={(e) => setEmail(e.target.value)} style={{ width: '100%', maxWidth: 220 }} />
        </span>
        <Button size="small" loading={busy} disabled={readOnly || busy || conflict} onClick={() => onSubmit(domain.trim(), email.trim())}>
          {L(f, 'صدور/تمدید گواهی روی نود', 'Issue/renew cert on node')}
        </Button>
        <Tag color={g.acme_status?.startsWith('issued') ? 'green' : g.acme_status?.startsWith('error') ? 'red' : 'default'}>
          {acmeStatusLabel(f, g.acme_status)}
        </Tag>
        {g.acme_domain && (
          <Space size={4}>
            <code dir="ltr" style={{ overflowWrap: 'anywhere' }}>{g.acme_domain}</code>
            <CopyButton text={g.acme_domain} name={L(f, 'نام میزبان DoT', 'DoT hostname')} />
          </Space>
        )}
      </Space>
      {conflict && (
        <Alert type="error" showIcon title={L(f,
          `این نام همان ساب‌دامین اشتراک نماینده (${subDomain}) است و نمی‌تواند نام میزبان DoT باشد؛ یک نام جدا انتخاب کنید، مثلاً dns.${subDomain?.split('.').slice(1).join('.') || 'example.com'}`,
          `This is the reseller’s subscription subdomain (${subDomain}) and cannot be the DoT hostname; pick a separate name, e.g. dns.${subDomain?.split('.').slice(1).join('.') || 'example.com'}`)} />
      )}
      <Typography.Text type="secondary">
        {L(f,
          `راهنمای رکورد A: برای نام میزبان DoT یک رکورد A بسازید که به IP همین نود${nodeIP ? ` (${nodeIP})` : ''} اشاره کند؛ بعد صدور/تمدید گواهی را بزنید تا گواهی روی خود نود صادر شود و در پایان DoT را فعال کنید. ساب‌دامین اشتراک برای صفحهٔ اشتراک است و با این نام قاطی نشود.`,
          `A-record guide: create an A record for the DoT hostname pointing at this node’s IP${nodeIP ? ` (${nodeIP})` : ''}; then issue/renew so the certificate is issued on the node itself, and finally enable DoT. The subscription subdomain serves the subscription page — do not mix the two names.`)}
        {nodeIP && <> <CopyButton text={nodeIP} name={L(f, 'IP نود برای رکورد A', 'Node IP for the A record')} /></>}
      </Typography.Text>
    </Space>
  )
}

export function Servers() {
  const { isAdmin } = useRole()
  const readOnly = !isAdmin
  const { i18n } = useTranslation()
  const f = fa(i18n.language)
  const { message } = App.useApp()
  const qc = useQueryClient()
  const [createOpen, setCreateOpen] = useState(false)
  const [joinCode, setJoinCode] = useState('')
  const [nodeFor, setNodeFor] = useState<GatewayRow | null>(null)
  const [form] = Form.useForm()
  const [nodeForm] = Form.useForm()

  const gateways = useQuery({
    queryKey: ['gateways'],
    queryFn: () => request<{ gateways: GatewayRow[] }>('/api/nodes/gateways'),
    // Live reinstall/benchmark/update status: poll every 3s while
    // one is pending or running, otherwise the usual 15s heartbeat
    // cadence. An update directive (update_version/url set, cleared
    // by the panel once the node reports the target version) is
    // live work too — at 15s its progress looked stuck (round 83).
    refetchInterval: (query) =>
      (query.state.data?.gateways ?? []).some((g) =>
        isBenchmarkActive(nodeBenchmarkView(g).state)
        || isReinstallActive(nodeReinstallView(g).phase)
        || !!(g.update_version || g.update_url))
        ? 3000
        : 15000,
  })
  // Reseller subscription subdomains, only to keep them distinct
  // from each reseller node's DoT hostname (round 20).
  const resellersForNodes = useQuery({
    queryKey: ['resellers'],
    queryFn: () => request<{ resellers: ResellerRow[]; payg: PaygSettings }>('/api/resellers'),
    enabled: isAdmin,
  })
  const subDomainOf = (g: GatewayRow) =>
    g.owner_reseller_id
      ? (resellersForNodes.data?.resellers ?? []).find((r) => r.id === g.owner_reseller_id)?.sub_domain
      : undefined
  const invalidate = () => qc.invalidateQueries({ queryKey: ['gateways'] })
  const act = useMutation({
    mutationFn: ({ id, action, extra }: { id: string; action: string; extra?: Record<string, unknown> }) =>
      post<Record<string, unknown>>(`/api/nodes/gateways/${id}/action`, { action, ...extra }),
    onSuccess: (out, vars) => {
      invalidate()
      if (typeof out.join_code === 'string') setJoinCode(out.join_code)
      else if (vars.action.startsWith('doh-') || vars.action.startsWith('dot-'))
        // Only recorded here: the node applies it on its next
        // connection and that can still fail, so no definite
        // "Done" until the running tag actually flips.
        message.info(L(f, 'ثبت شد؛ در اتصال بعدی نود اعمال می‌شود و ممکن است ناموفق باشد', 'Saved; it applies on the node’s next connection and may still fail'))
      else if (vars.action === 'acme-set')
        // Recorded is not issued: the node runs ACME on its next
        // heartbeat and that can still fail (DNS, port 80, rate
        // limit) — the ACME status tag is the outcome, not this.
        message.info(L(f, 'درخواست گواهی ثبت شد؛ صدور/تمدید در heartbeat بعدی روی خود نود انجام می‌شود و ممکن است ناموفق باشد — نتیجه را در وضعیت ACME همین نود ببینید', 'Certificate request recorded; issuance/renewal runs on the node at its next heartbeat and may still fail — see the outcome in this node’s ACME status'))
      else if (vars.action === 'update-directive')
        // Recorded is not updated: the node downloads + verifies +
        // installs on its next heartbeat; update_status reports it.
        message.info(L(f, 'دستور آپدیت ثبت شد؛ نود در heartbeat بعدی آن را می‌گیرد و اعمال می‌کند و ممکن است ناموفق باشد — نتیجه را در «وضعیت آپدیت» همین نود ببینید', 'Update directive recorded; the node picks it up and applies it at its next heartbeat and it may still fail — see the outcome in this node’s update status'))
      else if (vars.action === 'benchmark')
        // Recorded is not measured: the request rides the node's
        // next heartbeat and latencies exist only when the node
        // itself reports them — the benchmark block in this node's
        // details is the outcome, not this toast.
        message.info(L(f, 'درخواست بنچمارک آپ‌استریم ثبت شد؛ هنوز نتیجه‌ای نیست — در heartbeat بعدی به نود می‌رسد و تأخیرها فقط وقتی نمایش داده می‌شوند که خود نود گزارش کند؛ نتیجه را در جزئیات همین نود ببینید', 'Upstream benchmark request recorded; there is no result yet — it reaches the node on its next heartbeat and latencies show only when the node itself reports them; see the outcome in this node’s details'))
      else if (vars.action === 'update-latest')
        // One-click latest update: recorded is not updated — the
        // node resolves/downloads/verifies/applies on its next
        // heartbeat and update_status reports the real outcome.
        // Until the backend action lands the call fails and the
        // server error is toasted as-is (onError), never a fake Done.
        message.info(L(f, 'درخواست آپدیت به آخرین نسخه ثبت شد؛ نود در heartbeat بعدی آن را می‌گیرد و اعمال می‌کند و ممکن است ناموفق باشد — نتیجه را در «وضعیت آپدیت» همین نود ببینید', 'Update-to-latest request recorded; the node picks it up and applies it at its next heartbeat and it may still fail — see the outcome in this node’s update status'))
      else message.success(L(f, 'انجام شد', 'Done'))
    },
    onError: (e: Error) => message.error(e.message),
  })
  const create = useMutation({
    mutationFn: (values: Record<string, unknown>) =>
      post<{ join_code: string }>('/api/nodes/gateways', values),
    onSuccess: (out) => { form.resetFields(); setCreateOpen(false); setJoinCode(out.join_code); invalidate() },
    onError: (e: Error) => message.error(e.message),
  })
  const removeGateway = useMutation({
    mutationFn: (id: string) => request(`/api/nodes/gateways/${id}`, { method: 'DELETE' }),
    onSuccess: invalidate,
    onError: (e: Error) => message.error(e.message),
  })
  const createNode = useMutation({
    mutationFn: (values: Record<string, unknown>) =>
      post('/api/nodes/logical', { ...values, gateway_id: nodeFor?.id }),
    onSuccess: () => { nodeForm.resetFields(); setNodeFor(null); invalidate() },
    onError: (e: Error) => message.error(e.message),
  })
  const removeNode = useMutation({
    mutationFn: (id: string) => request(`/api/nodes/logical/${id}`, { method: 'DELETE' }),
    onSuccess: invalidate,
    onError: (e: Error) => message.error(e.message),
  })

  const [updateFor, setUpdateFor] = useState<GatewayRow | null>(null)
  const [updateForm] = Form.useForm()
  // Per-row in-flight guard: a double click (or a second action on the
  // same node) must not submit twice. The ref closes the same-tick
  // double-click hole; the state drives loading/disabled rendering.
  const busyRef = useRef<Set<string>>(new Set())
  const [busyKeys, setBusyKeys] = useState<string[]>([])
  const rowBusy = (key: string) => busyKeys.includes(key)
  const withBusy = async (key: string, fn: () => Promise<unknown>): Promise<boolean> => {
    if (busyRef.current.has(key)) return false
    busyRef.current.add(key)
    setBusyKeys([...busyRef.current])
    try {
      await fn()
      return true
    } catch {
      return false // already toasted by the mutation's onError
    } finally {
      busyRef.current.delete(key)
      setBusyKeys([...busyRef.current])
    }
  }
  const gatewayAction = (g: GatewayRow, action: string, extra?: Record<string, unknown>) =>
    withBusy(g.id, () => act.mutateAsync({ id: g.id, action, extra }))
  const openUpdate = (g: GatewayRow) => {
    setUpdateFor(g)
    updateForm.setFieldsValue({
      update_version: g.update_version ?? '',
      update_url: g.update_url ?? '',
      update_sha256: g.update_sha256 ?? '',
    })
  }
  // destroyOnHidden unmounts the modal form, so re-seed after it mounts.
  useEffect(() => {
    if (updateFor) {
      updateForm.setFieldsValue({
        update_version: updateFor.update_version ?? '',
        update_url: updateFor.update_url ?? '',
        update_sha256: updateFor.update_sha256 ?? '',
      })
    }
  }, [updateFor, updateForm])
  const rotateAction = (g: GatewayRow) => (
    <Popconfirm
      title={L(f, 'کلید اتصال این نود چرخش بخورد؟ نود در heartbeat بعدی کلید تازه را می‌گیرد و کلید قبلی از کار می‌افتد. این چرخش از خود پنل است؛ برای نصب مجدد روی سرور نود، از دستورهای «نصب مجدد» با گزینهٔ توکن قبلی/جدید استفاده کنید.', 'Rotate this node credential? The node picks up the new key on its next heartbeat and the old key stops working. This rotation is panel-initiated; to reinstall on the node server, use the reinstall commands with the keep-token / new-token choice.')}
      okText={L(f, 'بله، بچرخان', 'Yes, rotate')} cancelText={L(f, 'انصراف', 'Cancel')}
      onConfirm={() => void gatewayAction(g, 'rotate-credential')}>
      <Button size="small" loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)}>{L(f, 'چرخش کلید', 'Rotate key')}</Button>
    </Popconfirm>
  )

  const copyCommand = async (cmd: string) => {
    if (await copyText(cmd)) message.success(L(f, 'دستور کپی شد', 'Command copied'))
    else message.error(L(f, 'کپی نشد؛ دستی انتخاب و کپی کنید', 'Copy failed; select and copy manually'))
  }

  // Panel-initiated reinstall ("نصب مجدد نود"): the owner picks the
  // token mode in a modal, confirms, and the backend records the
  // request; the node applies it and reports status back on the
  // gateway row. A backend that does not support the action yet
  // fails the call and the error is shown in the modal as-is.
  const [reinstallFor, setReinstallFor] = useState<GatewayRow | null>(null)
  const [reinstallStep, setReinstallStep] = useState<'choose' | 'confirm' | 'status'>('choose')
  const [reinstallNewToken, setReinstallNewToken] = useState(false)
  const [reinstallError, setReinstallError] = useState('')
  // The reinstall view as it stood when THIS request was submitted:
  // the status step only trusts data fresher than this baseline, so
  // a previous request's success is never shown as the new one's.
  const [reinstallBaseline, setReinstallBaseline] = useState<NodeReinstallView | null>(null)
  const reinstallChoiceRef = useRef<HTMLDivElement | null>(null)
  // The modal reads the freshest polled row, not the click-time copy.
  const reinstallLive = reinstallFor
    ? (gateways.data?.gateways.find((g) => g.id === reinstallFor.id) ?? reinstallFor)
    : null
  const reinstall = useMutation({
    mutationFn: ({ id, newToken }: { id: string; newToken: boolean }) =>
      post<Record<string, unknown>>(`/api/nodes/gateways/${id}/action`, nodeReinstallRequest(newToken)),
    onSuccess: () => {
      setReinstallError('')
      setReinstallStep('status')
      invalidate()
      // Recorded is not succeeded: the node still has to apply it.
      message.info(L(f,
        'درخواست نصب مجدد ثبت شد؛ هنوز موفق نشده است — وضعیت زنده‌اش را در همین پنجره و فهرست نودها دنبال کنید.',
        'Reinstall request recorded; it has not succeeded yet — follow its live status in this dialog and the node list.'))
    },
    onError: (e: Error) => setReinstallError(e.message),
  })
  const openReinstall = (g: GatewayRow) => {
    setReinstallFor(g)
    setReinstallStep('choose')
    setReinstallNewToken(false)
    setReinstallError('')
    setReinstallBaseline(null)
  }
  const closeReinstall = () => {
    if (reinstall.isPending) return
    setReinstallFor(null)
    setReinstallError('')
    setReinstallBaseline(null)
  }
  const submitReinstall = () => {
    if (!reinstallFor) return
    setReinstallError('')
    // Freeze the pre-request status: until the server reports
    // something fresher than this, the status step shows "waiting",
    // never the previous request's outcome.
    setReinstallBaseline(nodeReinstallView(reinstallLive ?? reinstallFor))
    void withBusy(reinstallFor.id, () =>
      reinstall.mutateAsync({ id: reinstallFor.id, newToken: reinstallNewToken }))
  }
  // Keyboard focus lands on the selected token option when the modal
  // opens (and back on it when returning from the confirm step).
  useEffect(() => {
    if (!reinstallFor || reinstallStep !== 'choose') return
    const t = setTimeout(() => {
      const el = reinstallChoiceRef.current?.querySelector<HTMLInputElement>(
        'input[type="radio"]:checked')
        ?? reinstallChoiceRef.current?.querySelector<HTMLInputElement>('input[type="radio"]')
      el?.focus()
    }, 60)
    return () => clearTimeout(t)
  }, [reinstallFor, reinstallStep])

  const reinstallPhaseTag = (phase: NodeReinstallPhase, rawStatus = '') => {
    switch (phase) {
      case 'pending':
        return <Tag color="gold">{L(f, 'در انتظار نصب مجدد', 'Reinstall pending')}</Tag>
      case 'running':
        return <Tag color="processing">{L(f, 'در حال نصب مجدد', 'Reinstalling')}</Tag>
      case 'succeeded':
        return <Tag color="green">{L(f, 'نصب مجدد موفق', 'Reinstall succeeded')}</Tag>
      case 'failed':
        return <Tag color="red">{L(f, 'نصب مجدد ناموفق', 'Reinstall failed')}</Tag>
      case 'rolled-back':
        return <Tag color="orange">{L(f, 'برگشت به نصب قبلی (rollback)', 'Rolled back to previous install')}</Tag>
      case 'unknown':
        return <Tag>{L(f, 'وضعیت نصب مجدد', 'Reinstall status')}: <span dir="ltr">{rawStatus || '—'}</span></Tag>
      default:
        return null
    }
  }
  // Live reinstall status line (list detail + modal). Idle with no
  // backend message renders nothing; the modal's status step passes
  // showIdle so a silent backend is stated honestly, not as success.
  const reinstallStatusLine = (g: GatewayRow, showIdle = false) => {
    const view = nodeReinstallView(g)
    if (view.phase === 'idle' && !view.message && !showIdle) return null
    return (
      <Space direction="vertical" size={4} style={{ width: '100%' }} aria-live="polite">
        <Space wrap>
          <span>{L(f, 'وضعیت نصب مجدد:', 'Reinstall status:')}</span>
          {view.phase === 'idle'
            ? <Tag>{L(f, 'هنوز وضعیتی از سرور گزارش نشده است', 'No status reported by the server yet')}</Tag>
            : reinstallPhaseTag(view.phase, view.rawStatus)}
          {view.newToken !== undefined && (
            <Typography.Text type="secondary">
              {view.newToken
                ? L(f, 'با توکن جدید', 'With a new token')
                : L(f, 'با همان توکن قبلی', 'Keeping the current token')}
            </Typography.Text>
          )}
          {view.requestedAt ? (
            <Typography.Text type="secondary">
              {L(f, 'درخواست:', 'Requested:')} {fmtUnixDateTime(f, view.requestedAt)}
            </Typography.Text>
          ) : null}
          {view.updatedAt ? (
            <Typography.Text type="secondary">
              {L(f, 'آخرین تغییر:', 'Last change:')} {fmtUnixDateTime(f, view.updatedAt)}
            </Typography.Text>
          ) : null}
        </Space>
        {view.message && (
          <Typography.Text type={view.phase === 'failed' || view.phase === 'rolled-back' ? 'danger' : 'secondary'}>
            {view.message}
          </Typography.Text>
        )}
      </Space>
    )
  }
  // Owner-only in practice: the server panel is the owner's panel,
  // read-only roles are disabled here and the backend re-checks
  // ownership. The internal default node never gets the button.
  const reinstallButton = (g: GatewayRow) => {
    if (g.is_internal) return null
    const view = nodeReinstallView(g)
    const active = isReinstallActive(view.phase)
    const approved = g.approval_status === 'approved'
    const title = !approved
      ? L(f, 'نصب مجدد از پنل فقط برای نود تأییدشده ممکن است', 'Panel reinstall is only available for an approved node')
      : active
        ? L(f, 'نصب مجدد این نود در جریان است', 'A reinstall of this node is already in progress')
        : undefined
    return (
      <Button size="small" title={title}
        aria-label={`${L(f, 'نصب مجدد نود', 'Reinstall node')}: ${g.name}`}
        loading={reinstall.isPending && reinstall.variables?.id === g.id}
        disabled={readOnly || rowBusy(g.id) || active || !approved}
        onClick={() => openReinstall(g)}>
        {L(f, 'نصب مجدد نود', 'Reinstall node')}
      </Button>
    )
  }

  // Panel-requested upstream benchmark ("بنچمارک آپ‌استریم‌ها"),
  // mirroring the host panel: can_benchmark gates the button (never
  // the internal default node, never a not-yet-approved node, never
  // a read-only role), the POST only records the request, and the
  // state/result below is whatever the node itself reported on a
  // later heartbeat — pending/running show no latency at all.
  const benchmarkStateTag = (state: NodeBenchmarkState, rawState = '') => {
    switch (state) {
      case 'pending':
        return <Tag color="gold">{L(f, 'بنچمارک در انتظار گزارش نود', 'Benchmark pending node report')}</Tag>
      case 'running':
        return <Tag color="processing">{L(f, 'در حال بنچمارک آپ‌استریم‌ها', 'Benchmarking upstreams')}</Tag>
      case 'succeeded':
        return <Tag color="green">{L(f, 'بنچمارک انجام شد (گزارش خود نود)', 'Benchmark done (node-reported)')}</Tag>
      case 'failed':
        return <Tag color="red">{L(f, 'بنچمارک ناموفق (گزارش خود نود)', 'Benchmark failed (node-reported)')}</Tag>
      case 'expired':
        return <Tag color="orange">{L(f, 'بنچمارک بی‌نتیجه ماند', 'Benchmark expired, no result')}</Tag>
      case 'unknown':
        return <Tag color="orange">{L(f, 'وضعیت بنچمارک نامشخص', 'Benchmark status unknown')}{rawState && rawState !== 'unknown' ? <>: <span dir="ltr">{rawState}</span></> : null}</Tag>
      default:
        return null
    }
  }
  const benchmarkAction = async (g: GatewayRow, el: HTMLElement | null) => {
    const view = nodeBenchmarkView(g)
    if (isBenchmarkActive(view.state)) {
      // Already in flight: say so instead of queueing a second one
      // (the backend refuses it too). The button stays enabled and
      // focused so keyboard users are not dropped to <body> while
      // the node is measuring.
      message.info(L(f, 'بنچمارک این نود از قبل در انتظار/در حال انجام است و دومی ثبت نشد؛ تا گزارش نود صبر کنید', 'A benchmark for this node is already pending/running and a second one was not queued; wait for the node’s report'))
      return
    }
    await gatewayAction(g, nodeBenchmarkRequest().action)
    // The row re-renders (busy -> pending) under the click; put
    // focus back on the very button that was pressed.
    if (el && document.contains(el)) el.focus()
  }
  const benchmarkButton = (g: GatewayRow) => {
    if (!g.can_benchmark) return null
    const view = nodeBenchmarkView(g)
    const active = isBenchmarkActive(view.state)
    return (
      <Button size="small"
        title={active
          ? L(f, 'بنچمارک این نود در جریان است', 'A benchmark of this node is already in progress')
          : L(f, 'تأخیر آپ‌استریم‌های این نود از خود نود اندازه گرفته می‌شود؛ درخواست در heartbeat بعدی به نود می‌رسد', 'Measures this node’s upstream latencies from the node itself; the request reaches it on its next heartbeat')}
        aria-label={`${L(f, 'بنچمارک آپ‌استریم‌های نود', 'Benchmark node upstreams')}: ${g.name}`}
        aria-disabled={active || undefined}
        loading={rowBusy(g.id)}
        disabled={readOnly || rowBusy(g.id)}
        onClick={(e) => void benchmarkAction(g, e.currentTarget)}>
        {L(f, 'بنچمارک آپ‌استریم‌ها', 'Benchmark upstreams')}
      </Button>
    )
  }
  // Benchmark state + node-reported upstream rows for the expanded
  // row. Shown whenever the button may show or a previous request
  // exists (e.g. the node was disabled since); nothing for the
  // internal/pending nodes that can never be benchmarked.
  const benchmarkBlock = (g: GatewayRow) => {
    const view = nodeBenchmarkView(g)
    if (!g.can_benchmark && view.state === 'idle') return null
    return (
      <Space direction="vertical" size={8} style={{ width: '100%' }} aria-live="polite">
        <Space wrap>
          <Typography.Text strong>{L(f, 'بنچمارک آپ‌استریم', 'Upstream benchmark')}</Typography.Text>
          {benchmarkStateTag(view.state, view.rawState)}
          {benchmarkButton(g)}
        </Space>
        {view.state === 'idle' ? (
          <Typography.Text type="secondary">
            {L(f, 'هنوز بنچمارکی برای این نود درخواست نشده است؛ با دکمهٔ بالا درخواست ثبت می‌شود، در heartbeat بعدی به نود می‌رسد و تأخیرها فقط از گزارش خود نود اینجا می‌آیند.',
              'No benchmark has been requested for this node yet; the button records a request, it reaches the node on its next heartbeat, and latencies appear here only from the node’s own report.')}
          </Typography.Text>
        ) : (
          <>
            <Space wrap>
              {view.requestedAt ? (
                <Typography.Text type="secondary">
                  {L(f, 'درخواست:', 'Requested:')} {fmtUnixDateTime(f, view.requestedAt)}
                </Typography.Text>
              ) : null}
              {view.updatedAt ? (
                <Typography.Text type="secondary">
                  {L(f, 'آخرین گزارش نود:', 'Last node report:')} {fmtUnixDateTime(f, view.updatedAt)}
                </Typography.Text>
              ) : null}
            </Space>
            {view.message && (
              <Typography.Text type={view.state === 'failed' ? 'danger' : 'secondary'}>
                {view.message}
              </Typography.Text>
            )}
            {view.upstreams.length > 0 && (
              <Table<NodeBenchmarkUpstream> size="small" pagination={false} scroll={{ x: 'max-content' }}
                rowKey={(u, i) => `${u.address}-${i}`}
                dataSource={view.upstreams}
                columns={[
                  { title: L(f, 'آپ‌استریم', 'Upstream'), dataIndex: 'address', render: (v: string) => <span dir="ltr" style={{ wordBreak: 'break-all' }}>{v}</span> },
                  { title: L(f, 'تأخیر', 'Latency'), dataIndex: 'latency_ms', render: (v: number) => <span dir="ltr">{fmtNum(f, Math.round(v * 10) / 10)} ms</span> },
                  { title: L(f, 'موفق', 'Hits'), dataIndex: 'hits', render: (v: number) => fmtNum(f, v) },
                  { title: L(f, 'خطا', 'Errors'), dataIndex: 'errors', render: (v: number) => fmtNum(f, v) },
                ]} />
            )}
          </>
        )}
      </Space>
    )
  }

  // Reinstall/update commands for an external node, with the token
  // choice explicit: keep the current token (default) or rotate to a
  // new one (--new-token). Shown in the expanded row and in the
  // update modal; the raw token is never rendered — the installer
  // fetches it from this panel itself.
  const reinstallBlock = (g: GatewayRow) => {
    // Token state as of the last gateways fetch (refetched every 15s).
    const nowSec = Math.floor(gateways.dataUpdatedAt / 1000)
    const tokenState = nodeTokenState(g, nowSec)
    const commandRow = (newToken: boolean, title: string, desc: string) => {
      const cmd = nodeReinstallCommand(g.name, newToken)
      return (
        <Space direction="vertical" size={4} style={{ width: '100%' }}>
          <Typography.Text strong>{title}</Typography.Text>
          <Typography.Text type="secondary">{desc}</Typography.Text>
          <Space wrap align="start" style={{ width: '100%' }}>
            <Typography.Text code dir="ltr" style={{ wordBreak: 'break-all' }}>{cmd}</Typography.Text>
            <Button size="small" aria-label={`${L(f, 'کپی دستور', 'Copy command')}: ${title}`}
              onClick={() => void copyCommand(cmd)}>
              {L(f, 'کپی دستور', 'Copy command')}
            </Button>
          </Space>
        </Space>
      )
    }
    return (
      <Space direction="vertical" size={10} style={{ width: '100%' }}>
        <Typography.Text strong>
          {L(f, 'نصب مجدد / آپدیت روی سرور نود', 'Reinstall / update on the node server')}
        </Typography.Text>
        {reinstallStatusLine(g)}
        <Space wrap>
          <span>{L(f, 'وضعیت اتصال:', 'Connection:')}</span>
          {statusTag(g)}
          {g.last_heartbeat_at
            ? <Typography.Text type="secondary">{L(f, 'آخرین heartbeat:', 'Last heartbeat:')} {fmtUnixDateTime(f, g.last_heartbeat_at)}</Typography.Text>
            : <Typography.Text type="secondary">{L(f, 'هنوز به پنل وصل نشده است', 'Has not connected to the panel yet')}</Typography.Text>}
        </Space>
        <Space wrap>
          <span>{L(f, 'وضعیت توکن:', 'Token state:')}</span>
          {tokenState === 'rotation-pending' && <>
            <Tag color="orange">{L(f, 'چرخش توکن در جریان', 'Token rotation pending')}</Tag>
            <Typography.Text type="secondary">
              {L(f,
                `توکن جدید صادر شده ولی هنوز نهایی نشده است؛ توکن قبلی تا اولین اتصال نود با توکن جدید (حداکثر تا ${fmtUnixDateTime(f, g.prev_expires_at ?? 0)}) معتبر می‌ماند و بعد باطل می‌شود.`,
                `A new token was issued but is not committed yet; the old token stays valid until the node first connects with the new one (at most until ${fmtUnixDateTime(f, g.prev_expires_at ?? 0)}), then it is revoked.`)}
            </Typography.Text>
          </>}
          {tokenState === 'rotated' && <>
            <Tag color="blue">{L(f, 'توکن چرخیده', 'Token rotated')}</Tag>
            <Typography.Text type="secondary">
              {L(f, `آخرین چرخش توکن: ${fmtUnixDateTime(f, g.credential_rotated_at ?? 0)}؛ چرخشی در جریان نیست.`,
                `Last token rotation: ${fmtUnixDateTime(f, g.credential_rotated_at ?? 0)}; no rotation is in flight.`)}
            </Typography.Text>
          </>}
          {tokenState === 'never-rotated' && <>
            <Tag color="green">{L(f, 'توکن فعلی', 'Current token')}</Tag>
            <Typography.Text type="secondary">
              {L(f, 'تا حالا چرخش توکنی برای این نود ثبت نشده و همان توکن فعلی معتبر است.',
                'No token rotation has been recorded for this node; its current token is the valid one.')}
            </Typography.Text>
          </>}
          {tokenState === 'not-approved' && <>
            <Tag color="gold">{L(f, 'توکن نهایی ندارد', 'No final token yet')}</Tag>
            <Typography.Text type="secondary">
              {g.approval_status === 'pending_approval'
                ? L(f, 'این نود هنوز تأیید نشده است؛ توکن نهایی و گزینهٔ توکن جدید فقط بعد از تأیید فعال می‌شود.',
                    'This node is not approved yet; its final token and the new-token option only become available after approval.')
                : g.approval_status === 'rejected'
                  ? L(f, 'این نود رد شده و توکنش معتبر نیست؛ نصب مجدد آن را وصل نمی‌کند — برای اتصال دوباره، نود را حذف و با کد اتصال تازه نصب کنید.',
                      'This node was rejected and its token is not valid; reinstalling will not reconnect it — delete it and install again with a fresh join code.')
                  : L(f, 'این نود هنوز وصل نشده است؛ اول با کد اتصال نصب اولیه را انجام دهید، بعد از تأیید دستورهای نصب مجدد اینجا می‌آیند.',
                      'This node has not joined yet; run the initial install with a join code first — after approval the reinstall commands appear here.')}
            </Typography.Text>
          </>}
        </Space>
        {g.approval_status === 'approved' && g.name.trim() !== '' && <>
          <Typography.Text type="secondary">
            {L(f, 'هر دو دستور روی سرور خود نود اجرا می‌شوند (نه روی سرور پنل) و توکن خام در پنل نشان داده نمی‌شود؛ نصاب خودش آن را از پنل می‌گیرد.',
              'Both commands run on the node server itself (not the panel server), and the raw token is never shown in the panel — the installer fetches it from the panel.')}
          </Typography.Text>
          {commandRow(false,
            L(f, '۱) همان توکن قبلی (پیش‌فرض)', '1) Keep the current token (default)'),
            L(f, 'نصب مجدد/آپدیت با همان توکن فعلی؛ کد اتصال و تأیید تازه لازم نیست و هویت، کاربران، مصرف و زمان باقی‌مانده حفظ می‌شود.',
              'Reinstall/update keeping the current token; no join code or fresh approval, and identity, users, usage and remaining time are preserved.'))}
          {commandRow(true,
            L(f, '۲) توکن جدید (--new-token)', '2) New token (--new-token)'),
            L(f, 'نصب مجدد/آپدیت با صدور توکن تازه: توکن قبلی بعد از نهایی‌شدن چرخش باطل می‌شود، ولی همان هویت، کاربران، مصرف و زمان باقی‌مانده می‌ماند و تأیید دوباره لازم نیست. اگر صدور توکن جدید وسط کار شکست بخورد، توکن قبلی و نود قبلی برمی‌گردند و نود قفل نمی‌شود.',
              'Reinstall/update issuing a fresh token: the old token is revoked once the rotation commits, while identity, users, usage and remaining time stay the same and no fresh approval is needed. If issuing the new token fails midway, the old token and node are restored — the node is not locked out.'))}
        </>}
        {g.approval_status === 'pending_approval' && g.name.trim() !== '' && <>
          <Typography.Text type="secondary">
            {L(f, 'تا وقتی تأیید نشده، فقط نصب مجدد با همان توکن فعلی ممکن است و گزینهٔ توکن جدید (--new-token) این اتصالِ منتظر تأیید را عوض نمی‌کند؛ بعد از تأیید، هر دو دستور اینجا می‌آیند. دستور زیر روی سرور خود نود اجرا می‌شود.',
              'Until it is approved, only reinstalling with the current token is possible and --new-token does not change this pending connection; after approval both commands appear here. Run this on the node server itself.')}
          </Typography.Text>
          {commandRow(false,
            L(f, 'همان توکن فعلی', 'Keep the current token'),
            L(f, 'نصب مجدد/آپدیت با همان توکن فعلی، بدون کد اتصال تازه؛ تأیید نود همچنان در همین پنل انجام می‌شود.',
              'Reinstall/update keeping the current token, with no new join code; approval still happens in this panel.'))}
        </>}
      </Space>
    )
  }

  const pendingGateways = (gateways.data?.gateways ?? [])
    .filter((g) => !g.is_internal && g.approval_status === 'pending_approval')
  const pendingActions = (g: GatewayRow) => (
    <Space wrap>
      <Button type="primary" size="large" loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)}
        onClick={() => void gatewayAction(g, 'approve')}>
        {L(f, '✅ تأیید این نود', '✅ Approve this node')}
      </Button>
      <Popconfirm
        title={L(f, 'این نود رد شود؟ کانفیگ و سرویس کاربر نهایی تحویل نمی‌شود.', 'Reject this node? No config or end-user service will be delivered.')}
        okText={L(f, 'رد کن', 'Reject')} cancelText={L(f, 'انصراف', 'Cancel')}
        okButtonProps={{ danger: true }}
        onConfirm={() => void gatewayAction(g, 'reject')}>
        <Button danger size="large" loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)}>{L(f, 'رد', 'Reject')}</Button>
      </Popconfirm>
      {deleteAction(g)}
    </Space>
  )
  const deleteAction = (g: GatewayRow) => (
    <Popconfirm
      title={L(f, `نود «${g.name}» حذف شود؟ کاربرانش هم حذف می‌شوند و کلید اتصالش از کار می‌افتد.`, `Delete node “${g.name}”? Its users are deleted too and its credential stops working.`)}
      okText={L(f, 'بله، حذف کن', 'Yes, delete')} cancelText={L(f, 'انصراف', 'Cancel')}
      okButtonProps={{ danger: true }}
      onConfirm={() => void withBusy(g.id, () => removeGateway.mutateAsync(g.id))}>
      <Button danger size="large" loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)}>{L(f, '🗑 حذف نود', '🗑 Delete node')}</Button>
    </Popconfirm>
  )

  const statusTag = (g: GatewayRow) => {
    if (g.approval_status === 'pending_approval') return <Tag color="gold">{L(f, 'در انتظار تأیید', 'Pending approval')}</Tag>
    if (g.approval_status === 'rejected') return <Tag color="red">{L(f, 'رد شده', 'Rejected')}</Tag>
    if (!g.enabled) return <Tag>{L(f, 'غیرفعال', 'Disabled')}</Tag>
    return g.online
      ? <Tag color="green">{L(f, 'آنلاین', 'Online')}</Tag>
      : <Tag color="orange">{L(f, 'آفلاین', 'Offline')}</Tag>
  }

  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <Space wrap style={{ justifyContent: 'space-between', width: '100%' }}>
        <Typography.Title level={1} style={{ margin: 0 }}>{L(f, 'نودها', 'Nodes')}</Typography.Title>
        <Button type="primary" disabled={readOnly} onClick={() => { form.resetFields(); setCreateOpen(true) }}>
          {L(f, 'افزودن سرور نود', 'Add node server')}
        </Button>
      </Space>
      <Alert type="info" showIcon message={L(f,
        '«نود پیش‌فرض (داخلی پنل)» موتور DNS و رلهٔ خود همین پنل است: از اول اینجاست، قابل حذف نیست ولی می‌توانید غیرفعالش کنید تا پورت‌های 53/80/443 آزاد شوند و فقط پنل روی این سرور بماند و نود را جدا نصب کنید. نودهای جدا با کد اتصال یک‌بارمصرف وصل می‌شوند و بعد از تأیید شما کانفیگ می‌گیرند.',
        'The built-in default node is this panel\'s own DNS engine and relay: it is always here, cannot be deleted, but can be disabled to free 53/80/443 so only the panel stays on this server and a separate node owns the ports.')} />
      {gateways.error && !gateways.data && <LoadError error={gateways.error} onRetry={() => void gateways.refetch()} />}
      {pendingGateways.map((g) => (
        <Alert key={g.id} type="warning" showIcon
          message={L(f, `نود «${g.name}» در انتظار تأیید است`, `Node “${g.name}” is awaiting approval`)}
          description={(
            <Space direction="vertical" size={10} style={{ width: '100%' }}>
              <span>
                {L(f,
                  'تا وقتی تأییدش نکنید کانفیگ تحویل نمی‌شود و سرویس کاربر نهایی این نود فعال نیست.',
                  'Until you approve it, no config is delivered and its end-user service stays inactive.')}
                {' '}<span dir="ltr">{g.domain || g.server_ip || ''}</span>
                {g.version ? <> · <span dir="ltr">{g.version}</span></> : null}
              </span>
              {pendingActions(g)}
            </Space>
          )} />
      ))}
      <Card>
        <Table<GatewayRow>
          rowKey="id" loading={gateways.isLoading} scroll={{ x: 'max-content' }}
          dataSource={gateways.data?.gateways ?? []} pagination={false}
          expandable={{
            expandedRowRender: (g) => (
              <Space direction="vertical" style={{ width: '100%' }}>
                {!g.is_internal && g.approval_status === 'pending_approval' && (
                  <Alert type="warning" showIcon
                    message={L(f, 'این نود در انتظار تأیید شماست', 'This node is awaiting your approval')}
                    description={pendingActions(g)} />
                )}
                {!g.is_internal && g.approval_status !== 'pending_approval' && (
                  <Space wrap>{deleteAction(g)}</Space>
                )}
                <Alert type={g.dns_primary ? 'success' : 'warning'} showIcon
                  message={L(f,
                    `DNS این نود (تک‌آدرس): Primary ${g.dns_primary || '—'} · Secondary: همیشه خالی`,
                    `This node's DNS (single-address): Primary ${g.dns_primary || '—'} · Secondary: always blank`)}
                  description={L(f,
                    'در روتر، گوشی، کنسول و برنامهٔ DNS Changer فقط Primary/DNS 1 وارد شود و خانهٔ دوم (Secondary/DNS 2) همیشه خالی بماند؛ Primary در خانهٔ دوم تکرار نشود (روتر خطا می‌دهد) و DNS عمومی یا آدرس نود دیگری گذاشته نشود.',
                    'On the router, phone, console and DNS Changer apps enter only the Primary/DNS 1 and always leave the second field (Secondary/DNS 2) blank; never repeat the Primary in it (routers reject the duplicate) and never enter a public DNS or another node address.')} />
                {!g.is_internal && (
                  <Space direction="vertical" size={8} style={{ width: '100%' }}>
                    <Space wrap>
                      <Button size="small" disabled={readOnly || rowBusy(g.id)} aria-label={`${L(f, 'به‌روزرسانی نود', 'Update node')}: ${g.name}`} onClick={() => openUpdate(g)}>
                        {L(f, 'آپدیت نود', 'Update node')}
                      </Button>
                      <Button size="small" loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)} aria-label={`${L(f, 'آپدیت نود به آخرین نسخه', 'Update node to latest version')}: ${g.name}`} onClick={() => void gatewayAction(g, 'update-latest')}>
                        {L(f, 'آپدیت به آخرین نسخه', 'Update to latest')}
                      </Button>
                      {reinstallButton(g)}
                      {rotateAction(g)}
                      <Popconfirm
                        title={L(f, 'کدهای اتصال استفاده‌نشدهٔ این نود لغو شوند؟ با آن کدها دیگر نمی‌شود نود را وصل کرد.', 'Revoke this node’s unused join codes? They will no longer connect the node.')}
                        okText={L(f, 'بله، لغو کن', 'Yes, revoke')} cancelText={L(f, 'انصراف', 'Cancel')}
                        okButtonProps={{ danger: true }}
                        onConfirm={() => void gatewayAction(g, 'revoke-join-code')}>
                        <Button size="small" danger loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)}>
                          {L(f, 'لغو کد اتصال', 'Revoke join code')}
                        </Button>
                      </Popconfirm>
                      <Popconfirm
                        title={L(f, 'کلید اتصال این نود لغو شود؟ نود قطع می‌شود و تا وقتی با کد اتصال تازه دوباره وصل و تأیید نشود سرویس نمی‌دهد.', 'Revoke this node credential? The node disconnects and serves nothing until it rejoins with a new join code and is approved again.')}
                        okText={L(f, 'بله، لغو کن', 'Yes, revoke')} cancelText={L(f, 'انصراف', 'Cancel')}
                        okButtonProps={{ danger: true }}
                        onConfirm={() => void gatewayAction(g, 'revoke-credential')}>
                        <Button size="small" danger loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)}>
                          {L(f, 'لغو کلید اتصال', 'Revoke credential')}
                        </Button>
                      </Popconfirm>
                    </Space>
                    {(g.update_version || g.update_status) && (
                      <Typography.Text type="secondary">
                        {L(f, 'دستور آپدیت', 'Update directive')}:{' '}
                        <span dir="ltr">{g.update_version || '—'}</span>
                        {g.update_status ? <> · {L(f, 'وضعیت آپدیت', 'Update status')}: <span dir="ltr">{g.update_status}</span></> : null}
                      </Typography.Text>
                    )}
                    {reinstallBlock(g)}
                    {benchmarkBlock(g)}
                  </Space>
                )}
                {g.is_internal ? (
                  <>
                    <Typography.Text>
                      {L(f, 'موتور داخلی همین پنل', 'This panel\'s internal engine')} ·{' '}
                      {g.enabled
                        ? (g.engine_running ? L(f, 'در حال اجرا', 'Running') : L(f, 'فعال ولی موتور بالا نیست (پورت اشغال؟)', 'Enabled but engine down (busy port?)'))
                        : L(f, 'غیرفعال — پورت‌های 53/80/443 آزادند و پنل بالا می‌ماند', 'Disabled — 53/80/443 free, panel stays up')}
                      {' · '}{g.active_users ?? 0} {L(f, 'کاربر فعال روی این نود', 'active users on this node')}
                    </Typography.Text>
                    <Typography.Text type="secondary">
                      {L(f,
                        'نصب مجدد برای نود پیش‌فرض داخلی معنا ندارد؛ این نود موتور خود همین پنل است و با آپدیت پنل به‌روز می‌شود. دکمهٔ «نصب مجدد نود» فقط برای نودهای جداست.',
                        'Reinstall does not apply to the built-in default node; it is this panel’s own engine and updates with the panel. The “Reinstall node” button is only for separate nodes.')}
                    </Typography.Text>
                    <Typography.Text type="secondary">
                      {L(f, 'کوئری DNS', 'DNS queries')}: {String(g.stats?.dns_queries ?? 0)} · QPS: {Number(g.stats?.qps ?? 0).toFixed(1)}
                      {' · '}{L(f, 'رله فعال', 'Active relays')}: {String(g.stats?.active_relays ?? 0)}
                      {' · '}{L(f, 'کش', 'Cache')}: {String(g.stats?.cache_items ?? 0)}
                    </Typography.Text>
                    {!g.enabled && (
                      <Alert type="warning" showIcon message={L(f,
                        'تا وقتی نود پیش‌فرض غیرفعال است تمدید خودکار گواهی پنل از مسیر HTTP-01 داخلی انجام نمی‌شود (پورت 80 دست نود جداست)؛ گواهی فعلی تا انقضا کار می‌کند.',
                        'While the default node is disabled, panel certificate renewal over internal HTTP-01 cannot run (port 80 belongs to the separate node); the current certificate keeps working until expiry.')} />
                    )}
                  </>
                ) : (
                  <>
                    {g.approval_status !== 'pending_approval' && g.approval_status !== 'rejected' && (
                      g.online ? (
                        <Alert type="info" showIcon message={L(f,
                          'مهلت آفلاین ۷۲ ساعت: اگر ارتباط این نود با پنل قطع شود، حداکثر ۷۲ ساعت با کانفیگ ذخیره‌شده سرویس می‌دهد و بعد از آن تا وصل‌شدن دوباره به پنل متوقف می‌شود.',
                          '72h offline grace: if this node loses the panel it keeps serving its cached config for at most 72 hours, then stops until it reconnects.')} />
                      ) : graceDeadline(g) > Date.now() / 1000 ? (
                        <Alert type="warning" showIcon message={L(f,
                          `این نود آفلاین است و با کانفیگ ذخیره‌شده کار می‌کند؛ مهلت آفلاین ۷۲ ساعته‌اش تا ${new Date(graceDeadline(g) * 1000).toLocaleString('fa-IR')} تمام می‌شود (${graceRemainingText(f, graceDeadline(g))}) و بعد از آن سرویس متوقف می‌شود.`,
                          `This node is offline and serving its cached config; its 72h offline grace ends ${new Date(graceDeadline(g) * 1000).toLocaleString()} (${graceRemainingText(f, graceDeadline(g))}), then service stops.`)} />
                      ) : graceDeadline(g) > 0 ? (
                        <Alert type="error" showIcon message={L(f,
                          `مهلت آفلاین ۷۲ ساعتهٔ این نود در ${new Date(graceDeadline(g) * 1000).toLocaleString('fa-IR')} تمام شده است؛ سرویس آن تا وصل‌شدن دوباره به پنل متوقف است.`,
                          `This node's 72h offline grace expired at ${new Date(graceDeadline(g) * 1000).toLocaleString()}; its service stays stopped until it reconnects to the panel.`)} />
                      ) : (
                        <Alert type="info" showIcon message={L(f,
                          'این نود هنوز به پنل وصل نشده است؛ پس از اولین اتصال، اگر ارتباطش با پنل قطع شود حداکثر ۷۲ ساعت با کانفیگ ذخیره‌شده سرویس می‌دهد.',
                          'This node has not connected yet; after its first connection, losing the panel leaves at most 72 hours of cached-config serving.')} />
                      )
                    )}
                    <Space wrap>
                      <span>DoH:</span>
                      <Switch size="small" checked={g.doh_enabled === true} disabled={readOnly || rowBusy(g.id) || g.doh_enabled === undefined}
                        aria-label={L(f, `فعال بودن DoH نود ${g.name}`, `DoH enabled on node ${g.name}`)}
                        onChange={(v) => void gatewayAction(g, v ? 'doh-enable' : 'doh-disable')} />
                      {g.doh_enabled === undefined && <Tag color="orange">{L(f, 'وضعیت DoH نامشخص است', 'DoH state unknown')}</Tag>}
                      <Tag color={dohReady(g) ? 'green' : g.doh_running ? 'orange' : 'default'}>{g.doh_running === undefined ? L(f, 'اجرا نامشخص', 'Running unknown') : dohReady(g) ? L(f, 'آماده', 'Ready') : g.doh_running ? L(f, 'در حال اجرا، آماده نیست', 'Running, not ready') : L(f, 'متوقف', 'Stopped')}</Tag>
                      <span>{L(f, 'نام میزبان Private DNS (DoT):', 'Private DNS hostname (DoT):')}</span>
                      <Switch size="small" checked={g.dot_enabled === true} disabled={readOnly || rowBusy(g.id) || g.dot_enabled === undefined}
                        aria-label={L(f, `فعال بودن DoT نود ${g.name}`, `DoT enabled on node ${g.name}`)}
                        onChange={(v) => void gatewayAction(g, v ? 'dot-enable' : 'dot-disable')} />
                      {g.dot_enabled === undefined && <Tag color="orange">{L(f, 'وضعیت DoT نامشخص است', 'DoT state unknown')}</Tag>}
                      <Tag color={dotReady(g) ? 'green' : g.dot_running ? 'orange' : 'default'}>{g.dot_running === undefined ? L(f, 'اجرا نامشخص', 'Running unknown') : dotReady(g) ? L(f, 'آماده', 'Ready') : g.dot_running ? L(f, 'در حال اجرا، آماده نیست', 'Running, not ready') : L(f, 'متوقف', 'Stopped')}</Tag>
                      {g.acme_domain && dotReady(g) && <Tag color="green">{g.acme_domain}</Tag>}
                      {g.transports_available === false && <Tag color="orange">{L(f, 'گواهی معتبر DoH/DoT ندارد — نام میزبان Private DNS تبلیغ نمی‌شود', 'No valid DoH/DoT certificate — Private DNS hostname is not advertised')}</Tag>}
                      {g.transports_available === undefined && <Tag color="orange">{L(f, 'آمادگی DoH/DoT نامشخص است', 'DoH/DoT readiness unknown')}</Tag>}
                      {g.cert_not_after ? <Typography.Text type="secondary">{L(f, 'انقضای گواهی', 'Cert expiry')}: {fmtDate(f, new Date(g.cert_not_after * 1000))}</Typography.Text> : null}
                    </Space>
                    {g.transports_error && <Alert type="error" showIcon message={g.transports_error} />}
                    {g.firewall_error && g.firewall_error !== g.transports_error && <Alert type="error" showIcon message={g.firewall_error} />}
                    <Typography.Text type="secondary">
                      {L(f, 'تغییر DoH/DoT در heartbeat بعدی نود اعمال می‌شود (حداکثر حدود ۳۰ ثانیه وقتی نود آنلاین است). گواهی با ACME روی خود نود صادر می‌شود؛ دامنه باید به IP همان نود اشاره کند. نام میزبان Private DNS فقط با گواهی معتبر و listener فعال تبلیغ می‌شود و مشترک با «تست اتصال DNS» صفحهٔ اشتراک بررسی می‌کند.',
                        'DoH/DoT changes apply on the node\'s next heartbeat (~30s when online). The certificate is issued by ACME on the node itself; the domain must point at that node. The Private DNS hostname is advertised only with a valid certificate and a running listener; subscribers verify with the DNS connection test on their subscription page.')}
                    </Typography.Text>
                    {g.owner_reseller_id && (
                      <Alert type="info" showIcon title={L(f,
                        `نود نماینده: نام میزبان DoT این نود جدا از ساب‌دامین اشتراک نماینده${subDomainOf(g) ? ` (${subDomainOf(g)})` : ''} تنظیم می‌شود. ساب‌دامین اشتراک صفحهٔ اشتراک را می‌دهد؛ نام DoT باید رکورد A به IP همین نود داشته باشد و گواهی‌اش روی خود نود صادر شود.`,
                        `Reseller node: this node’s DoT hostname is set separately from the reseller’s subscription subdomain${subDomainOf(g) ? ` (${subDomainOf(g)})` : ''}. The subscription subdomain serves the subscription page; the DoT name needs an A record to this node’s IP and its certificate is issued on the node itself.`)} />
                    )}
                    <NodeAcmeForm key={g.id} g={g} f={f} busy={rowBusy(g.id)} readOnly={readOnly} subDomain={subDomainOf(g)}
                      onSubmit={(acme_domain, acme_email) => void gatewayAction(g, 'acme-set', { acme_domain, acme_email })} />
                    {(g.recent_queries?.length ?? 0) > 0 && (
                      <>
                        <Typography.Text strong>{L(f, 'کوئری‌های زنده (گزارش heartbeat نود، فقط مدیر)', 'Live queries (node heartbeat report, admin only)')}</Typography.Text>
                        <Table<RecentQuery> size="small" pagination={false} scroll={{ x: 'max-content' }}
                          rowKey={(q, i) => `${q.timestamp}-${i}`}
                          dataSource={[...(g.recent_queries ?? [])].reverse().slice(0, 20)}
                          columns={[
                            { title: L(f, 'زمان', 'Time'), dataIndex: 'timestamp', render: (v: string) => (f ? new Date(v).toLocaleTimeString('fa-IR', { timeZone: 'Asia/Tehran' }) : new Date(v).toLocaleTimeString('en-US')) },
                            { title: L(f, 'دامنه', 'Domain'), dataIndex: 'domain' },
                            { title: 'IP', dataIndex: 'client_ip', responsive: ['md'] },
                            { title: L(f, 'حساب', 'Account'), dataIndex: 'account_name', responsive: ['md'], render: (v?: string) => v || '—' },
                            { title: L(f, 'پروتکل', 'Proto'), dataIndex: 'protocol', responsive: ['md'], render: (v?: string) => v || '—' },
                            { title: L(f, 'عمل', 'Action'), dataIndex: 'action', render: (v?: string) => v || '—' },
                            { title: 'ms', dataIndex: 'latency_ms', responsive: ['md'], render: (v?: number) => v ?? '—' },
                          ]} />
                      </>
                    )}
                  </>
                )}
                {(g.nodes ?? []).map((n) => (
                  <Space key={n.id}>
                    <Tag>{n.tenant_id}</Tag>
                    <span>{n.name}</span>
                    {n.is_internal && <Tag color="blue">{L(f, 'پیش‌فرض/داخلی', 'Default/internal')}</Tag>}
                    <Typography.Text type="secondary">
                      {fmtBytes(n.usage_bytes)} · {n.last_client_count ?? 0} {L(f, 'کاربر', 'users')}
                    </Typography.Text>
                    {!n.is_internal && (
                      <Popconfirm title={L(f, `حذف نود «${n.name}»؟ کاربرانش هم حذف می‌شوند.`, `Delete node “${n.name}”? Its users are deleted too.`)}
                        okText={L(f, 'بله، حذف کن', 'Yes, delete')} cancelText={L(f, 'انصراف', 'Cancel')}
                        okButtonProps={{ danger: true, loading: rowBusy(`logical:${n.id}`), disabled: readOnly || rowBusy(`logical:${n.id}`) }}
                        onConfirm={() => void withBusy(`logical:${n.id}`, () => removeNode.mutateAsync(n.id))}>
                        <Button size="small" danger loading={rowBusy(`logical:${n.id}`)} disabled={readOnly || rowBusy(`logical:${n.id}`)}>{L(f, 'حذف', 'Delete')}</Button>
                      </Popconfirm>
                    )}
                  </Space>
                ))}
                {!g.is_internal && (
                  <Button size="small" disabled={readOnly} onClick={() => { nodeForm.resetFields(); setNodeFor(g) }}>{L(f, 'نود منطقی جدید', 'New logical node')}</Button>
                )}
              </Space>
            ),
          }}
          columns={[
            {
              title: L(f, 'نام', 'Name'),
              render: (_, g) => (
                <Space direction="vertical" size={6}>
                  <Space wrap>
                    <span>{g.name}</span>
                    {g.is_internal && <Tag color="blue">{L(f, 'پیش‌فرض/داخلی', 'Default/internal')}</Tag>}
                  </Space>
                  {/* Narrow phones: status + reinstall in the first
                      column, inside the initial view — the Status
                      and Actions columns sit past the sideways
                      scroll there. Hidden from md up, where those
                      columns are visible anyway. */}
                  <span className="node-mobile-summary">
                    {statusTag(g)}
                    {!g.is_internal && reinstallPhaseTag(nodeReinstallView(g).phase, nodeReinstallView(g).rawStatus)}
                    {!g.is_internal && benchmarkStateTag(nodeBenchmarkView(g).state, nodeBenchmarkView(g).rawState)}
                    {!g.is_internal && reinstallButton(g)}
                    {benchmarkButton(g)}
                  </span>
                </Space>
              ),
            },
            {
              title: L(f, 'وضعیت', 'Status'),
              render: (_, g) => (
                <Space direction="vertical" size={4}>
                  {statusTag(g)}
                  {!g.is_internal && reinstallPhaseTag(nodeReinstallView(g).phase, nodeReinstallView(g).rawStatus)}
                  {!g.is_internal && benchmarkStateTag(nodeBenchmarkView(g).state, nodeBenchmarkView(g).rawState)}
                  {!g.is_internal && g.approval_status !== 'pending_approval' && g.approval_status !== 'rejected' && (
                    g.online ? (
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        {L(f, 'مهلت آفلاین: ۷۲ ساعت', 'Offline grace: 72h')}
                      </Typography.Text>
                    ) : graceDeadline(g) > 0 ? (
                      <Tag color={graceDeadline(g) > Date.now() / 1000 ? 'orange' : 'red'}>
                        {graceRemainingText(f, graceDeadline(g))}
                      </Tag>
                    ) : null
                  )}
                </Space>
              ),
            },
            { title: L(f, 'دامنه / IP', 'Domain / IP'), responsive: ['md'], render: (_, g) => g.domain || g.server_ip || '—' },
            { title: L(f, 'نسخه', 'Version'), dataIndex: 'version', responsive: ['md'], render: (v?: string) => v || '—' },
            { title: L(f, 'مصرف', 'Usage'), responsive: ['md'], render: (_, g) => fmtBytes(g.usage_bytes) },
            { title: L(f, 'نودها', 'Nodes'), responsive: ['md'], render: (_, g) => g.nodes?.length ?? 0 },
            {
              title: L(f, 'عملیات', 'Actions'),
              render: (_, g) => (
                <Space wrap>
                  {!g.is_internal && g.approval_status === 'pending_approval' && <>
                    <Button size="small" type="primary" loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)} onClick={() => void gatewayAction(g, 'approve')}>{L(f, 'تأیید', 'Approve')}</Button>
                    <Popconfirm
                      title={L(f, 'این نود رد شود؟ کانفیگ و سرویس کاربر نهایی تحویل نمی‌شود.', 'Reject this node? No config or end-user service will be delivered.')}
                      okText={L(f, 'رد کن', 'Reject')} cancelText={L(f, 'انصراف', 'Cancel')}
                      okButtonProps={{ danger: true }}
                      onConfirm={() => void gatewayAction(g, 'reject')}>
                      <Button size="small" danger loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)}>{L(f, 'رد', 'Reject')}</Button>
                    </Popconfirm>
                  </>}
                  {!g.is_internal && (
                    <Button size="small" loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)} onClick={() => void gatewayAction(g, 'join-code')}>{L(f, 'کد اتصال', 'Join code')}</Button>
                  )}
                  {!g.is_internal && reinstallButton(g)}
                  {benchmarkButton(g)}
                  {!g.is_internal && (
                    <Button size="small" loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)} aria-label={`${L(f, 'آپدیت نود به آخرین نسخه', 'Update node to latest version')}: ${g.name}`} onClick={() => void gatewayAction(g, 'update-latest')}>{L(f, 'آپدیت به آخرین نسخه', 'Update to latest')}</Button>
                  )}
                  {!g.is_internal && rotateAction(g)}
                  <Button size="small" loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)} onClick={() => void gatewayAction(g, 'cache-flush')}>{L(f, 'پاک‌کردن کش', 'Flush cache')}</Button>
                  {g.is_internal && g.enabled ? (
                    <Popconfirm
                      title={L(f,
                        `نود پیش‌فرض غیرفعال شود؟ ${g.active_users ?? 0} کاربر فعال روی آن است و سرویس DNS/رله‌اش قطع می‌شود؛ پورت‌های 53/80/443 آزاد می‌شوند و خود پنل بالا می‌ماند.`,
                        `Disable the default node? ${g.active_users ?? 0} active users are on it; its DNS/relay stops, 53/80/443 are freed and the panel stays up.`)}
                      okText={L(f, 'بله، غیرفعال کن', 'Yes, disable')}
                      cancelText={L(f, 'انصراف', 'Cancel')}
                      onConfirm={() => void gatewayAction(g, 'disable', { confirm: true })}>
                      <Button size="small" danger loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)}>{L(f, 'غیرفعال', 'Disable')}</Button>
                    </Popconfirm>
                  ) : (
                    <Button size="small" type={g.is_internal ? 'primary' : 'default'}
                      loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)}
                      onClick={() => void gatewayAction(g, g.enabled ? 'disable' : 'enable')}>
                      {g.enabled ? L(f, 'غیرفعال', 'Disable') : L(f, 'فعال', 'Enable')}
                    </Button>
                  )}
                  {!g.is_internal && (
                    <Popconfirm title={L(f, `حذف سرور نود «${g.name}» و کاربرانش؟`, `Delete node server “${g.name}” and its users?`)}
                      okText={L(f, 'بله، حذف کن', 'Yes, delete')} cancelText={L(f, 'انصراف', 'Cancel')}
                      okButtonProps={{ danger: true, loading: rowBusy(g.id), disabled: readOnly || rowBusy(g.id) }}
                      onConfirm={() => void withBusy(g.id, () => removeGateway.mutateAsync(g.id))}>
                      <Button size="small" danger loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)}>{L(f, 'حذف', 'Delete')}</Button>
                    </Popconfirm>
                  )}
                </Space>
              ),
            },
          ]}
        />
      </Card>
      <Modal open={createOpen} title={L(f, 'سرور نود جدید', 'New node server')}
        closable={!create.isPending} maskClosable={!create.isPending} keyboard={!create.isPending}
        cancelButtonProps={{ disabled: create.isPending }} destroyOnHidden
        onCancel={() => { form.resetFields(); setCreateOpen(false) }} onOk={() => form.submit()} confirmLoading={create.isPending}>
        <Form form={form} layout="vertical" onFinish={(v) => create.mutate(v)}>
          <Form.Item name="name" label={L(f, 'نام', 'Name')} rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item name="domain" label={L(f, 'دامنه (اختیاری)', 'Domain (optional)')}><Input dir="ltr" /></Form.Item>
          <Form.Item name="server_ip" label="IP"><Input dir="ltr" /></Form.Item>
        </Form>
      </Modal>
      <Modal open={!!nodeFor} title={L(f, 'نود منطقی جدید', 'New logical node')}
        closable={!createNode.isPending} maskClosable={!createNode.isPending} keyboard={!createNode.isPending}
        cancelButtonProps={{ disabled: createNode.isPending }} destroyOnHidden
        onCancel={() => { nodeForm.resetFields(); setNodeFor(null) }} onOk={() => nodeForm.submit()} confirmLoading={createNode.isPending}>
        <Form form={nodeForm} layout="vertical" onFinish={(v) => createNode.mutate(v)}>
          <Form.Item name="name" label={L(f, 'نام', 'Name')} rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="tenant_id" label={L(f, 'شناسه tenant (اختیاری)', 'Tenant ID (optional)')}><Input dir="ltr" /></Form.Item>
        </Form>
      </Modal>
      <Modal open={!!joinCode} title={L(f, 'کد اتصال نود', 'Node join code')}
        onCancel={() => setJoinCode('')} onOk={() => setJoinCode('')}>
        <Alert type="warning" showIcon message={L(f,
          'این کد فقط همین یک بار نشان داده می‌شود و ۳۰ دقیقه اعتبار دارد. روی سرور نود، دستور نصب را با همین کد اجرا کنید.',
          'Shown once, valid 30 minutes. Run the node installer with this code on the node server.')} />
        <Space wrap style={{ marginTop: 12 }}>
          <Typography.Text code style={{ wordBreak: 'break-all' }}>{joinCode}</Typography.Text>
          <Button size="small" onClick={async () => void ((await copyText(joinCode)) ? message.success(L(f, 'کپی شد', 'Copied')) : message.error(L(f, 'کپی نشد؛ دستی انتخاب و کپی کنید', 'Copy failed; select and copy manually')))}>
            {L(f, 'کپی کد', 'Copy code')}
          </Button>
        </Space>
        <Typography.Text type="secondary">{L(f, 'آدرس پنل برای نصاب نود (فقط همین، بدون مسیر اضافه):', 'Panel address for the node installer (exactly this, no extra path):')}</Typography.Text>
        <Space wrap>
          <Typography.Text code style={{ wordBreak: 'break-all' }}>{window.location.origin}</Typography.Text>
          <Button size="small" onClick={async () => void ((await copyText(window.location.origin)) ? message.success(L(f, 'کپی شد', 'Copied')) : message.error(L(f, 'کپی نشد؛ دستی انتخاب و کپی کنید', 'Copy failed; select and copy manually')))}>
            {L(f, 'کپی آدرس', 'Copy address')}
          </Button>
        </Space>
        <Typography.Text type="secondary" style={{ display: 'block', marginTop: 12 }}>{L(f, 'دستور نصب روی سرور نود (نصاب آدرس پنل و همین کد را می‌پرسد):', 'Install command on the node server (the installer asks for the panel address and this code):')}</Typography.Text>
        <Space wrap>
          <Typography.Text code dir="ltr" style={{ wordBreak: 'break-all' }}>{NODE_INSTALL_COMMAND}</Typography.Text>
          <Button size="small" onClick={async () => void ((await copyText(NODE_INSTALL_COMMAND)) ? message.success(L(f, 'کپی شد', 'Copied')) : message.error(L(f, 'کپی نشد؛ دستی انتخاب و کپی کنید', 'Copy failed; select and copy manually')))}>
            {L(f, 'کپی دستور نصب', 'Copy install command')}
          </Button>
        </Space>
      </Modal>
      <Modal open={!!updateFor} width="min(760px, calc(100vw - 32px))"
        title={L(f, `آپدیت نود «${updateFor?.name ?? ''}»`, `Update node “${updateFor?.name ?? ''}”`)}
        closable={!(updateFor && rowBusy(updateFor.id))} maskClosable={!(updateFor && rowBusy(updateFor.id))} keyboard={!(updateFor && rowBusy(updateFor.id))}
        onCancel={() => { if (!(updateFor && rowBusy(updateFor.id))) setUpdateFor(null) }} destroyOnHidden
        footer={[
          <Popconfirm key="clear"
            title={L(f, 'دستور آپدیت این نود پاک شود؟ نود دیگر برای آپدیت تلاش نمی‌کند.', 'Clear this node’s update directive? The node will stop trying to update.')}
            okText={L(f, 'بله، پاک کن', 'Yes, clear')} cancelText={L(f, 'انصراف', 'Cancel')}
            okButtonProps={{ danger: true }}
            disabled={!updateFor?.update_version && !updateFor?.update_url && !updateFor?.update_sha256}
            onConfirm={async () => {
              if (!updateFor) return
              const ok = await gatewayAction(updateFor, 'update-directive', { update_version: '', update_url: '', update_sha256: '' })
              if (ok) setUpdateFor(null)
            }}>
            <Button danger
              disabled={(!updateFor?.update_version && !updateFor?.update_url && !updateFor?.update_sha256) || (updateFor ? rowBusy(updateFor.id) : false)}
              loading={updateFor ? rowBusy(updateFor.id) : false}>
              {L(f, 'پاک‌کردن دستور آپدیت', 'Clear directive')}
            </Button>
          </Popconfirm>,
          <Button key="cancel" disabled={updateFor ? rowBusy(updateFor.id) : false} onClick={() => setUpdateFor(null)}>{L(f, 'انصراف', 'Cancel')}</Button>,
          <Button key="save" type="primary"
            loading={updateFor ? rowBusy(updateFor.id) : false}
            disabled={updateFor ? rowBusy(updateFor.id) : false}
            onClick={() => updateForm.submit()}>
            {L(f, 'ثبت دستور آپدیت', 'Set update directive')}
          </Button>,
        ]}>
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <Typography.Text type="secondary">
            {L(f,
              'نود در heartbeat بعدی فایل را از آدرس HTTPS می‌گیرد، SHA-256 آن را چک می‌کند و فقط اگر درست بود نصب می‌کند.',
              'On its next heartbeat the node downloads the file over HTTPS, verifies its SHA-256, and installs only if it matches.')}
          </Typography.Text>
          {updateFor?.update_status && (
            <Alert type="info" showIcon
              message={<>{L(f, 'وضعیت آپدیت', 'Update status')}: <span dir="ltr">{updateFor.update_status}</span></>} />
          )}
          {updateFor && reinstallBlock(updateFor)}
          <Form form={updateForm} layout="vertical"
            onFinish={async (v: { update_version: string; update_url: string; update_sha256: string }) => {
              if (!updateFor) return
              const ok = await gatewayAction(updateFor, 'update-directive', {
                update_version: v.update_version.trim(),
                update_url: v.update_url.trim(),
                update_sha256: v.update_sha256.trim().toLowerCase(),
              })
              if (ok) setUpdateFor(null)
            }}>
            <Form.Item name="update_version" label={L(f, 'نسخهٔ مقصد', 'Target version')}
              rules={[
                { required: true, whitespace: true, message: L(f, 'نسخه را وارد کنید', 'Enter the version') },
                // Round 29: mirror the node's own validation
                // (parseUpdateVersion) so a directive the node
                // would reject never leaves this form.
                { pattern: /^v?\d+\.\d+\.\d+$/, message: L(f, 'نسخه باید به شکل 1.0.79 باشد', 'Version must look like 1.0.79') },
              ]}>
              <Input dir="ltr" placeholder="1.0.79" />
            </Form.Item>
            <Form.Item name="update_url" label={L(f, 'آدرس فایل آپدیت (فقط ریلیز رسمی GitHub)', 'Update file URL (official GitHub release only)')}
              dependencies={['update_version']}
              rules={[
                { required: true, whitespace: true, message: L(f, 'آدرس را وارد کنید', 'Enter the URL') },
                {
                  // The node only ever installs official release
                  // assets whose tag matches the directive version
                  // (validateUpdateURL); enforce the same here.
                  validator: (_, v: string) => {
                    const version = String(updateForm.getFieldValue('update_version') ?? '').trim().replace(/^v/, '')
                    const re = new RegExp(`^https://github\\.com/RMDxRambod/RMD-Panel/releases/download/v${version.replace(/\./g, '\\.')}/rmd-panel-linux-(amd64|arm64)$`)
                    return version && re.test((v ?? '').trim())
                      ? Promise.resolve()
                      : Promise.reject(new Error(L(f,
                          `آدرس باید فایل رسمی همین نسخه باشد: https://github.com/RMDxRambod/RMD-Panel/releases/download/v${version || 'X.Y.Z'}/rmd-panel-linux-amd64 (یا arm64)`,
                          `URL must be the official asset of this version: https://github.com/RMDxRambod/RMD-Panel/releases/download/v${version || 'X.Y.Z'}/rmd-panel-linux-amd64 (or arm64)`)))
                  },
                },
              ]}>
              <Input dir="ltr" placeholder="https://github.com/RMDxRambod/RMD-Panel/releases/download/v1.0.79/rmd-panel-linux-amd64" />
            </Form.Item>
            <Form.Item name="update_sha256" label="SHA-256"
              rules={[
                { required: true, whitespace: true, message: L(f, 'SHA-256 را وارد کنید', 'Enter the SHA-256') },
                { pattern: /^[0-9a-fA-F]{64}$/, message: L(f, 'SHA-256 باید ۶۴ نویسهٔ هگز باشد', 'SHA-256 must be 64 hex characters') },
              ]}>
              <Input dir="ltr" placeholder={'a'.repeat(64)} />
            </Form.Item>
          </Form>
        </Space>
      </Modal>
      <Modal open={!!reinstallFor} width="min(560px, calc(100vw - 32px))"
        title={L(f, `نصب مجدد نود «${reinstallLive?.name ?? ''}»`, `Reinstall node “${reinstallLive?.name ?? ''}”`)}
        closable={!reinstall.isPending} maskClosable={!reinstall.isPending} keyboard={!reinstall.isPending}
        onCancel={closeReinstall} destroyOnHidden
        footer={reinstallStep === 'choose' ? [
          <Button key="cancel" onClick={closeReinstall}>{L(f, 'انصراف', 'Cancel')}</Button>,
          <Button key="next" type="primary" onClick={() => setReinstallStep('confirm')}>
            {L(f, 'ادامه', 'Continue')}
          </Button>,
        ] : reinstallStep === 'confirm' ? [
          <Button key="back" disabled={reinstall.isPending} onClick={() => setReinstallStep('choose')}>
            {L(f, 'برگرد', 'Back')}
          </Button>,
          <Button key="cancel" disabled={reinstall.isPending} onClick={closeReinstall}>{L(f, 'انصراف', 'Cancel')}</Button>,
          <Button key="confirm" type="primary" danger autoFocus
            loading={reinstall.isPending} disabled={reinstall.isPending}
            onClick={submitReinstall}>
            {L(f, 'بله، نصب مجدد را شروع کن', 'Yes, start the reinstall')}
          </Button>,
        ] : [
          <Button key="close" type="primary" autoFocus onClick={closeReinstall}>
            {L(f, 'بستن', 'Close')}
          </Button>,
        ]}>
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          {reinstallError && (
            <Alert type="error" showIcon
              message={L(f, 'درخواست نصب مجدد ثبت نشد', 'The reinstall request was not recorded')}
              description={reinstallError} />
          )}
          {reinstallStep === 'choose' && <>
            <Typography.Text>
              {L(f,
                'نصب مجدد از همین پنل روی سرور نود انجام می‌شود؛ لازم نیست کسی روی سرور نود دستوری اجرا کند. توکن چطور باشد؟',
                'The reinstall runs on the node server, driven from this panel; nobody has to run a command on the node server. Which token should it use?')}
            </Typography.Text>
            <div ref={reinstallChoiceRef}>
              <Radio.Group value={reinstallNewToken}
                onChange={(e) => setReinstallNewToken(e.target.value as boolean)}
                style={{ width: '100%' }}>
                <Space direction="vertical" size={12} style={{ width: '100%' }}>
                  <Radio value={false}>
                    <Space direction="vertical" size={2}>
                      <Typography.Text strong>{L(f, 'همان توکن قبلی (پیش‌فرض)', 'Keep the current token (default)')}</Typography.Text>
                      <Typography.Text type="secondary">
                        {L(f,
                          'بدون کد اتصال و بدون تأیید تازه؛ نود با همان توکن فعلی دوباره نصب می‌شود و هویت، کاربران، مصرف و زمان باقی‌مانده‌اش حفظ می‌شود.',
                          'No join code and no fresh approval; the node reinstalls with its current token, keeping its identity, users, usage and remaining time.')}
                      </Typography.Text>
                    </Space>
                  </Radio>
                  <Radio value={true}>
                    <Space direction="vertical" size={2}>
                      <Typography.Text strong>{L(f, 'توکن جدید', 'New token')}</Typography.Text>
                      <Typography.Text type="secondary">
                        {L(f,
                          'توکن تازه صادر و توکن قبلی باطل می‌شود؛ هویت، کاربران، مصرف و زمان باقی‌مانده حفظ می‌شود و تأیید دوباره لازم نیست. اگر وسط کار شکست بخورد، نصب و توکن قبلی برمی‌گردند (rollback) و نود قفل نمی‌شود.',
                          'A fresh token is issued and the old one is revoked; identity, users, usage and remaining time are preserved and no fresh approval is needed. If it fails midway, the previous install and token are restored (rollback) and the node is not locked out.')}
                      </Typography.Text>
                    </Space>
                  </Radio>
                </Space>
              </Radio.Group>
            </div>
            <Typography.Text type="secondary">
              {L(f,
                'توکن خام هیچ‌وقت در پنل نشان داده نمی‌شود. هنگام نصب مجدد، سرویس نود برای مدت کوتاهی قطع و وصل می‌شود.',
                'The raw token is never shown in the panel. The node service briefly restarts during the reinstall.')}
            </Typography.Text>
          </>}
          {reinstallStep === 'confirm' && (
            <Alert type="warning" showIcon
              message={L(f, 'تأیید نهایی نصب مجدد', 'Final reinstall confirmation')}
              description={reinstallNewToken
                ? L(f,
                    `نود «${reinstallLive?.name ?? ''}» با توکن جدید دوباره نصب شود؟ توکن قبلی باطل می‌شود، ولی هویت، کاربران، مصرف و زمان باقی‌مانده حفظ می‌شود و تأیید دوباره لازم نیست.`,
                    `Reinstall node “${reinstallLive?.name ?? ''}” with a new token? The old token is revoked, while identity, users, usage and remaining time are preserved and no fresh approval is needed.`)
                : L(f,
                    `نود «${reinstallLive?.name ?? ''}» با همان توکن قبلی دوباره نصب شود؟ کد اتصال و تأیید تازه لازم نیست و هویت، کاربران، مصرف و زمان باقی‌مانده حفظ می‌شود.`,
                    `Reinstall node “${reinstallLive?.name ?? ''}” keeping its current token? No join code or fresh approval is needed, and identity, users, usage and remaining time are preserved.`)} />
          )}
          {reinstallStep === 'status' && reinstallLive && <>
            {isFreshReinstallView(nodeReinstallView(reinstallLive), reinstallBaseline)
              ? reinstallStatusLine(reinstallLive, true)
              : (
                <Space direction="vertical" size={4} style={{ width: '100%' }} aria-live="polite">
                  <Space wrap>
                    <span>{L(f, 'وضعیت نصب مجدد:', 'Reinstall status:')}</span>
                    <Tag color="gold">{L(f, 'درخواست ثبت شد؛ منتظر وضعیت تازه از سرور…', 'Request recorded; waiting for a fresh status from the server…')}</Tag>
                  </Space>
                  <Typography.Text type="secondary">
                    {L(f, 'وضعیت درخواست قبلی اینجا نشان داده نمی‌شود؛ به‌محض گزارش تازهٔ سرور، وضعیت همین درخواست می‌آید.', 'The previous request’s status is not shown here; this request’s status appears as soon as the server reports fresh data.')}
                  </Typography.Text>
                </Space>
              )}
            <Typography.Text type="secondary">
              {L(f,
                'وضعیت هر چند ثانیه از سرور تازه می‌شود: در انتظار، در حال نصب مجدد، موفق، ناموفق یا برگشت به نصب قبلی (rollback). بستن این پنجره نصب مجدد را متوقف نمی‌کند و وضعیت در فهرست نودها می‌ماند.',
                'Status refreshes from the server every few seconds: pending, reinstalling, succeeded, failed, or rolled back to the previous install. Closing this dialog does not stop the reinstall, and the status stays in the node list.')}
            </Typography.Text>
          </>}
        </Space>
      </Modal>
    </Space>
  )
}

export function Resellers() {
  const { i18n } = useTranslation()
  const f = fa(i18n.language)
  const { message } = App.useApp()
  const qc = useQueryClient()
  const [edit, setEdit] = useState<ResellerRow | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  // Panel model choice for a NEW reseller: deliberately no default —
  // the admin picks Pay as you go or دستی (Manual) first, then the
  // form for that model appears.
  const [createMode, setCreateMode] = useState<PanelBillingMode | null>(null)
  const [walletFor, setWalletFor] = useState<ResellerRow | null>(null)
  // Delivery card after a create: login address + username, the
  // same neutral reseller surface the bot hands buyers (never the
  // master admin path).
  const [created, setCreated] = useState<{
    row: ResellerRow
    initialBalance: number
    creditError: string
  } | null>(null)
  // Remount key for the create/edit form: a cancelled draft (or a
  // previous reseller's values, CapInput state included) must never
  // resurface in the next open.
  const [formKey, setFormKey] = useState(0)
  const chooserRef = useRef<HTMLDivElement | null>(null)
  const focusSoon = (el: HTMLElement | null | undefined) => {
    if (el) requestAnimationFrame(() => el.focus())
  }
  const [form] = Form.useForm()
  const [walletForm] = Form.useForm()
  const [paygForm] = Form.useForm()
  const walletKind = Form.useWatch('kind', walletForm) as string | undefined
  const walletAmount = Form.useWatch('amount', walletForm) as number | undefined

  const data = useQuery({
    queryKey: ['resellers'],
    queryFn: () => request<{ resellers: ResellerRow[]; payg: PaygSettings }>('/api/resellers'),
  })
  const gateways = useQuery({
    queryKey: ['gateways'],
    queryFn: () => request<{ gateways: GatewayRow[] }>('/api/nodes/gateways'),
  })
  const themes = useQuery({
    queryKey: ['themes'],
    queryFn: () =>
      request<{ builtin: Array<{ id: string; name_fa: string; name_en: string }>; imported: Array<{ id: string; name: string }> | null }>(
        '/api/settings/themes',
      ),
  })
  const resellerDomain = useQuery({
    queryKey: ['reseller-domain'],
    queryFn: () => request<{ reseller_domain: string; login_url: string }>('/api/settings/reseller-domain'),
  })
  const [domainDraft, setDomainDraft] = useState<string | null>(null)
  const saveResellerDomain = useMutation({
    mutationFn: (domain: string) => post('/api/settings/reseller-domain', { reseller_domain: domain }),
    onSuccess: () => {
      setDomainDraft(null)
      void qc.invalidateQueries({ queryKey: ['reseller-domain'] })
      message.success(L(f, 'دامنهٔ ورود نماینده ذخیره شد', 'Reseller login domain saved'))
    },
    onError: (e: Error) => message.error(e.message),
  })
  const resellerLoginURL = resellerDomain.data?.login_url || `${window.location.origin}/reseller/login`
  const themeOptions = [
    { value: '', label: L(f, 'تم پیش‌فرض پنل', 'Panel default theme') },
    ...(themes.data?.builtin ?? []).map((t) => ({ value: t.id, label: f ? t.name_fa : t.name_en })),
    ...(themes.data?.imported ?? []).map((t) => ({ value: t.id, label: t.name })),
  ]
  const gatewayStatusText = (g: GatewayRow) =>
    g.approval_status === 'pending_approval'
      ? L(f, 'در انتظار تأیید', 'pending approval')
      : g.approval_status === 'rejected'
        ? L(f, 'رد شده', 'rejected')
        : !g.enabled
          ? L(f, 'غیرفعال', 'disabled')
          : g.online
            ? L(f, 'آنلاین', 'online')
            : L(f, 'آفلاین', 'offline')
  const nodeOptions = (gateways.data?.gateways ?? [])
    .filter((g) => !g.owner_reseller_id)
    .flatMap((g) => (g.nodes ?? []).map((n) => ({
      value: n.id,
      label: `${g.name} / ${n.name}${n.is_internal ? ` (${L(f, 'پیش‌فرض/داخلی', 'Default/internal')})` : ''} — ${gatewayStatusText(g)}`,
    })))
  const invalidate = () => qc.invalidateQueries({ queryKey: ['resellers'] })

  // One Idempotency-Key per manual-renewal intent (round 17): the
  // backend now honours it on the dashboard update, so a
  // double-click/retry after a timeout replays the first renewal
  // instead of extending term+volume again. The key is stable for
  // the same intent tuple until a save succeeds (then the next
  // deliberate renewal is a new intent with a fresh key); changing
  // the extension/caps is a new intent too.
  const renewIntent = useRef<{ key: string; idem: string } | null>(null)
  const save = useMutation({
    mutationFn: async (values: Record<string, unknown>) => {
      // Exact resellerInput contract: a Manual term travels as
      // duration_days (create / extension) or panel_offer_expires_at
      // (the real stored end). There is no manual_price field in
      // the backend — an admin-created panel stores no price, so
      // the form does not ask for one to silently drop.
      const billingMode = edit ? String(values.billing_mode ?? edit.wallet?.billing_mode ?? 'legacy') : createMode
      if (!edit && !billingMode) {
        throw new Error(L(f, 'اول نوع پنل را انتخاب کنید: Pay as you go یا دستی', 'Pick the panel type first: Pay as you go or Manual'))
      }
      const maxUsers = values.max_users
      if (typeof maxUsers !== 'number' || !Number.isInteger(maxUsers) || maxUsers < 0 || maxUsers > PANEL_PRODUCT_LIMITS.maxUsers) {
        throw new Error(L(f, 'سقف کاربر را وارد کنید یا «نامحدود» را روشن کنید (عدد صحیح، حداکثر ۱٬۰۰۰٬۰۰۰)', 'Enter the user cap or turn on Unlimited (integer, at most 1,000,000)'))
      }
      if (typeof values.traffic_cap_gb !== 'number' || !Number.isFinite(values.traffic_cap_gb) || values.traffic_cap_gb < 0) {
        throw new Error(L(f, 'سقف حجم را وارد کنید یا «نامحدود» را روشن کنید', 'Enter the traffic cap, or turn on Unlimited'))
      }
      const parseLocal = (v: unknown): number => {
        if (!v) return 0
        const ms = new Date(v as string).getTime()
        if (!Number.isFinite(ms)) throw new Error(L(f, 'تاریخ انقضا معتبر نیست', 'Expiry date is not valid'))
        return Math.floor(ms / 1000)
      }
      // Master mode with no allowed node is a dead panel: the
      // reseller would get no server at all. Block it here (and in
      // the field rule) instead of saving it silently.
      const allowedNodeIds = Array.isArray(values.allowed_node_ids) ? values.allowed_node_ids : []
      if (values.node_mode === 'master' && allowedNodeIds.length === 0) {
        throw new Error(L(f, 'حالت «نودهای مستر» دست‌کم یک نود مجاز می‌خواهد؛ یک نود انتخاب کنید یا حالت را «نود خودش» کنید', 'Master-nodes mode needs at least one allowed node; pick a node or switch to Own nodes'))
      }
      // Initial PAYG balance (create only): the create contract has
      // no balance field, so it is credited right after creation
      // through the admin wallet endpoint (idempotent order id,
      // exactly like the host panel). 0 = deliberately zero.
      const initialBalance = !edit && billingMode === 'payg' ? values.initial_balance : 0
      if (initialBalance !== 0 && (typeof initialBalance !== 'number' || !Number.isInteger(initialBalance) || initialBalance < 0 || initialBalance > 1000000000000)) {
        throw new Error(L(f, 'موجودی اولیه باید عدد صحیح نامنفی باشد (۰ = بدون موجودی اولیه)', 'Initial balance must be a non-negative integer (0 = no initial balance)'))
      }
      const nowSec = Math.floor(Date.now() / 1000)
      const payload: Record<string, unknown> = {
        username: values.username,
        password: values.password ?? '',
        brand_name: values.brand_name ?? '',
        neon_color: typeof values.neon_color === 'string' ? values.neon_color.trim() : '',
        node_mode: values.node_mode,
        // Own mode: stale master selections must not ride along.
        allowed_node_ids: values.node_mode === 'master' ? allowedNodeIds : [],
        billing_mode: billingMode,
        max_users: maxUsers,
        traffic_cap_gb: values.traffic_cap_gb,
        sub_theme_id: values.sub_theme_id ?? '',
        allowed_theme_ids: Array.isArray(values.allowed_theme_ids) ? values.allowed_theme_ids : [],
        sub_locked: !!values.sub_locked,
        enabled: values.enabled !== false,
      }
      if (billingMode === 'manual') {
        const days = values.duration_days
        const offerEnd = parseLocal(values.panel_offer_expires_at)
        if (!edit) {
          // Backend: manual creation needs a positive fixed term;
          // "unlimited duration" is rejected, so the form has no
          // such switch and validates here too.
          if (typeof days !== 'number' || !Number.isInteger(days) || days <= 0 || days > PANEL_PRODUCT_LIMITS.durationDays) {
            throw new Error(L(f, 'مدت پنل دستی باید بیشتر از صفر روز باشد؛ دستی نامحدود نمی‌شود', 'Manual duration must be more than zero days; Manual is never unlimited'))
          }
          payload.duration_days = days
        } else {
          // Edit/conversion: the stored end is shown and sent
          // explicitly; an optional positive extension renews from
          // max(now, current end) server-side. Converting to
          // Manual without a future end or an extension is the
          // exact state the backend rejects — say so here first.
          const extending = typeof days === 'number' && Number.isInteger(days) && days > 0
          if (days !== null && days !== undefined && days !== 0 && !extending) {
            throw new Error(L(f, 'تمدید مدت باید عدد صحیح مثبت باشد یا خالی بماند', 'Term extension must be a positive integer or stay empty'))
          }
          if (offerEnd <= nowSec && !extending) {
            throw new Error(L(f, 'برای پنل دستی انقضای آینده یا تمدید مدت لازم است؛ مدت نامحدود برای دستی وجود ندارد', 'A Manual panel needs a future expiry or a term extension; Manual has no unlimited duration'))
          }
          payload.panel_offer_expires_at = offerEnd
          if (extending) payload.duration_days = days as number
        }
        // Manual term lives in panel_offer_expires_at; expires_at
        // is zeroed server-side, so never send a stale one.
        payload.expires_at = 0
      } else {
        payload.expires_at = parseLocal(values.expires_at)
        if (edit && (edit.panel_offer_expires_at ?? 0) > 0) {
          payload.panel_offer_expires_at = parseLocal(values.panel_offer_expires_at)
        }
      }
      if (edit) {
        // Manual renewal (duration_days on an edit) is a money
        // operation: send this intent's unique Idempotency-Key as
        // header and body field, exactly as the backend accepts.
        const headers: Record<string, string> = {}
        if (billingMode === 'manual' && typeof payload.duration_days === 'number') {
          const intentKey = [edit.id, payload.duration_days, payload.traffic_cap_gb, payload.max_users, payload.panel_offer_expires_at].join('|')
          if (renewIntent.current?.key !== intentKey) {
            renewIntent.current = {
              key: intentKey,
              idem: `ui-renew-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`,
            }
          }
          headers['Idempotency-Key'] = renewIntent.current.idem
          payload.idempotency_key = renewIntent.current.idem
        }
        const row = await request<ResellerRow>(`/api/resellers/${edit.id}`, { method: 'PUT', headers, body: JSON.stringify(payload) })
        return { row, initialBalance: 0, creditError: '' }
      }
      const row = await post<ResellerRow>('/api/resellers', payload)
      let creditError = ''
      if (billingMode === 'payg' && typeof initialBalance === 'number' && initialBalance > 0) {
        try {
          await post(`/api/resellers/${row.id}/wallet`, {
            action: 'credit',
            kind: 'panel_create',
            amount: initialBalance,
            order_id: `admin-create:${row.id}`,
            detail: 'initial balance',
          })
        } catch (e) {
          // The reseller EXISTS; only the initial credit failed.
          // The delivery card says exactly that and names the next
          // step — never a fake "created with balance".
          creditError = e instanceof Error ? e.message : String(e)
        }
      }
      return { row, initialBalance: typeof initialBalance === 'number' ? initialBalance : 0, creditError }
    },
    onSuccess: (out) => {
      const wasCreate = !edit
      // Renewal landed: the next deliberate renewal is a new
      // intent and must not replay this key.
      renewIntent.current = null
      form.resetFields(); setEdit(null); setCreateOpen(false); setCreateMode(null)
      setFormKey((k) => k + 1)
      invalidate()
      if (wasCreate && out.row?.username) setCreated(out)
      else message.success(L(f, 'ذخیره شد', 'Saved'))
    },
    onError: (e: Error) => message.error(e.message),
  })
  const remove = useMutation({
    mutationFn: (id: string) => request(`/api/resellers/${id}`, { method: 'DELETE' }),
    onSuccess: invalidate,
    onError: (e: Error) => message.error(e.message),
  })
  // One idempotency key per wallet intent (reseller+kind+amount):
  // a retry after a timeout replays the same order_id so the server
  // dedupes instead of charging twice; changing the amount is a new
  // intent and gets a new key.
  const walletIntent = useRef<{ key: string; orderId: string } | null>(null)
  const walletMove = useMutation({
    mutationFn: (values: { kind: string; amount: number }) => {
      if (!walletFor) throw new Error(L(f, 'نماینده انتخاب نشده است', 'No reseller selected'))
      if (!values.amount || values.amount <= 0) throw new Error(L(f, 'مبلغ را وارد کنید', 'Enter an amount'))
      const intentKey = `${walletFor.id}|${values.kind}|${values.amount}`
      if (walletIntent.current?.key !== intentKey) {
        walletIntent.current = { key: intentKey, orderId: `ui-${Date.now()}-${Math.random().toString(36).slice(2, 10)}` }
      }
      return post<{ applied?: boolean }>(`/api/resellers/${walletFor.id}/wallet`, {
        action: values.kind,
        kind: 'admin',
        amount: values.amount,
        order_id: walletIntent.current.orderId,
      })
    },
    onSuccess: (r) => {
      walletIntent.current = null
      walletForm.resetFields()
      setWalletFor(null)
      invalidate()
      if (r?.applied === false) {
        message.warning(L(f, 'این عملیات قبلاً اعمال شده بود؛ دوباره شارژ/کسر نشد', 'This operation was already applied; it was not charged again'))
      } else {
        message.success(L(f, 'انجام شد', 'Done'))
      }
    },
    onError: (e: Error) => message.error(e.message),
  })
  const savePayg = useMutation({
    // Merge over the loaded settings so a field the form does not edit
    // (display_dns_price) is never sent back as zero/undefined.
    mutationFn: async (values: PaygSettings) => {
      if (!data.data?.payg) throw new Error(L(f, 'تنظیمات هنوز بارگذاری نشده است', 'Settings not loaded yet'))
      for (const k of ['fixed_hourly', 'user_hourly', 'min_charge', 'panel_min_balance', 'panel_sales_cap', 'panel_max_users', 'display_dns_price'] as const) {
        if (values[k] === null || values[k] === undefined) {
          throw new Error(L(f, 'همهٔ فیلدهای عددی را وارد کنید؛ خالی‌کردن فیلد آن را نامحدود یا صفر نمی‌کند', 'Fill every numeric field; clearing a field does not make it unlimited or zero'))
        }
        if (typeof values[k] !== 'number' || !Number.isInteger(values[k]) || (values[k] as number) < 0) {
          throw new Error(L(f, 'مبلغ‌ها و سقف فروش باید عدد صحیح نامنفی باشند؛ مبلغ اعشاری پذیرفته نمی‌شود', 'Amounts and the sales cap must be non-negative integers; decimal amounts are not accepted'))
        }
      }
      // Merge over a fresh read, not the page-load snapshot, so a
      // field changed elsewhere since is not reverted by this save.
      const fresh = await request<{ payg: PaygSettings }>('/api/resellers')
      return post('/api/payg/settings', { ...fresh.payg, ...values })
    },
    onSuccess: () => { invalidate(); message.success(L(f, 'ذخیره شد', 'Saved')) },
    onError: (e: Error) => message.error(e.message),
  })
  // Seed the PAYG form from stored values; after invalidate the fresh
  // stored value replaces the stale snapshot field-by-field, while a
  // refetch with unchanged values never wipes typing.
  useSeedOnStoredChange(
    (data.data?.payg ?? {}) as unknown as Record<string, unknown>,
    (key, value) => paygForm.setFieldValue(key, value),
    (key) => paygForm.getFieldValue(key),
  )

  const resellerFormValues = (r: ResellerRow) => ({
    username: r.username, name: r.name, brand_name: r.brand_name, enabled: r.enabled,
    // Never carry a password typed for a previous reseller into this edit.
    password: '',
    max_users: r.max_users ?? 0, node_mode: r.node_mode,
    allowed_node_ids: r.allowed_node_ids ?? [], billing_mode: r.wallet?.billing_mode ?? r.billing_mode ?? 'legacy',
    telegram_user_id: r.telegram_user_id,
    sub_theme_id: r.sub_theme_id ?? '', allowed_theme_ids: r.allowed_theme_ids ?? [], sub_locked: !!r.sub_locked,
    neon_color: r.neon_color ?? '',
    traffic_cap_gb: r.traffic_cap_bytes ? r.traffic_cap_bytes / 1024 ** 3 : 0,
    // Manual: the real stored term end + an empty optional
    // extension. No price field exists to prefill.
    duration_days: null,
    panel_offer_expires_at: unixToLocalInput(r.panel_offer_expires_at),
    expires_at: unixToLocalInput(r.expires_at),
  })
  const openEdit = (r: ResellerRow) => {
    setFormKey((k) => k + 1)
    setEdit(r)
    form.setFieldsValue(resellerFormValues(r))
  }
  // destroyOnHidden unmounts the modal form; re-seed once it has mounted
  // so the prefill (and the empty password) is what the admin sees.
  useEffect(() => {
    if (edit) form.setFieldsValue(resellerFormValues(edit))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [edit, formKey])
  const closeResellerForm = () => {
    form.resetFields()
    setEdit(null)
    setCreateOpen(false)
    setCreateMode(null)
    // Drop the whole draft, hidden model-specific fields included.
    setFormKey((k) => k + 1)
  }
  const openCreate = () => {
    form.resetFields()
    setCreateMode(null)
    setFormKey((k) => k + 1)
    setCreateOpen(true)
    focusSoon(chooserRef.current)
  }
  // Switching the model (create or conversion) clears the other
  // model's draft fields: they must not ride along hidden and
  // resurface as if they belonged to the new model.
  const pickCreateMode = (mode: PanelBillingMode) => {
    setCreateMode(mode)
    form.setFieldsValue({
      billing_mode: mode,
      duration_days: mode === 'manual' ? 30 : null,
      panel_offer_expires_at: '',
      expires_at: '',
      // Like the host panel: a new PAYG panel starts at the
      // minimum charge unless the admin deliberately zeroes it.
      initial_balance: mode === 'payg' ? (data.data?.payg?.min_charge ?? 0) : null,
    })
    focusSoon(chooserRef.current)
  }
  const editMode = edit?.wallet?.billing_mode ?? edit?.billing_mode ?? 'legacy'
  // The form follows the SELECTED model during a conversion, not
  // the stored one: converting to Manual shows duration/expiry,
  // converting away hides the Manual fields.
  const watchedMode = Form.useWatch('billing_mode', form) as string | undefined
  const watchedNodeMode = Form.useWatch('node_mode', form) as string | undefined
  const formMode = edit ? (watchedMode ?? editMode) : createMode
  const termText = (r: ResellerRow) => {
    const term = resellerTerm(
      r.wallet?.billing_mode ?? r.billing_mode ?? 'legacy',
      r.panel_offer_expires_at,
      r.expires_at,
      Math.floor(Date.now() / 1000),
    )
    switch (term.kind) {
      case 'expired':
        return (
          <Tag color="red">
            {term.unix > 0
              ? L(f, `منقضی شده (${fmtDate(f, new Date(term.unix * 1000))})`, `Expired (${fmtDate(f, new Date(term.unix * 1000))})`)
              : L(f, 'منقضی شده', 'Expired')}
          </Tag>
        )
      case 'date':
        return <span>{fmtDate(f, new Date(term.unix * 1000))}</span>
      case 'balance':
        return <span>{L(f, 'تا وقتی موجودی هست', 'While balance remains')}</span>
      default:
        return <span>{L(f, 'نامحدود', 'Lifetime')}</span>
    }
  }
  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <Space wrap style={{ justifyContent: 'space-between', width: '100%' }}>
        <Typography.Title level={1} style={{ margin: 0 }}>{L(f, 'نماینده‌ها', 'Resellers')}</Typography.Title>
        <Button type="primary" onClick={openCreate}>
          {L(f, 'نماینده جدید', 'New reseller')}
        </Button>
      </Space>
      {data.error && !data.data && <LoadError error={data.error} onRetry={() => void data.refetch()} />}
      {gateways.error && !gateways.data && <LoadError error={gateways.error} onRetry={() => void gateways.refetch()} />}
      {themes.error && !themes.data && <LoadError error={themes.error} onRetry={() => void themes.refetch()} />}
      <Card>
        <Table<ResellerRow>
          rowKey="id" loading={data.isLoading} scroll={{ x: 'max-content' }}
          dataSource={data.data?.resellers ?? []} pagination={false}
          columns={[
            { title: L(f, 'نام کاربری', 'Username'), dataIndex: 'username' },
            { title: L(f, 'برند', 'Brand'), render: (_, r) => r.brand_name || r.name || '—' },
            { title: L(f, 'حالت سرور', 'Server mode'), responsive: ['md'], render: (_, r) => r.node_mode === 'master' ? L(f, 'نودهای مستر', 'Master nodes') : L(f, 'نود خودش', 'Own nodes') },
            { title: L(f, 'نوع پنل', 'Panel type'), render: (_, r) => panelModelLabel(r.wallet?.billing_mode ?? r.billing_mode ?? 'legacy', f) },
            {
              title: L(f, 'موجودی / حجم', 'Balance / volume'),
              responsive: ['md'],
              render: (_, r) =>
                (r.wallet?.billing_mode ?? r.billing_mode) === 'manual'
                  ? L(f,
                      `${fmtBytes(r.manual_traffic_used_bytes)} از ${r.traffic_cap_bytes ? fmtBytes(r.traffic_cap_bytes) : 'نامحدود'}`,
                      `${fmtBytes(r.manual_traffic_used_bytes)} of ${r.traffic_cap_bytes ? fmtBytes(r.traffic_cap_bytes) : 'unlimited'}`)
                  : `${r.wallet?.balance_toman ?? '0'} ${L(f, 'تومان', 'Toman')}`,
            },
            { title: L(f, 'کاربران', 'Users'), render: (_, r) => userCapText(f, r.users ?? 0, r.max_users) },
            {
              title: L(f, 'انقضا', 'Expiry'),
              render: (_, r) => termText(r),
            },
            {
              title: L(f, 'تم ساب', 'Sub theme'),
              responsive: ['md'],
              render: (_, r) => themeOptions.find((t) => t.value === (r.sub_theme_id ?? ''))?.label ?? r.sub_theme_id,
            },
            {
              title: L(f, 'وضعیت', 'Status'),
              render: (_, r) => !r.enabled
                ? <Tag>{L(f, 'غیرفعال', 'Disabled')}</Tag>
                : r.service_active
                  ? <Tag color="green">{L(f, 'فعال', 'Active')}</Tag>
                  : <Tag color="red">{L(f, 'تعلیق', 'Suspended')}</Tag>,
            },
            {
              title: L(f, 'عملیات', 'Actions'),
              render: (_, r) => (
                <Space wrap>
                  <Button size="small" aria-label={`${L(f, 'ویرایش نماینده', 'Edit reseller')}: ${r.username}`} onClick={() => openEdit(r)}>{L(f, 'ویرایش', 'Edit')}</Button>
                  <Button size="small" aria-label={`${(r.wallet?.billing_mode ?? r.billing_mode) === 'manual' ? L(f, 'مدت و حجم نماینده دستی', 'Manual term and volume') : L(f, 'کیف پول نماینده', 'Reseller wallet')}: ${r.username}`} onClick={() => { walletForm.resetFields(); setWalletFor(r) }}>{(r.wallet?.billing_mode ?? r.billing_mode) === 'manual' ? L(f, 'مدت و حجم', 'Term & volume') : L(f, 'کیف پول پنل', 'Panel wallet')}</Button>
                  <Popconfirm title={L(f, `حذف نماینده «${r.username}» و کاربرانش؟`, `Delete reseller “${r.username}” and its users?`)}
                    okText={L(f, 'بله، حذف کن', 'Yes, delete')} cancelText={L(f, 'انصراف', 'Cancel')}
                    okButtonProps={{ danger: true, loading: remove.isPending, disabled: remove.isPending }}
                    onConfirm={() => { if (!remove.isPending) remove.mutate(r.id) }}>
                    <Button size="small" danger disabled={remove.isPending}>{L(f, 'حذف', 'Delete')}</Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>
      <Card title={L(f, 'دامنهٔ ورود نماینده‌ها', 'Reseller login domain')} loading={resellerDomain.isLoading}>
        {resellerDomain.error && !resellerDomain.data && <LoadError error={resellerDomain.error} onRetry={() => void resellerDomain.refetch()} />}
        <Space direction="vertical" size={10} style={{ width: '100%' }}>
          <Typography.Text type="secondary">
            {L(f, 'نماینده‌ها از این دامنهٔ خنثی وارد پنل خودشان می‌شوند؛ روی این دامنه پنل مدیر باز نمی‌شود و روی دامنهٔ مدیر هم ورود نماینده بسته است. رکورد DNS دامنه را به همین سرور اشاره دهید؛ گواهی HTTPS خودکار صادر می‌شود. خالی = ورود از دامنهٔ همین پنل.',
              'Resellers sign in on this neutral domain; the admin panel does not open there, and reseller sign-in is closed on the admin domain. Point the domain DNS at this server; the HTTPS certificate is issued automatically. Empty = sign in on this panel domain.')}
          </Typography.Text>
          <Space wrap>
            <Input dir="ltr" placeholder="panel.example.com" style={{ width: 280 }}
              value={domainDraft ?? resellerDomain.data?.reseller_domain ?? ''}
              onChange={(e) => setDomainDraft(e.target.value)} />
            <Button type="primary" loading={saveResellerDomain.isPending}
              onClick={() => saveResellerDomain.mutate((domainDraft ?? resellerDomain.data?.reseller_domain ?? '').trim())}>
              {L(f, 'ذخیرهٔ دامنهٔ ورود', 'Save login domain')}
            </Button>
          </Space>
          <Space wrap>
            <Typography.Text type="secondary">{L(f, 'آدرس ورود نماینده:', 'Reseller login address:')}</Typography.Text>
            <Typography.Text code dir="ltr" style={{ overflowWrap: 'anywhere' }}>{resellerLoginURL}</Typography.Text>
            <CopyButton text={resellerLoginURL} label={L(f, 'کپی آدرس ورود', 'Copy login address')} />
          </Space>
        </Space>
      </Card>
      <Card title={L(f, 'فروش پنل Pay as you go', 'Pay-as-you-go panel sales')} loading={data.isLoading}>
        {data.error && !data.data && <LoadError error={data.error} onRetry={() => void data.refetch()} />}
        <Form form={paygForm} layout="vertical"
          disabled={!data.data?.payg}
          onFinish={(v) => savePayg.mutate(v)}>
          <Space wrap align="start">
            <Form.Item name="fixed_hourly" label={L(f, 'هزینه ثابت (تومان/ساعت)', 'Fixed fee (Toman/hour)')}
              rules={[{ validator: (_: unknown, v: unknown) => typeof v === 'number' && Number.isInteger(v) && v >= 0 ? Promise.resolve() : Promise.reject(new Error(L(f, 'مبلغ باید عدد صحیح نامنفی باشد؛ اعشاری پذیرفته نمی‌شود', 'Amount must be a non-negative integer; decimals are not accepted'))) }]}>
              <InputNumber min={0} step={1} precision={0} {...localeNumberProps(f)} />
            </Form.Item>
            <Form.Item name="user_hourly" label={L(f, 'هر کاربر فعال (تومان/ساعت)', 'Per active user (Toman/hour)')}
              rules={[{ validator: (_: unknown, v: unknown) => typeof v === 'number' && Number.isInteger(v) && v >= 0 ? Promise.resolve() : Promise.reject(new Error(L(f, 'مبلغ باید عدد صحیح نامنفی باشد؛ اعشاری پذیرفته نمی‌شود', 'Amount must be a non-negative integer; decimals are not accepted'))) }]}>
              <InputNumber min={0} step={1} precision={0} {...localeNumberProps(f)} />
            </Form.Item>
            <Form.Item name="min_charge" label={L(f, 'حداقل شارژ (تومان)', 'Minimum charge (Toman)')}
              rules={[{ validator: (_: unknown, v: unknown) => typeof v === 'number' && Number.isInteger(v) && v >= 0 ? Promise.resolve() : Promise.reject(new Error(L(f, 'مبلغ باید عدد صحیح نامنفی باشد؛ اعشاری پذیرفته نمی‌شود', 'Amount must be a non-negative integer; decimals are not accepted'))) }]}>
              <InputNumber min={0} step={1} precision={0} {...localeNumberProps(f)} />
            </Form.Item>
            <Form.Item name="panel_min_balance" label={L(f, 'حداقل موجودی شروع پنل', 'Panel minimum balance')}
              rules={[{ validator: (_: unknown, v: unknown) => typeof v === 'number' && Number.isInteger(v) && v >= 0 ? Promise.resolve() : Promise.reject(new Error(L(f, 'مبلغ باید عدد صحیح نامنفی باشد؛ اعشاری پذیرفته نمی‌شود', 'Amount must be a non-negative integer; decimals are not accepted'))) }]}>
              <InputNumber min={0} step={1} precision={0} {...localeNumberProps(f)} />
            </Form.Item>
            <Form.Item name="panel_default_node_mode" label={L(f, 'حالت سرور پیش‌فرض پنل جدید', 'Default server mode')}>
              <Select style={{ width: 180 }} options={[
                { value: 'own', label: L(f, 'نود خودش', 'Own nodes') },
                { value: 'master', label: L(f, 'نودهای مستر', 'Master nodes') },
              ]} />
            </Form.Item>
            <Form.Item name="sell_mode" label={L(f, 'ربات مستر چه بفروشد؟', 'Master bot sells')}>
              <Select style={{ width: 180 }} options={[
                { value: 'both', label: L(f, 'DNS و پنل', 'DNS and panel') },
                { value: 'dns', label: L(f, 'فقط DNS', 'DNS only') },
                { value: 'panel', label: L(f, 'فقط پنل', 'Panel only') },
              ]} />
            </Form.Item>
            <Form.Item name="panel_sales_cap" label={L(f, 'سقف فروش پنل (۰=نامحدود)', 'Panel sales cap (0=unlimited)')}>
              <InputNumber min={0} step={1} precision={0} {...localeNumberProps(f)} />
            </Form.Item>
            <Form.Item name="panel_max_users" label={L(f, 'سقف کاربر پنل فروخته‌شده (۰ = نامحدود)', 'Sold panel user cap (0 = unlimited)')}
              rules={[userCapRule(f)]}
              extra={data.data?.payg?.panel_products_set
                ? L(f, 'کاتالوگ محصول پنل فعال است؛ سقف کاربر روی هر محصول در پنل تحت وب ربات تنظیم می‌شود و این فیلد سراسری دیگر اثری ندارد.', 'The panel-product catalogue is active; the user cap lives on each product in the bot web panel and this global field no longer applies.')
                : L(f, 'روی پنل‌های تازه‌ای که از ربات فروخته می‌شوند اعمال می‌شود؛ سقف هر نماینده را می‌شود جداگانه در ویرایش نماینده تغییر داد.', 'Applies to new panels sold from the bot; each reseller cap can still be changed in Edit reseller.')}>
              <InputNumber min={0} step={1} precision={0} max={PANEL_PRODUCT_LIMITS.maxUsers}
                disabled={!!data.data?.payg?.panel_products_set} {...localeNumberProps(f)} />
            </Form.Item>
            <Form.Item name="display_dns_price" label={L(f, 'قیمت نمایشی DNS (تومان)', 'Displayed DNS price (Toman)')}
              rules={[{ validator: (_: unknown, v: unknown) => typeof v === 'number' && Number.isInteger(v) && v >= 0 ? Promise.resolve() : Promise.reject(new Error(L(f, 'مبلغ باید عدد صحیح نامنفی باشد؛ اعشاری پذیرفته نمی‌شود', 'Amount must be a non-negative integer; decimals are not accepted'))) }]}>
              <InputNumber min={0} step={1} precision={0} {...localeNumberProps(f)} />
            </Form.Item>
          </Space>
          <Button type="primary" htmlType="submit" loading={savePayg.isPending} disabled={!data.data?.payg || savePayg.isPending}>{L(f, 'ذخیره', 'Save')}</Button>
        </Form>
      </Card>
      <Modal open={createOpen || !!edit}
        title={edit ? L(f, 'ویرایش نماینده', 'Edit reseller') : L(f, 'نماینده جدید', 'New reseller')}
        closable={!save.isPending} maskClosable={!save.isPending} keyboard={!save.isPending}
        cancelButtonProps={{ disabled: save.isPending }}
        okButtonProps={{ disabled: save.isPending || (!edit && !createMode) }}
        onCancel={closeResellerForm}
        destroyOnHidden
        onOk={() => form.submit()} confirmLoading={save.isPending}>
        {!edit && !createMode && (
          <div ref={chooserRef} tabIndex={-1}>
            <Space direction="vertical" size={12} style={{ width: '100%' }}>
              <Typography.Text strong>{L(f, 'نوع پنل نمایندگی را انتخاب کنید', 'Choose the reseller panel type')}</Typography.Text>
              <Button block size="large" style={{ height: 'auto', padding: '14px 16px', textAlign: 'start' }}
                onClick={() => pickCreateMode('payg')}>
                <div>
                  <div style={{ fontWeight: 800 }}>Pay as you go</div>
                  <Typography.Text type="secondary">
                    {L(f, 'کیف پول پنل؛ هزینهٔ ثابت + هر کاربر فعال، با حداقل شارژ. تا وقتی موجودی هست پنل فعال است.', 'Panel wallet; fixed fee + per active user, with a minimum charge. Active while balance remains.')}
                  </Typography.Text>
                </div>
              </Button>
              <Button block size="large" style={{ height: 'auto', padding: '14px 16px', textAlign: 'start' }}
                onClick={() => pickCreateMode('manual')}>
                <div>
                  <div style={{ fontWeight: 800 }}>{L(f, 'دستی', 'Manual')}</div>
                  <Typography.Text type="secondary">
                    {L(f, 'مدت ثابت (نامحدود نمی‌شود)، سقف تعداد کاربر و سقف حجم ترافیک؛ بعد از تمام‌شدن مدت یا حجم، پنل و کاربران تا تمدید غیرفعال می‌شوند و داده پاک نمی‌شود. ساخت دستی توسط مدیر قیمت ذخیره نمی‌کند.', 'Fixed duration (never unlimited), user cap and traffic cap; when duration or volume ends, the panel and its users pause until renewal and no data is deleted. An admin-created Manual panel stores no price.')}
                  </Typography.Text>
                </div>
              </Button>
            </Space>
          </div>
        )}
        {/* The form only mounts once a model is chosen (edit: always),
            so no hidden section can hold a stale draft of the other
            model. key={formKey} drops cancelled drafts wholesale. */}
        {(edit || createMode) && (
        <div ref={chooserRef} tabIndex={-1}>
        <Form key={formKey} form={form} layout="vertical" onFinish={(v) => save.mutate(v)}
          initialValues={{ node_mode: 'own', enabled: true, duration_days: 30 }}>
          {!edit && createMode && (
            <Space wrap style={{ marginBottom: 12 }}>
              <Tag color="blue">{panelModelLabel(createMode, f)}</Tag>
              <Button size="small" type="text" onClick={() => { setCreateMode(null); form.setFieldsValue({ duration_days: null, expires_at: '', panel_offer_expires_at: '' }); focusSoon(chooserRef.current) }}>
                {L(f, 'تغییر نوع پنل', 'Change panel type')}
              </Button>
            </Space>
          )}
          {edit && (
            <Space wrap style={{ marginBottom: 12 }}>
              <Typography.Text type="secondary">{L(f, 'نوع پنل:', 'Panel type:')}</Typography.Text>
              <Tag color="blue">{panelModelLabel(editMode, f)}</Tag>
              {formMode !== editMode && (
                <Tag color="orange">{L(f, `در حال تبدیل به ${panelModelLabel(formMode ?? '', f)}`, `Converting to ${panelModelLabel(formMode ?? '', f)}`)}</Tag>
              )}
              <span>{termText(edit)}</span>
            </Space>
          )}
          <Form.Item name="username" label={L(f, 'نام کاربری', 'Username')} rules={[{ required: true }]}>
            <Input dir="ltr" disabled={!!edit} />
          </Form.Item>
          <Form.Item name="password" label={L(f, edit ? 'رمز جدید (خالی = بدون تغییر)' : 'رمز عبور', edit ? 'New password (empty = keep)' : 'Password')}
            rules={edit ? [{ min: 10, message: L(f, 'رمز جدید حداقل ۱۰ نویسه باشد', 'New password must be at least 10 characters') }] : [{ required: true, min: 10, message: L(f, 'رمز عبور حداقل ۱۰ نویسه باشد', 'Password must be at least 10 characters') }]}>
            <Input.Password dir="ltr" autoComplete="new-password" />
          </Form.Item>
          <Form.Item name="brand_name" label={L(f, 'نام برند', 'Brand name')}><Input /></Form.Item>
          <Form.Item name="neon_color" label={L(f, 'رنگ نئونی برند', 'Brand neon color')}
            rules={[{ pattern: /^(#[0-9a-fA-F]{6})?$/, message: L(f, 'رنگ باید مثل #22d3ee باشد', 'Color must look like #22d3ee') }]}>
            <Input dir="ltr" placeholder="#22d3ee" />
          </Form.Item>
          <Form.Item name="node_mode" label={L(f, 'حالت سرور (فقط مدیر)', 'Server mode (admin only)')}>
            <Select options={[
              { value: 'own', label: L(f, 'نود خودش', 'Own nodes') },
              { value: 'master', label: L(f, 'نودهای مستر', 'Master nodes') },
            ]} />
          </Form.Item>
          <Form.Item name="allowed_node_ids" label={L(f, 'نودهای مجاز مستر', 'Allowed master nodes')}
            dependencies={['node_mode']}
            extra={watchedNodeMode === 'master'
              ? L(f, 'دست‌کم یک نود انتخاب کنید؛ بدون نود مجاز، نماینده هیچ سروری ندارد و ذخیره نمی‌شود. وضعیت هر نود کنار اسمش آمده است.', 'Pick at least one node; with no allowed node the reseller has no server and cannot be saved. Each node’s status is shown next to its name.')
              : L(f, 'در حالت «نود خودش» این انتخاب‌گر خاموش است؛ نماینده نود خودش را وصل می‌کند.', 'In Own-nodes mode this selector is off; the reseller connects their own node.')}
            rules={[{ validator: (_: unknown, v: unknown) =>
              form.getFieldValue('node_mode') !== 'master' || (Array.isArray(v) && v.length > 0)
                ? Promise.resolve()
                : Promise.reject(new Error(L(f, 'حالت «نودهای مستر» دست‌کم یک نود مجاز می‌خواهد', 'Master-nodes mode needs at least one allowed node'))) }]}>
            <Select mode="multiple" options={nodeOptions} disabled={watchedNodeMode !== 'master'}
              placeholder={watchedNodeMode === 'master' ? L(f, 'نود مجاز را انتخاب کنید', 'Pick allowed nodes') : L(f, 'فقط در حالت نودهای مستر', 'Master-nodes mode only')} />
          </Form.Item>
          {edit && (
            <Form.Item name="billing_mode" label={L(f, 'نوع پنل', 'Panel type')}>
              <Select
                options={[
                  { value: 'payg', label: 'Pay as you go' },
                  { value: 'manual', label: L(f, 'دستی', 'Manual') },
                  { value: 'trial', label: L(f, 'تست', 'Trial') },
                  { value: 'legacy', label: L(f, 'قدیمی', 'Legacy') },
                ]}
                onChange={(mode: string) => {
                  // Conversion: clear the other model's draft fields
                  // so they cannot ride along hidden.
                  if (mode === 'manual') form.setFieldsValue({ expires_at: '' })
                  else form.setFieldsValue({ duration_days: null })
                }}
              />
            </Form.Item>
          )}
          {formMode === 'payg' && (
            <Alert type="info" showIcon style={{ marginBottom: 16 }} message={L(f,
              `Pay as you go: کیف پول پنل با هزینهٔ ثابت ${fmtNum(f, data.data?.payg?.fixed_hourly ?? 0)} تومان/ساعت + هر کاربر فعال ${fmtNum(f, data.data?.payg?.user_hourly ?? 0)} تومان/ساعت و حداقل شارژ ${fmtNum(f, data.data?.payg?.min_charge ?? 0)} تومان؛ قیمت‌ها در کارت «فروش پنل Pay as you go» تنظیم می‌شوند.`,
              `Pay as you go: panel wallet at a fixed ${fmtNum(f, data.data?.payg?.fixed_hourly ?? 0)} Toman/hour + ${fmtNum(f, data.data?.payg?.user_hourly ?? 0)} Toman/hour per active user, minimum charge ${fmtNum(f, data.data?.payg?.min_charge ?? 0)} Toman; prices live in the Pay-as-you-go panel sales card.`)} />
          )}
          {!edit && formMode === 'payg' && (
            <Form.Item name="initial_balance" label={L(f, 'موجودی اولیهٔ کیف پول پنل (تومان)', 'Initial panel wallet balance (Toman)')}
              extra={L(f,
                `پیش‌فرض حداقل شارژ (${fmtNum(f, data.data?.payg?.min_charge ?? 0)} تومان) است و همان لحظهٔ ساخت به کیف پول نماینده شارژ می‌شود. اگر صفر بگذارید، پنل با موجودی صفر تحویل داده می‌شود و تا شارژ بعدی متوقف می‌ماند.`,
                `Defaults to the minimum charge (${fmtNum(f, data.data?.payg?.min_charge ?? 0)} Toman) and is credited to the reseller wallet at creation. Zero delivers the panel with a zero balance, paused until the next charge.`)}
              rules={[{ validator: (_: unknown, v: unknown) =>
                typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= 1000000000000
                  ? Promise.resolve()
                  : Promise.reject(new Error(L(f, 'موجودی اولیه باید عدد صحیح نامنفی باشد (۰ = بدون موجودی اولیه)؛ اعشاری پذیرفته نمی‌شود', 'Initial balance must be a non-negative integer (0 = none); decimals are not accepted'))) }]}>
              <InputNumber min={0} max={1000000000000} step={1} precision={0} style={{ width: '100%' }} {...localeNumberProps(f)} />
            </Form.Item>
          )}
          {!edit && formMode === 'manual' && (
            <Form.Item name="duration_days" label={L(f, 'مدت پنل دستی (روز)', 'Manual panel duration (days)')}
              extra={L(f, 'مدت دستی ثابت و بیشتر از صفر است؛ «نامحدود» برای دستی وجود ندارد و سرور آن را رد می‌کند.', 'Manual duration is fixed and positive; there is no unlimited Manual term and the server rejects it.')}
              rules={[{ validator: (_: unknown, v: unknown) => typeof v === 'number' && Number.isInteger(v) && v > 0 && v <= PANEL_PRODUCT_LIMITS.durationDays ? Promise.resolve() : Promise.reject(new Error(L(f, 'مدت پنل دستی باید بیشتر از صفر روز باشد', 'Manual duration must be more than zero days'))) }]}>
              <CapInput fa={f} integer allowUnlimited={false} max={PANEL_PRODUCT_LIMITS.durationDays} unit={L(f, 'روز', 'days')} ariaLabel={L(f, 'مدت پنل دستی (روز)', 'Manual panel duration (days)')} />
            </Form.Item>
          )}
          {edit && formMode === 'manual' && (
            <>
              <Alert type="info" showIcon style={{ marginBottom: 16 }} message={L(f,
                `انقضای واقعی این پنل دستی: ${(edit.panel_offer_expires_at ?? 0) > 0 ? fmtUnixDateTime(f, edit.panel_offer_expires_at ?? 0) : 'ثبت نشده'}${(edit.panel_offer_expires_at ?? 0) <= Math.floor(Date.now() / 1000) ? ' — منقضی شده است و تا تمدید غیرفعال می‌ماند.' : ''} حجم مصرف‌شده: ${fmtBytes(edit.manual_traffic_used_bytes)} از ${edit.traffic_cap_bytes ? fmtBytes(edit.traffic_cap_bytes) : 'نامحدود'}.`,
                `This Manual panel's real expiry: ${(edit.panel_offer_expires_at ?? 0) > 0 ? fmtUnixDateTime(f, edit.panel_offer_expires_at ?? 0) : 'not recorded'}${(edit.panel_offer_expires_at ?? 0) <= Math.floor(Date.now() / 1000) ? ' — expired; it stays paused until renewed.' : ''} Volume used: ${fmtBytes(edit.manual_traffic_used_bytes)} of ${edit.traffic_cap_bytes ? fmtBytes(edit.traffic_cap_bytes) : 'unlimited'}.`)} />
              <Form.Item name="panel_offer_expires_at" label={L(f, 'انقضای پنل دستی', 'Manual panel expiry')}
                extra={f ? 'تقویم انتخابگر میلادی است؛ تاریخ شمسی در فهرست نماینده‌ها دیده می‌شود.' : undefined}>
                <Input type="datetime-local" dir="ltr" />
              </Form.Item>
              <Form.Item name="duration_days" label={L(f, 'تمدید مدت (روز، اختیاری)', 'Extend term (days, optional)')}
                extra={L(f, 'خالی = بدون تمدید. عدد مثبت از دیرترِ «الان/انقضای فعلی» اضافه می‌شود و حجم مصرف‌شده از نو شروع می‌شود.', 'Empty = no extension. A positive number extends from the later of now/current expiry and restarts the volume counter.')}
                rules={[{ validator: (_: unknown, v: unknown) => v === null || v === undefined || (typeof v === 'number' && Number.isInteger(v) && v > 0 && v <= PANEL_PRODUCT_LIMITS.durationDays) ? Promise.resolve() : Promise.reject(new Error(L(f, 'تمدید باید عدد صحیح مثبت باشد یا خالی بماند', 'Extension must be a positive integer or stay empty'))) }]}>
                <InputNumber min={1} max={PANEL_PRODUCT_LIMITS.durationDays} step={1} precision={0} style={{ width: '100%' }} {...localeNumberProps(f)} />
              </Form.Item>
            </>
          )}
          <Form.Item name="max_users" label={L(f, 'سقف کاربر', 'User cap')}
            rules={[{ validator: (_: unknown, v: unknown) => typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= PANEL_PRODUCT_LIMITS.maxUsers ? Promise.resolve() : Promise.reject(new Error(L(f, 'سقف کاربر را وارد کنید یا «نامحدود» را روشن کنید', 'Enter the user cap, or turn on Unlimited'))) }]}
            extra={edit ? L(f, `مصرف فعلی: ${userCapText(f, edit.users ?? 0, edit.max_users)} — سقف برای پنل PAYG هم اعمال می‌شود و حذف کاربر جا باز می‌کند.`, `Current usage: ${userCapText(f, edit.users ?? 0, edit.max_users)} — the cap also applies to PAYG panels, and deleting a user frees a slot.`) : L(f, 'پیش‌فرض نامحدود نیست؛ عدد بدهید یا آگاهانه «نامحدود» را روشن کنید. سقف برای هر دو مدل اعمال می‌شود.', 'Not unlimited by default; enter a number or deliberately turn on Unlimited. The cap applies to both models.')}>
            <CapInput fa={f} integer max={PANEL_PRODUCT_LIMITS.maxUsers} unit={L(f, 'کاربر', 'users')} ariaLabel={L(f, 'سقف کاربر', 'User cap')} />
          </Form.Item>
          <Form.Item name="traffic_cap_gb" label={L(f, 'سقف حجم ترافیک', 'Traffic cap')}
            rules={[{ validator: (_: unknown, v: unknown) => typeof v === 'number' && v >= 0 ? Promise.resolve() : Promise.reject(new Error(L(f, 'سقف حجم را وارد کنید یا «نامحدود» را روشن کنید', 'Enter the traffic cap, or turn on Unlimited'))) }]}
            extra={!edit ? L(f, 'پیش‌فرض نامحدود نیست؛ عدد بدهید یا آگاهانه «نامحدود» را روشن کنید.', 'Not unlimited by default; enter a number or deliberately turn on Unlimited.') : undefined}>
            <CapInput fa={f} unit="GB" max={PANEL_PRODUCT_LIMITS.trafficGB} ariaLabel={L(f, 'سقف حجم (گیگ)', 'Traffic cap (GB)')} />
          </Form.Item>
          {formMode !== 'manual' && (
            <Form.Item name="expires_at" label={L(f, 'انقضای نماینده (خالی=نامحدود)', 'Reseller expiry (empty=lifetime)')} extra={f ? 'تقویم انتخابگر میلادی است؛ تاریخ شمسی نماینده در فهرست نماینده‌ها دیده می‌شود.' : undefined}>
              <Input type="datetime-local" dir="ltr" />
            </Form.Item>
          )}
          {edit && formMode !== 'manual' && (edit.panel_offer_expires_at ?? 0) > 0 && (
            <Form.Item name="panel_offer_expires_at" label={L(f, 'انقضای مدت خریداری‌شدهٔ پنل', 'Purchased panel term expiry')}
              extra={L(f, 'این پایان مدت خریداری‌شده است و جدا از انقضای نماینده اعمال می‌شود.', 'This purchased-term end applies separately from the reseller expiry.')}>
              <Input type="datetime-local" dir="ltr" />
            </Form.Item>
          )}
          <Form.Item name="sub_theme_id" label={L(f, 'تم صفحهٔ اشتراک کاربران نماینده', 'Subscription theme for this reseller')}>
            <Select options={themeOptions} />
          </Form.Item>
          <Form.Item name="allowed_theme_ids" label={L(f, 'تم‌های مجاز نماینده (خالی = بدون محدودیت)', 'Allowed themes for this reseller (empty = unrestricted)')}
            extra={L(f, 'نماینده فقط این تم‌ها را در پنل خودش می‌بیند و فعال می‌کند؛ تم خودش هم باید در این فهرست باشد.', 'The reseller only sees and activates these themes; their own imported theme must also be listed.')}>
            <Select mode="multiple" options={themeOptions.filter((t) => t.value !== '')} />
          </Form.Item>
          <Form.Item name="sub_locked" label={L(f, 'قفل برند/تم (نماینده نتواند عوض کند)', 'Lock brand/theme (reseller cannot change)')} valuePropName="checked"><Switch /></Form.Item>
          <Form.Item name="enabled" label={L(f, 'فعال', 'Enabled')} valuePropName="checked"><Switch /></Form.Item>
        </Form>
        </div>
        )}
      </Modal>
      <Modal open={!!created}
        title={L(f, 'نماینده ساخته شد — اطلاعات تحویل', 'Reseller created — delivery details')}
        onCancel={() => setCreated(null)}
        footer={[
          ...((created?.row.wallet?.billing_mode ?? created?.row.billing_mode) === 'payg' && (created?.creditError || !created?.initialBalance)
            ? [<Button key="charge" type="primary" onClick={() => {
                if (!created) return
                walletForm.resetFields()
                setWalletFor(created.row)
                setCreated(null)
              }}>{L(f, 'قدم بعدی: شارژ کیف پول پنل', 'Next step: charge the panel wallet')}</Button>]
            : []),
          <Button key="ok" type={(created?.row.wallet?.billing_mode ?? created?.row.billing_mode) === 'payg' && (created?.creditError || !created?.initialBalance) ? 'default' : 'primary'} onClick={() => setCreated(null)}>{L(f, 'فهمیدم', 'Done')}</Button>,
        ]}>
        {created && (
          <Space direction="vertical" size={10} style={{ width: '100%' }}>
            <div>
              <Typography.Text type="secondary">{L(f, 'آدرس ورود نماینده:', 'Reseller login address:')}</Typography.Text>
              <Space wrap>
                <Typography.Text code dir="ltr" style={{ overflowWrap: 'anywhere' }}>{resellerLoginURL}</Typography.Text>
                <CopyButton text={resellerLoginURL} label={L(f, 'کپی آدرس ورود', 'Copy login address')} />
              </Space>
            </div>
            <div>
              <Typography.Text type="secondary">{L(f, 'نام کاربری:', 'Username:')}</Typography.Text>{' '}
              <Typography.Text code dir="ltr">{created.row.username}</Typography.Text>{' '}
              <CopyButton text={created.row.username} label={L(f, 'کپی نام کاربری', 'Copy username')} />
            </div>
            <div>
              <Typography.Text type="secondary">{L(f, 'نوع پنل:', 'Panel type:')}</Typography.Text>{' '}
              <Tag color="blue">{panelModelLabel(created.row.wallet?.billing_mode ?? created.row.billing_mode ?? 'legacy', f)}</Tag>
              {termText(created.row)}
            </div>
            {(created.row.wallet?.billing_mode ?? created.row.billing_mode) === 'payg' && (
              created.creditError ? (
                <Alert type="error" showIcon message={L(f,
                  `نماینده ساخته شد، ولی شارژ موجودی اولیهٔ ${fmtNum(f, created.initialBalance)} تومان انجام نشد (${created.creditError}). موجودی فعلی صفر است و پنل تا شارژ متوقف می‌ماند؛ قدم بعدی: با دکمهٔ پایین کیف پول پنل را شارژ کنید، بعد اطلاعات ورود را بفرستید.`,
                  `The reseller was created, but the initial ${fmtNum(f, created.initialBalance)} Toman credit did NOT land (${created.creditError}). The balance is zero and the panel stays paused until charged; next step: charge the panel wallet with the button below, then send the login details.`)} />
              ) : created.initialBalance > 0 ? (
                <Alert type="success" showIcon message={L(f,
                  `موجودی اولیهٔ ${fmtNum(f, created.initialBalance)} تومان به کیف پول پنل شارژ شد؛ پنل فعال است و می‌توانید اطلاعات ورود را برای نماینده بفرستید.`,
                  `The initial ${fmtNum(f, created.initialBalance)} Toman was credited to the panel wallet; the panel is active and you can send the login details to the reseller.`)} />
              ) : (
                <Alert type="warning" showIcon message={L(f,
                  `موجودی اولیه صفر است؛ پنل تا شارژ کیف پول متوقف می‌ماند و سرویس نمی‌دهد. قدم بعدی: پیش از فرستادن اطلاعات ورود، کیف پول پنل را دست‌کم ${fmtNum(f, data.data?.payg?.min_charge ?? 0)} تومان (حداقل شارژ) شارژ کنید — دکمهٔ پایین همین کار را می‌کند.`,
                  `The initial balance is zero; the panel stays paused and serves nothing until the wallet is charged. Next step: before sending the login details, charge the panel wallet at least ${fmtNum(f, data.data?.payg?.min_charge ?? 0)} Toman (the minimum charge) — the button below does exactly that.`)} />
              )
            )}
            <Typography.Text type="secondary">
              {L(f, 'رمز عبور همان است که در فرم وارد کردید و اینجا دوباره نشان داده نمی‌شود؛ آدرس و نام کاربری را برای نماینده بفرستید.', 'The password is the one you entered in the form and is not shown again here; send the address and username to the reseller.')}
            </Typography.Text>
          </Space>
        )}
      </Modal>
      <Modal open={!!walletFor} title={(walletFor?.wallet?.billing_mode ?? walletFor?.billing_mode) === 'manual' ? L(f, 'مدت و حجم پنل دستی', 'Manual panel term & volume') : L(f, 'کیف پول پنل', 'Panel wallet')}
        closable={!walletMove.isPending} maskClosable={!walletMove.isPending} keyboard={!walletMove.isPending}
        destroyOnHidden
        onCancel={() => { if (!walletMove.isPending) { walletForm.resetFields(); setWalletFor(null) } }}
        footer={(walletFor?.wallet?.billing_mode ?? walletFor?.billing_mode) === 'manual'
          ? [<Button key="close" type="primary" onClick={() => setWalletFor(null)}>{L(f, 'بستن', 'Close')}</Button>]
          : [
          <Button key="cancel" disabled={walletMove.isPending}
            onClick={() => { walletForm.resetFields(); setWalletFor(null) }}>{L(f, 'انصراف', 'Cancel')}</Button>,
          <Popconfirm key="ok"
            title={L(f,
              `${walletKind === 'debit' ? 'کسر' : 'شارژ'} ${fmtNum(true, Number(walletAmount ?? 0))} تومان ${walletKind === 'debit' ? 'از' : 'به'} کیف پول «${walletFor?.username ?? ''}»؟`,
              `${walletKind === 'debit' ? 'Debit' : 'Credit'} ${fmtNum(false, Number(walletAmount ?? 0))} Toman ${walletKind === 'debit' ? 'from' : 'to'} “${walletFor?.username ?? ''}” wallet?`)}
            okText={L(f, 'بله، انجام بده', 'Yes, do it')} cancelText={L(f, 'انصراف', 'Cancel')}
            okButtonProps={{ danger: walletKind === 'debit', loading: walletMove.isPending, disabled: walletMove.isPending || !walletAmount }}
            onConfirm={() => { if (!walletMove.isPending) walletForm.submit() }}>
            <Button type="primary" danger={walletKind === 'debit'} loading={walletMove.isPending} disabled={walletMove.isPending || !walletAmount || walletAmount <= 0}>
              {L(f, 'انجام', 'Apply')}
            </Button>
          </Popconfirm>,
        ]}>
        {(walletFor?.wallet?.billing_mode ?? walletFor?.billing_mode) === 'manual' ? (
          <Space direction="vertical" size={8} style={{ width: '100%' }}>
            <Typography.Paragraph style={{ margin: 0 }}>
              {walletFor?.username} · <Tag color="blue">{L(f, 'دستی', 'Manual')}</Tag> {walletFor && termText(walletFor)}
            </Typography.Paragraph>
            <Typography.Text>
              {L(f,
                `حجم مصرف‌شده: ${fmtBytes(walletFor?.manual_traffic_used_bytes)} از ${walletFor?.traffic_cap_bytes ? fmtBytes(walletFor.traffic_cap_bytes) : 'نامحدود'} · سقف کاربر: ${userCapText(f, walletFor?.users ?? 0, walletFor?.max_users)}`,
                `Volume used: ${fmtBytes(walletFor?.manual_traffic_used_bytes)} of ${walletFor?.traffic_cap_bytes ? fmtBytes(walletFor.traffic_cap_bytes) : 'unlimited'} · User cap: ${userCapText(f, walletFor?.users ?? 0, walletFor?.max_users)}`)}
            </Typography.Text>
            <Typography.Text type="secondary">
              {L(f,
                'پنل دستی کیف پول Pay as you go ندارد؛ شارژ/کسر موجودی روی آن اثری ندارد. برای تمدید، در «ویرایش نماینده» مدت را تمدید کنید.',
                'A Manual panel has no Pay-as-you-go wallet; crediting/debiting a balance does nothing for it. Renew the term in Edit reseller.')}
            </Typography.Text>
          </Space>
        ) : (
          <>
            <Typography.Paragraph>
              {walletFor?.username} · {L(f, 'موجودی', 'Balance')}:{' '}
              {(data.data?.resellers.find((r) => r.id === walletFor?.id) ?? walletFor)?.wallet?.balance_toman ?? '0'} {L(f, 'تومان', 'Toman')}
            </Typography.Paragraph>
            <Form form={walletForm} layout="vertical" onFinish={(v) => walletMove.mutate(v)}
              initialValues={{ kind: 'credit', amount: 10000 }}>
              <Form.Item name="kind" label={L(f, 'عملیات', 'Operation')}>
                <Select options={[
                  { value: 'credit', label: L(f, 'شارژ', 'Credit') },
                  { value: 'debit', label: L(f, 'کسر', 'Debit') },
                ]} />
              </Form.Item>
              <Form.Item name="amount" label={L(f, 'مبلغ (تومان)', 'Amount (Toman)')}
                rules={[{ validator: (_: unknown, v: unknown) =>
                  typeof v === 'number' && Number.isInteger(v) && v >= 1
                    ? Promise.resolve()
                    : Promise.reject(new Error(L(f, 'مبلغ باید عدد صحیح بیشتر از صفر باشد؛ اعشاری پذیرفته نمی‌شود', 'Amount must be an integer greater than zero; decimals are not accepted'))) }]}>
                <InputNumber min={1} step={1} precision={0} style={{ width: '100%' }} {...localeNumberProps(f)} />
              </Form.Item>
            </Form>
          </>
        )}
      </Modal>
    </Space>
  )
}
