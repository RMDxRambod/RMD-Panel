import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert, App, Button, Card, Form, Input, InputNumber, Modal, Popconfirm,
  Select, Space, Switch, Table, Tag, Typography,
} from 'antd'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { post, request } from '../api/client'
import { LoadError } from '../components/ui'
import { copyText, useRole, useSeedOnStoredChange } from '../lib/panel'
import { fmtDate, fmtNum } from '../lib/locale'

// Master pages: resellers (multi-tenant panels + PAYG wallet) and
// nodes (gateways joined outbound-only + logical nodes), mirroring
// the host panel sections. Management is admin-only on the server.

const fa = (lang: string) => lang.startsWith('fa')
const L = (f: boolean, faText: string, enText: string) => (f ? faText : enText)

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
  enabled: boolean
  max_users?: number
  node_mode: string
  allowed_node_ids?: string[]
  telegram_user_id?: string
  sub_theme_id?: string
  sub_locked?: boolean
  neon_color?: string
  expires_at?: number
  traffic_cap_bytes?: number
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
interface GatewayRow {
  id: string
  name: string
  owner_reseller_id?: string
  enabled: boolean
  approval_status: string
  online: boolean
  status: string
  domain?: string
  server_ip?: string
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
  cert_not_after?: number
  acme_domain?: string
  acme_email?: string
  acme_status?: string
  last_error?: string
  update_version?: string
  update_url?: string
  update_sha256?: string
  update_status?: string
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

// Controlled ACME inputs, seeded once when the row is opened (mount);
// heartbeat refetches never wipe what is being typed.
function NodeAcmeForm({ g, f, busy, readOnly, onSubmit }: { g: GatewayRow; f: boolean; busy: boolean; readOnly: boolean; onSubmit: (domain: string, email: string) => void }) {
  const [domain, setDomain] = useState(g.acme_domain ?? '')
  const [email, setEmail] = useState(g.acme_email ?? '')
  useEffect(() => {
    setDomain(g.acme_domain ?? '')
    setEmail(g.acme_email ?? '')
    // Seed on open (per gateway) only, not on every heartbeat refetch.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [g.id])
  return (
    <Space wrap>
      <Input dir="ltr" placeholder="dns.example.com" value={domain} disabled={readOnly}
        onChange={(e) => setDomain(e.target.value)} style={{ width: '100%', maxWidth: 220 }} />
      <Input dir="ltr" placeholder="email (optional)" value={email} disabled={readOnly}
        onChange={(e) => setEmail(e.target.value)} style={{ width: '100%', maxWidth: 200 }} />
      <Button size="small" loading={busy} disabled={readOnly || busy} onClick={() => onSubmit(domain.trim(), email.trim())}>
        {L(f, 'صدور/تمدید گواهی روی نود', 'Issue/renew cert on node')}
      </Button>
      {g.acme_status && <Tag>{g.acme_status}</Tag>}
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
    refetchInterval: 15000,
  })
  const invalidate = () => qc.invalidateQueries({ queryKey: ['gateways'] })
  const act = useMutation({
    mutationFn: ({ id, action, extra }: { id: string; action: string; extra?: Record<string, unknown> }) =>
      post<Record<string, unknown>>(`/api/nodes/gateways/${id}/action`, { action, ...extra }),
    onSuccess: (out) => {
      invalidate()
      if (typeof out.join_code === 'string') setJoinCode(out.join_code)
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
      title={L(f, 'کلید اتصال این نود چرخش بخورد؟ نود در heartbeat بعدی کلید تازه را می‌گیرد و کلید قبلی از کار می‌افتد.', 'Rotate this node credential? The node picks up the new key on its next heartbeat and the old key stops working.')}
      okText={L(f, 'بله، بچرخان', 'Yes, rotate')} cancelText={L(f, 'انصراف', 'Cancel')}
      onConfirm={() => void gatewayAction(g, 'rotate-credential')}>
      <Button size="small" loading={rowBusy(g.id)} disabled={readOnly || rowBusy(g.id)}>{L(f, 'چرخش کلید', 'Rotate key')}</Button>
    </Popconfirm>
  )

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
                {!g.is_internal && (
                  <Space direction="vertical" size={8} style={{ width: '100%' }}>
                    <Space wrap>
                      <Button size="small" disabled={readOnly || rowBusy(g.id)} aria-label={`${L(f, 'به‌روزرسانی نود', 'Update node')}: ${g.name}`} onClick={() => openUpdate(g)}>
                        {L(f, 'آپدیت نود', 'Update node')}
                      </Button>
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
                      <Tag color={g.doh_running === true ? 'green' : 'default'}>{g.doh_running === undefined ? '—' : g.doh_running ? L(f, 'در حال اجرا', 'Running') : L(f, 'متوقف', 'Stopped')}</Tag>
                      <span>DoT:</span>
                      <Switch size="small" checked={g.dot_enabled === true} disabled={readOnly || rowBusy(g.id) || g.dot_enabled === undefined}
                        aria-label={L(f, `فعال بودن DoT نود ${g.name}`, `DoT enabled on node ${g.name}`)}
                        onChange={(v) => void gatewayAction(g, v ? 'dot-enable' : 'dot-disable')} />
                      <Tag color={g.dot_running === true ? 'green' : 'default'}>{g.dot_running === undefined ? '—' : g.dot_running ? L(f, 'در حال اجرا', 'Running') : L(f, 'متوقف', 'Stopped')}</Tag>
                      {g.transports_available === false && <Tag color="orange">{L(f, 'گواهی DoH/DoT ندارد', 'No DoH/DoT certificate')}</Tag>}
                      {g.transports_available === undefined && <Tag>—</Tag>}
                      {g.cert_not_after ? <Typography.Text type="secondary">{L(f, 'انقضای گواهی', 'Cert expiry')}: {fmtDate(f, new Date(g.cert_not_after * 1000))}</Typography.Text> : null}
                    </Space>
                    {g.transports_error && <Alert type="error" showIcon message={g.transports_error} />}
                    <Typography.Text type="secondary">
                      {L(f, 'تغییر DoH/DoT در heartbeat بعدی نود اعمال می‌شود (حداکثر حدود ۳۰ ثانیه وقتی نود آنلاین است). گواهی با ACME روی خود نود صادر می‌شود؛ دامنه باید به IP همان نود اشاره کند.',
                        'DoH/DoT changes apply on the node\'s next heartbeat (~30s when online). The certificate is issued by ACME on the node itself; the domain must point at that node.')}
                    </Typography.Text>
                    <NodeAcmeForm key={g.id} g={g} f={f} busy={rowBusy(g.id)} readOnly={readOnly}
                      onSubmit={(acme_domain, acme_email) => void gatewayAction(g, 'acme-set', { acme_domain, acme_email })} />
                    {(g.recent_queries?.length ?? 0) > 0 && (
                      <>
                        <Typography.Text strong>{L(f, 'لاگ زندهٔ کوئری (گزارش heartbeat نود، فقط مدیر)', 'Live query log (node heartbeat report, admin only)')}</Typography.Text>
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
                <Space>
                  <span>{g.name}</span>
                  {g.is_internal && <Tag color="blue">{L(f, 'پیش‌فرض/داخلی', 'Default/internal')}</Tag>}
                </Space>
              ),
            },
            {
              title: L(f, 'وضعیت', 'Status'),
              render: (_, g) => (
                <Space direction="vertical" size={4}>
                  {statusTag(g)}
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
            { title: L(f, 'دامنه / IP', 'Domain / IP'), render: (_, g) => g.domain || g.server_ip || '—' },
            { title: L(f, 'نسخه', 'Version'), dataIndex: 'version', render: (v?: string) => v || '—' },
            { title: L(f, 'مصرف', 'Usage'), render: (_, g) => fmtBytes(g.usage_bytes) },
            { title: L(f, 'نودها', 'Nodes'), render: (_, g) => g.nodes?.length ?? 0 },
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
      </Modal>
      <Modal open={!!updateFor}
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
              rules={[{ required: true, whitespace: true, message: L(f, 'نسخه را وارد کنید', 'Enter the version') }]}>
              <Input dir="ltr" placeholder="1.0.43" />
            </Form.Item>
            <Form.Item name="update_url" label={L(f, 'آدرس فایل آپدیت (HTTPS)', 'Update file URL (HTTPS)')}
              rules={[
                { required: true, whitespace: true, message: L(f, 'آدرس را وارد کنید', 'Enter the URL') },
                { pattern: /^https:\/\/\S+$/, message: L(f, 'آدرس باید با https:// شروع شود', 'URL must start with https://') },
              ]}>
              <Input dir="ltr" placeholder="https://example.com/rmd-node-1.0.43" />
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
  const [walletFor, setWalletFor] = useState<ResellerRow | null>(null)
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
  const themeOptions = [
    { value: '', label: L(f, 'تم پیش‌فرض پنل', 'Panel default theme') },
    ...(themes.data?.builtin ?? []).map((t) => ({ value: t.id, label: f ? t.name_fa : t.name_en })),
    ...(themes.data?.imported ?? []).map((t) => ({ value: t.id, label: t.name })),
  ]
  const nodeOptions = (gateways.data?.gateways ?? [])
    .filter((g) => !g.owner_reseller_id)
    .flatMap((g) => (g.nodes ?? []).map((n) => ({ value: n.id, label: `${g.name} / ${n.name}${n.is_internal ? ` (${L(f, 'پیش‌فرض/داخلی', 'Default/internal')})` : ''}` })))
  const invalidate = () => qc.invalidateQueries({ queryKey: ['resellers'] })

  const save = useMutation({
    mutationFn: (values: Record<string, unknown>) => {
      // Always send neon_color / traffic_cap_gb / expires_at so an edit
      // can never silently drop (or keep stale) values; expires_at goes
      // on the wire as unix seconds (0 = lifetime), not the form string.
      const expiresMs = values.expires_at ? new Date(values.expires_at as string).getTime() : 0
      if (values.expires_at && !Number.isFinite(expiresMs)) {
        throw new Error(L(f, 'تاریخ انقضا معتبر نیست', 'Expiry date is not valid'))
      }
      const payload = {
        ...values,
        neon_color: typeof values.neon_color === 'string' ? values.neon_color.trim() : '',
        traffic_cap_gb: Number(values.traffic_cap_gb ?? 0) || 0,
        expires_at: values.expires_at ? Math.floor(expiresMs / 1000) : 0,
      }
      return edit
        ? request(`/api/resellers/${edit.id}`, { method: 'PUT', body: JSON.stringify(payload) })
        : post('/api/resellers', payload)
    },
    onSuccess: () => { form.resetFields(); setEdit(null); setCreateOpen(false); invalidate(); message.success(L(f, 'ذخیره شد', 'Saved')) },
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
    allowed_node_ids: r.allowed_node_ids ?? [], billing_mode: r.wallet?.billing_mode ?? 'legacy',
    telegram_user_id: r.telegram_user_id,
    sub_theme_id: r.sub_theme_id ?? '', sub_locked: !!r.sub_locked,
    neon_color: r.neon_color ?? '',
    traffic_cap_gb: r.traffic_cap_bytes ? r.traffic_cap_bytes / 1024 ** 3 : 0,
    expires_at: unixToLocalInput(r.expires_at),
  })
  const openEdit = (r: ResellerRow) => {
    setEdit(r)
    form.setFieldsValue(resellerFormValues(r))
  }
  // destroyOnHidden unmounts the modal form; re-seed once it has mounted
  // so the prefill (and the empty password) is what the admin sees.
  useEffect(() => {
    if (edit) form.setFieldsValue(resellerFormValues(edit))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [edit])
  const closeResellerForm = () => {
    form.resetFields()
    setEdit(null)
    setCreateOpen(false)
  }

  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <Space wrap style={{ justifyContent: 'space-between', width: '100%' }}>
        <Typography.Title level={1} style={{ margin: 0 }}>{L(f, 'نماینده‌ها', 'Resellers')}</Typography.Title>
        <Button type="primary" onClick={() => { form.resetFields(); setCreateOpen(true) }}>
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
            { title: L(f, 'صورتحساب', 'Billing'), responsive: ['md'], render: (_, r) => r.wallet?.billing_mode ?? 'legacy' },
            { title: L(f, 'موجودی پنل (تومان)', 'Panel balance (Toman)'), responsive: ['md'], render: (_, r) => r.wallet?.balance_toman ?? '0' },
            { title: L(f, 'کاربران', 'Users'), dataIndex: 'users', responsive: ['md'] },
            {
              title: L(f, 'انقضا', 'Expiry'),
              responsive: ['md'],
              render: (_, r) => (r.expires_at ? fmtDate(f, new Date(r.expires_at * 1000)) : L(f, 'نامحدود', 'Lifetime')),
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
                  <Button size="small" aria-label={`${L(f, 'کیف پول نماینده', 'Reseller wallet')}: ${r.username}`} onClick={() => { walletForm.resetFields(); setWalletFor(r) }}>{L(f, 'کیف پول پنل', 'Panel wallet')}</Button>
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
      <Card title={L(f, 'فروش پنل Pay as you go', 'Pay-as-you-go panel sales')} loading={data.isLoading}>
        {data.error && !data.data && <LoadError error={data.error} onRetry={() => void data.refetch()} />}
        <Form form={paygForm} layout="vertical"
          disabled={!data.data?.payg}
          onFinish={(v) => savePayg.mutate(v)}>
          <Space wrap align="start">
            <Form.Item name="fixed_hourly" label={L(f, 'هزینه ثابت (تومان/ساعت)', 'Fixed fee (Toman/hour)')}>
              <InputNumber min={0} />
            </Form.Item>
            <Form.Item name="user_hourly" label={L(f, 'هر کاربر فعال (تومان/ساعت)', 'Per active user (Toman/hour)')}>
              <InputNumber min={0} />
            </Form.Item>
            <Form.Item name="min_charge" label={L(f, 'حداقل شارژ (تومان)', 'Minimum charge (Toman)')}>
              <InputNumber min={0} />
            </Form.Item>
            <Form.Item name="panel_min_balance" label={L(f, 'حداقل موجودی شروع پنل', 'Panel minimum balance')}>
              <InputNumber min={0} />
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
              <InputNumber min={0} />
            </Form.Item>
            <Form.Item name="display_dns_price" label={L(f, 'قیمت نمایشی DNS (تومان)', 'Displayed DNS price (Toman)')}>
              <InputNumber min={0} />
            </Form.Item>
          </Space>
          <Button type="primary" htmlType="submit" loading={savePayg.isPending} disabled={!data.data?.payg || savePayg.isPending}>{L(f, 'ذخیره', 'Save')}</Button>
        </Form>
      </Card>
      <Modal open={createOpen || !!edit}
        title={edit ? L(f, 'ویرایش نماینده', 'Edit reseller') : L(f, 'نماینده جدید', 'New reseller')}
        closable={!save.isPending} maskClosable={!save.isPending} keyboard={!save.isPending}
        cancelButtonProps={{ disabled: save.isPending }}
        onCancel={closeResellerForm}
        destroyOnHidden
        onOk={() => form.submit()} confirmLoading={save.isPending}>
        <Form form={form} layout="vertical" onFinish={(v) => save.mutate(v)}
          initialValues={{ node_mode: 'own', billing_mode: 'payg', enabled: true, max_users: 0 }}>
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
          <Form.Item name="allowed_node_ids" label={L(f, 'نودهای مجاز مستر', 'Allowed master nodes')}>
            <Select mode="multiple" options={nodeOptions} />
          </Form.Item>
          <Form.Item name="billing_mode" label={L(f, 'صورتحساب', 'Billing')}>
            <Select options={[
              { value: 'payg', label: 'Pay as you go' },
              { value: 'trial', label: L(f, 'تست', 'Trial') },
              { value: 'legacy', label: L(f, 'قدیمی', 'Legacy') },
            ]} />
          </Form.Item>
          <Form.Item name="max_users" label={L(f, 'سقف کاربر (۰=نامحدود، غیر PAYG)', 'User cap (0=unlimited, non-PAYG)')}>
            <InputNumber min={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="traffic_cap_gb" label={L(f, 'سقف ترافیک (گیگ، ۰=نامحدود)', 'Traffic cap (GB, 0=unlimited)')}>
            <InputNumber min={0} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="expires_at" label={L(f, 'انقضای نماینده (خالی=نامحدود)', 'Reseller expiry (empty=lifetime)')} extra={f ? 'تقویم انتخابگر میلادی است؛ تاریخ شمسی نماینده در فهرست نماینده‌ها دیده می‌شود.' : undefined}>
            <Input type="datetime-local" dir="ltr" />
          </Form.Item>
          <Form.Item name="sub_theme_id" label={L(f, 'تم صفحهٔ اشتراک کاربران نماینده', 'Subscription theme for this reseller')}>
            <Select options={themeOptions} />
          </Form.Item>
          <Form.Item name="sub_locked" label={L(f, 'قفل برند/تم (نماینده نتواند عوض کند)', 'Lock brand/theme (reseller cannot change)')} valuePropName="checked"><Switch /></Form.Item>
          <Form.Item name="enabled" label={L(f, 'فعال', 'Enabled')} valuePropName="checked"><Switch /></Form.Item>
        </Form>
      </Modal>
      <Modal open={!!walletFor} title={L(f, 'کیف پول پنل', 'Panel wallet')}
        closable={!walletMove.isPending} maskClosable={!walletMove.isPending} keyboard={!walletMove.isPending}
        destroyOnHidden
        onCancel={() => { if (!walletMove.isPending) { walletForm.resetFields(); setWalletFor(null) } }}
        footer={[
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
          <Form.Item name="amount" label={L(f, 'مبلغ (تومان)', 'Amount (Toman)')} rules={[{ required: true, type: 'number', min: 1, message: L(f, 'مبلغ باید بیشتر از صفر باشد', 'Amount must be greater than zero') }]}>
            <InputNumber min={1} style={{ width: '100%' }} />
          </Form.Item>
        </Form>
      </Modal>
    </Space>
  )
}
