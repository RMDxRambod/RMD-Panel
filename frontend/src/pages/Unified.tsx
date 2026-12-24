import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Alert, App, Button, Card, Form, Input, InputNumber, Modal, Popconfirm,
  Select, Space, Switch, Table, Tag, Typography,
} from 'antd'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { post, request } from '../api/client'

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
  config_version: number
  nodes: LogicalNode[]
}

const fmtBytes = (n?: number) => {
  if (!n) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++ }
  return `${v.toFixed(1)} ${units[i]}`
}

export function Servers() {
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
    onSuccess: (out) => { setCreateOpen(false); setJoinCode(out.join_code); invalidate() },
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
    onSuccess: () => { setNodeFor(null); invalidate() },
    onError: (e: Error) => message.error(e.message),
  })
  const removeNode = useMutation({
    mutationFn: (id: string) => request(`/api/nodes/logical/${id}`, { method: 'DELETE' }),
    onSuccess: invalidate,
    onError: (e: Error) => message.error(e.message),
  })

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
      <Space style={{ justifyContent: 'space-between', width: '100%' }}>
        <Typography.Title level={3} style={{ margin: 0 }}>{L(f, 'نودها', 'Nodes')}</Typography.Title>
        <Button type="primary" onClick={() => setCreateOpen(true)}>
          {L(f, 'افزودن سرور نود', 'Add node server')}
        </Button>
      </Space>
      <Alert type="info" showIcon message={L(f,
        'پنل سرور خودش موتور DNS است و هم‌زمان master هم هست: نودها با کد اتصال یک‌بارمصرف وصل می‌شوند، بعد از تأیید شما کانفیگ tenantها را می‌گیرند.',
        'This panel is its own DNS engine and a master too: nodes join with a one-time code and receive tenant config after your approval.')} />
      <Card>
        <Table<GatewayRow>
          rowKey="id" loading={gateways.isLoading}
          dataSource={gateways.data?.gateways ?? []} pagination={false}
          expandable={{
            expandedRowRender: (g) => (
              <Space direction="vertical" style={{ width: '100%' }}>
                {(g.nodes ?? []).map((n) => (
                  <Space key={n.id}>
                    <Tag>{n.tenant_id}</Tag>
                    <span>{n.name}</span>
                    <Typography.Text type="secondary">
                      {fmtBytes(n.usage_bytes)} · {n.last_client_count ?? 0} {L(f, 'کاربر', 'users')}
                    </Typography.Text>
                    <Popconfirm title={L(f, 'حذف این نود؟ کاربرانش هم حذف می‌شوند.', 'Delete this node? Its users are deleted too.')}
                      onConfirm={() => removeNode.mutate(n.id)}>
                      <Button size="small" danger>{L(f, 'حذف', 'Delete')}</Button>
                    </Popconfirm>
                  </Space>
                ))}
                <Button size="small" onClick={() => setNodeFor(g)}>{L(f, 'نود منطقی جدید', 'New logical node')}</Button>
              </Space>
            ),
          }}
          columns={[
            { title: L(f, 'نام', 'Name'), dataIndex: 'name' },
            { title: L(f, 'وضعیت', 'Status'), render: (_, g) => statusTag(g) },
            { title: L(f, 'دامنه / IP', 'Domain / IP'), render: (_, g) => g.domain || g.server_ip || '—' },
            { title: L(f, 'نسخه', 'Version'), dataIndex: 'version', render: (v?: string) => v || '—' },
            { title: L(f, 'مصرف', 'Usage'), render: (_, g) => fmtBytes(g.usage_bytes) },
            { title: L(f, 'نودها', 'Nodes'), render: (_, g) => g.nodes?.length ?? 0 },
            {
              title: L(f, 'عملیات', 'Actions'),
              render: (_, g) => (
                <Space wrap>
                  {g.approval_status === 'pending_approval' && <>
                    <Button size="small" type="primary" onClick={() => act.mutate({ id: g.id, action: 'approve' })}>{L(f, 'تأیید', 'Approve')}</Button>
                    <Button size="small" danger onClick={() => act.mutate({ id: g.id, action: 'reject' })}>{L(f, 'رد', 'Reject')}</Button>
                  </>}
                  <Button size="small" onClick={() => act.mutate({ id: g.id, action: 'join-code' })}>{L(f, 'کد اتصال', 'Join code')}</Button>
                  <Button size="small" onClick={() => act.mutate({ id: g.id, action: 'rotate-credential' })}>{L(f, 'چرخش کلید', 'Rotate key')}</Button>
                  <Button size="small" onClick={() => act.mutate({ id: g.id, action: 'cache-flush' })}>{L(f, 'پاک‌کردن کش', 'Flush cache')}</Button>
                  <Button size="small" onClick={() => act.mutate({ id: g.id, action: g.enabled ? 'disable' : 'enable' })}>
                    {g.enabled ? L(f, 'غیرفعال', 'Disable') : L(f, 'فعال', 'Enable')}
                  </Button>
                  <Popconfirm title={L(f, 'حذف سرور نود و کاربرانش؟', 'Delete node server and its users?')}
                    onConfirm={() => removeGateway.mutate(g.id)}>
                    <Button size="small" danger>{L(f, 'حذف', 'Delete')}</Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>
      <Modal open={createOpen} title={L(f, 'سرور نود جدید', 'New node server')}
        onCancel={() => setCreateOpen(false)} onOk={() => form.submit()} confirmLoading={create.isPending}>
        <Form form={form} layout="vertical" onFinish={(v) => create.mutate(v)}>
          <Form.Item name="name" label={L(f, 'نام', 'Name')} rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item name="domain" label={L(f, 'دامنه (اختیاری)', 'Domain (optional)')}><Input dir="ltr" /></Form.Item>
          <Form.Item name="server_ip" label="IP"><Input dir="ltr" /></Form.Item>
        </Form>
      </Modal>
      <Modal open={!!nodeFor} title={L(f, 'نود منطقی جدید', 'New logical node')}
        onCancel={() => setNodeFor(null)} onOk={() => nodeForm.submit()} confirmLoading={createNode.isPending}>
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
        <Typography.Paragraph copyable code style={{ marginTop: 12, wordBreak: 'break-all' }}>{joinCode}</Typography.Paragraph>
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
    .flatMap((g) => (g.nodes ?? []).map((n) => ({ value: n.id, label: `${g.name} / ${n.name}` })))
  const invalidate = () => qc.invalidateQueries({ queryKey: ['resellers'] })

  const save = useMutation({
    mutationFn: (values: Record<string, unknown>) =>
      edit
        ? request(`/api/resellers/${edit.id}`, { method: 'PUT', body: JSON.stringify(values) })
        : post('/api/resellers', values),
    onSuccess: () => { setEdit(null); setCreateOpen(false); invalidate(); message.success(L(f, 'ذخیره شد', 'Saved')) },
    onError: (e: Error) => message.error(e.message),
  })
  const remove = useMutation({
    mutationFn: (id: string) => request(`/api/resellers/${id}`, { method: 'DELETE' }),
    onSuccess: invalidate,
    onError: (e: Error) => message.error(e.message),
  })
  const walletMove = useMutation({
    mutationFn: (values: { kind: string; amount: number }) =>
      post(`/api/resellers/${walletFor?.id}/wallet`, { action: values.kind, kind: 'admin', amount: values.amount, order_id: `ui-${Date.now()}` }),
    onSuccess: () => { setWalletFor(null); invalidate(); message.success(L(f, 'انجام شد', 'Done')) },
    onError: (e: Error) => message.error(e.message),
  })
  const savePayg = useMutation({
    mutationFn: (values: PaygSettings) => post('/api/payg/settings', values),
    onSuccess: () => { invalidate(); message.success(L(f, 'ذخیره شد', 'Saved')) },
    onError: (e: Error) => message.error(e.message),
  })

  const openEdit = (r: ResellerRow) => {
    setEdit(r)
    form.setFieldsValue({
      username: r.username, name: r.name, brand_name: r.brand_name, enabled: r.enabled,
      max_users: r.max_users ?? 0, node_mode: r.node_mode,
      allowed_node_ids: r.allowed_node_ids ?? [], billing_mode: r.wallet?.billing_mode ?? 'legacy',
      telegram_user_id: r.telegram_user_id,
      sub_theme_id: r.sub_theme_id ?? '', sub_locked: !!r.sub_locked,
    })
  }

  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <Space style={{ justifyContent: 'space-between', width: '100%' }}>
        <Typography.Title level={3} style={{ margin: 0 }}>{L(f, 'نماینده‌ها', 'Resellers')}</Typography.Title>
        <Button type="primary" onClick={() => { form.resetFields(); setCreateOpen(true) }}>
          {L(f, 'نماینده جدید', 'New reseller')}
        </Button>
      </Space>
      <Card>
        <Table<ResellerRow>
          rowKey="id" loading={data.isLoading}
          dataSource={data.data?.resellers ?? []} pagination={false}
          columns={[
            { title: L(f, 'نام کاربری', 'Username'), dataIndex: 'username' },
            { title: L(f, 'برند', 'Brand'), render: (_, r) => r.brand_name || r.name || '—' },
            { title: L(f, 'حالت سرور', 'Server mode'), render: (_, r) => r.node_mode === 'master' ? L(f, 'نودهای مستر', 'Master nodes') : L(f, 'نود خودش', 'Own nodes') },
            { title: L(f, 'صورتحساب', 'Billing'), render: (_, r) => r.wallet?.billing_mode ?? 'legacy' },
            { title: L(f, 'موجودی پنل (تومان)', 'Panel balance (Toman)'), render: (_, r) => r.wallet?.balance_toman ?? '0' },
            { title: L(f, 'کاربران', 'Users'), dataIndex: 'users' },
            {
              title: L(f, 'تم ساب', 'Sub theme'),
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
                  <Button size="small" onClick={() => openEdit(r)}>{L(f, 'ویرایش', 'Edit')}</Button>
                  <Button size="small" onClick={() => setWalletFor(r)}>{L(f, 'کیف پول پنل', 'Panel wallet')}</Button>
                  <Popconfirm title={L(f, 'حذف نماینده و کاربرانش؟', 'Delete reseller and its users?')}
                    onConfirm={() => remove.mutate(r.id)}>
                    <Button size="small" danger>{L(f, 'حذف', 'Delete')}</Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      </Card>
      <Card title={L(f, 'فروش پنل Pay as you go', 'Pay-as-you-go panel sales')}>
        <Form form={paygForm} layout="vertical"
          initialValues={data.data?.payg}
          key={data.data ? 'loaded' : 'loading'}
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
          </Space>
          <Button type="primary" htmlType="submit" loading={savePayg.isPending}>{L(f, 'ذخیره', 'Save')}</Button>
        </Form>
      </Card>
      <Modal open={createOpen || !!edit}
        title={edit ? L(f, 'ویرایش نماینده', 'Edit reseller') : L(f, 'نماینده جدید', 'New reseller')}
        onCancel={() => { setEdit(null); setCreateOpen(false) }}
        onOk={() => form.submit()} confirmLoading={save.isPending}>
        <Form form={form} layout="vertical" onFinish={(v) => save.mutate(v)}
          initialValues={{ node_mode: 'own', billing_mode: 'payg', enabled: true, max_users: 0 }}>
          <Form.Item name="username" label={L(f, 'نام کاربری', 'Username')} rules={[{ required: true }]}>
            <Input dir="ltr" disabled={!!edit} />
          </Form.Item>
          <Form.Item name="password" label={L(f, edit ? 'رمز جدید (خالی = بدون تغییر)' : 'رمز عبور', edit ? 'New password (empty = keep)' : 'Password')}
            rules={edit ? [] : [{ required: true }]}>
            <Input.Password dir="ltr" />
          </Form.Item>
          <Form.Item name="brand_name" label={L(f, 'نام برند', 'Brand name')}><Input /></Form.Item>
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
          <Form.Item name="sub_theme_id" label={L(f, 'تم صفحهٔ اشتراک کاربران نماینده', 'Subscription theme for this reseller')}>
            <Select options={themeOptions} />
          </Form.Item>
          <Form.Item name="sub_locked" label={L(f, 'قفل برند/تم (نماینده نتواند عوض کند)', 'Lock brand/theme (reseller cannot change)')} valuePropName="checked"><Switch /></Form.Item>
          <Form.Item name="enabled" label={L(f, 'فعال', 'Enabled')} valuePropName="checked"><Switch /></Form.Item>
        </Form>
      </Modal>
      <Modal open={!!walletFor} title={L(f, 'کیف پول پنل', 'Panel wallet')}
        onCancel={() => setWalletFor(null)} onOk={() => walletForm.submit()} confirmLoading={walletMove.isPending}>
        <Typography.Paragraph>
          {walletFor?.username} · {L(f, 'موجودی', 'Balance')}: {walletFor?.wallet?.balance_toman ?? '0'} {L(f, 'تومان', 'Toman')}
        </Typography.Paragraph>
        <Form form={walletForm} layout="vertical" onFinish={(v) => walletMove.mutate(v)}
          initialValues={{ kind: 'credit', amount: 10000 }}>
          <Form.Item name="kind" label={L(f, 'عملیات', 'Operation')}>
            <Select options={[
              { value: 'credit', label: L(f, 'شارژ', 'Credit') },
              { value: 'debit', label: L(f, 'کسر', 'Debit') },
            ]} />
          </Form.Item>
          <Form.Item name="amount" label={L(f, 'مبلغ (تومان)', 'Amount (Toman)')} rules={[{ required: true }]}>
            <InputNumber min={1} style={{ width: '100%' }} />
          </Form.Item>
        </Form>
      </Modal>
    </Space>
  )
}
