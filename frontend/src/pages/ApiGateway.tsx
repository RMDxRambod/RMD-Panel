import { BookOutlined, EyeInvisibleOutlined, EyeOutlined, ReloadOutlined } from '@ant-design/icons'
import { Alert, App, Button, Card, Input, InputNumber, Modal, Popconfirm, Select, Space, Switch, Table, Tabs, Tag, Typography } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ADMIN_BASE, friendlyApiError, post, request } from '../api/client'
import type { PanelConfig } from '../api/types'
import CopyButton from '../components/CopyButton'
import { LoadError } from '../components/ui'
import ReauthModal, { type Reauth } from '../components/ReauthModal'
import { errText, useConfig } from '../lib/panel'
import { fmtUnixDateTime } from '../lib/locale'

const mask = (k: string) => (k.length > 14 ? `${k.slice(0, 10)}${'•'.repeat(24)}` : '•'.repeat(24))

// API v2 contract: POST /clients {display_name, validity_days} ->
// 201 with the client object itself; the registration link is
// <origin>/ip/<client.token>.
function snippets(base: string, origin: string, key: string): Record<'curl' | 'python' | 'node' | 'php', string> {
  return {
    curl: `# 1. Engine health
curl -X GET "${base}/status" \
  -H "X-API-Key: ${key}"

# 2. Create a client (30 days) — 201 returns the client object
curl -X POST "${base}/clients" \
  -H "X-API-Key: ${key}" \
  -H "Content-Type: application/json" \
  -d '{"display_name":"Gamer-VIP","validity_days":30}'
# registration link: ${origin}/ip/<token from the response>`,
    python: `import requests

API_URL = "${base}"
ORIGIN = "${origin}"
HEADERS = {"X-API-Key": "${key}"}

def create_smartdns_user(username, days=30):
    res = requests.post(f"{API_URL}/clients", headers=HEADERS, json={
        "display_name": username,
        "validity_days": days,
    })
    if res.status_code == 201:
        client = res.json()
        return f"{ORIGIN}/ip/{client['token']}"
    return None`,
    node: `const axios = require('axios');

const client = axios.create({
  baseURL: '${base}',
  headers: { 'X-API-Key': '${key}' },
});

async function onBuySubscription(ctx, username) {
  const { data } = await client.post('/clients', { display_name: username, validity_days: 30 });
  ctx.reply(\`Created. Register IP: ${origin}/ip/\${data.token}\`);
}`,
    php: `<?php
$ch = curl_init("${base}/wallet/123456/adjust");
curl_setopt_array($ch, [
  CURLOPT_RETURNTRANSFER => true,
  CURLOPT_POST => true,
  CURLOPT_HTTPHEADER => [
    "Authorization: Bearer ${key}",
    "Content-Type: application/json",
    "Idempotency-Key: topup-0001",
  ],
  CURLOPT_POSTFIELDS => json_encode(["delta" => 100000]),
]);
echo curl_exec($ch);`,
  }
}

export default function ApiGateway() {
  const { t } = useTranslation()
  const { message, modal } = App.useApp()
  const qc = useQueryClient()
  const { data: cfg, error, refetch } = useConfig()
  const [shown, setShown] = useState(false)
  const [regen, setRegen] = useState(false)
  const [lang, setLang] = useState('curl')

  const bind = useMutation({
    mutationFn: (apiBind: string) => post('/api/settings', { api_bind: apiBind }),
    onSuccess: (_r, apiBind) => {
      void message.success(t(apiBind === '0.0.0.0' ? 'api.bindPublicOn' : 'api.bindPublicOff'))
      void qc.invalidateQueries({ queryKey: ['config'] })
    },
    onError: (e) => void message.error(errText(e, t('shared.failed'))),
  })
  const rotate = useMutation({
    mutationFn: (r: Reauth) => post<{ api_key: string }>('/api/settings/regenerate-api-key', { regenerate: true, ...r }),
    onSuccess: (res) => {
      qc.setQueryData<PanelConfig>(['config'], (c) => (c ? { ...c, server: { ...c.server, api_key: res.api_key } } : c))
      setRegen(false)
      setShown(true)
      void message.success(t('api.regenerated'))
    },
    onError: (e) => void message.error(errText(e, t('shared.failed'))),
  })

  if (error && !cfg) return <Alert type="error" showIcon title={errText(error, t('shared.failed'))} action={<Button size="small" onClick={() => void refetch()}>{t('common.retry')}</Button>} />

  const key = cfg?.server?.api_key ?? ''
  const isPublic = cfg?.server?.api_bind === '0.0.0.0'
  const hasDomain = !!cfg?.tls?.domain?.trim()
  // Origin: TLS domain wins over the raw IP; default ports are dropped.
  const scheme = cfg?.tls?.panel_https ? 'https' : window.location.protocol.replace(':', '')
  const host = cfg?.tls?.domain?.trim() || window.location.hostname
  const port = cfg?.server?.web_port ?? Number(window.location.port || 0)
  const portPart = port && !((scheme === 'https' && port === 443) || (scheme === 'http' && port === 80)) ? `:${port}` : ''
  const origin = `${scheme}://${host}${portPart}`
  const base = `${origin}${ADMIN_BASE}/api/v2`
  const code = snippets(base, origin, 'YOUR_API_KEY')
  const realCode = code

  const onToggle = (want: boolean) => {
    if (!want) return bind.mutate('127.0.0.1')
    if (!hasDomain) return void message.error(t('api.bindNeedsDomain'))
    modal.confirm({
      title: t('api.bindConfirmTitle'),
      content: t('api.bindConfirmBody'),
      okText: t('api.bindConfirmOk'),
      okButtonProps: { danger: true },
      cancelText: t('common.cancel'),
      onOk: () => bind.mutateAsync('0.0.0.0'),
    })
  }

  return (
    <Space orientation="vertical" size="middle" style={{ width: '100%' }}>
      <div>
        <Typography.Title level={1} style={{ margin: 0 }}>
          {t('api.title')}
        </Typography.Title>
        <Typography.Text type="secondary">{t('api.subtitle')}</Typography.Text>
      </div>

      <div className="card-columns">
      <Card loading={!cfg} title={t('api.docs')} extra={<Button type="primary" icon={<BookOutlined />} href={`${ADMIN_BASE}/api/v1/docs`} target="_blank" rel="noopener noreferrer">{t('api.openDocs')}</Button>}>
        <Typography.Text type="secondary">{t('api.docsHelp')}</Typography.Text>
        <div style={{ marginTop: 8 }}>
          <code dir="ltr" style={{ wordBreak: 'break-all' }}>{base}</code>
        </div>
        <Space wrap style={{ marginTop: 10 }}>
          <Button href={`${ADMIN_BASE}/api/v2/docs?lang=fa`} target="_blank" rel="noopener noreferrer">
            راهنمای فارسی API
          </Button>
          <Button href={`${ADMIN_BASE}/api/v2/docs?lang=en`} target="_blank" rel="noopener noreferrer">
            English API guide
          </Button>
          <Button href={`${ADMIN_BASE}/api/v1/openapi.json`} target="_blank" rel="noopener noreferrer">
            openapi.json
          </Button>
        </Space>
      </Card>

      <Card loading={!cfg} title={t('api.exposure')} extra={<Tag color={isPublic ? 'orange' : 'green'}>{isPublic ? t('api.bindPublic') : t('api.bindLocal')}</Tag>}>
        <Space orientation="vertical" style={{ width: '100%' }}>
          <Space align="start">
            <Switch checked={isPublic} loading={bind.isPending} disabled={!cfg || bind.isPending} onChange={onToggle} aria-label={t('api.exposeLabel')} />
            <div>
              <Typography.Text strong>{t('api.exposeLabel')}</Typography.Text>
              <div>
                <Typography.Text type="secondary">{t('api.exposeHelp')}</Typography.Text>
              </div>
            </div>
          </Space>
          <Alert type="warning" showIcon title={t('api.exposeWarn')} />
          {!hasDomain && !isPublic && <Alert type="info" showIcon title={t('api.bindNeedsDomain')} />}
        </Space>
      </Card>

      <Card loading={!cfg} title={t('api.masterKey')} extra={<Button danger icon={<ReloadOutlined />} disabled={!cfg || rotate.isPending} onClick={() => setRegen(true)}>{t('api.regenerate')}</Button>}>
        <Space orientation="vertical" style={{ width: '100%' }}>
          <Typography.Text type="secondary">{t('api.masterKeyHelp')}</Typography.Text>
          <Space.Compact style={{ width: '100%' }}>
            <Input readOnly dir="ltr" value={key ? (shown ? key : mask(key)) : ''} placeholder={t('api.noKey')} style={{ fontFamily: 'monospace' }} aria-label={t('api.masterKey')} />
            <Button icon={shown ? <EyeInvisibleOutlined /> : <EyeOutlined />} disabled={!key} aria-label={shown ? t('api.hide') : t('api.show')} onClick={() => setShown((v) => !v)} />
          </Space.Compact>
          <div>
            <CopyButton type="primary" text={key} disabled={!key} label={t('api.copyKey')} />
          </div>
        </Space>
      </Card>

      <Card loading={!cfg} title={t('api.snippets')}>
        <Tabs
          activeKey={lang}
          onChange={setLang}
          items={(['curl', 'python', 'node', 'php'] as const).map((k) => ({
            key: k,
            label: k === 'curl' ? 'cURL' : k === 'python' ? 'Python' : k === 'node' ? 'Node.js' : 'PHP',
            children: (
              <div>
                <div style={{ textAlign: 'end', marginBottom: 4 }}>
                  <CopyButton text={realCode[k]} label={t('api.copySnippet')} />
                </div>
                <pre dir="ltr" style={{ margin: 0, padding: 12, borderRadius: 8, overflowX: 'auto', background: 'rgba(128,128,128,0.12)', fontSize: 12, textAlign: 'left' }}>
                  {code[k]}
                </pre>
              </div>
            ),
          }))}
        />
        <Typography.Text type="secondary">{t('api.snippetsNote')}</Typography.Text>
      </Card>

      </div>

      <ScopedKeysCard />
      <WebhooksCard />

      <ReauthModal open={regen} danger title={t('api.regenTitle')} body={t('api.regenBody')} okText={t('api.regenerate')} onCancel={() => setRegen(false)} onSubmit={async (r) => void (await rotate.mutateAsync(r))} />
    </Space>
  )
}

// --- Scoped API keys + webhooks (1.0.36; full edit UI 1.0.37) ----------------
// Same records the public API manages; the panel twins under
// /api/public-api/* are admin-session only. Raw keys/secrets are
// shown exactly once, right after creation/rotation.

const API_SCOPES = [
  'read',
  'clients:write',
  'resellers:write',
  'wallet:write',
  'orders:write',
  'tickets:write',
  'nodes:write',
  'webhooks:write',
  'admin',
] as const

const WEBHOOK_EVENTS = [
  'client.created',
  'client.renewed',
  'client.deleted',
  'order.paid',
  'wallet.charged',
  'ticket.created',
  'ticket.replied',
  'reseller.created',
  'node.online',
  'node.offline',
  'ping',
] as const

interface ScopedKey {
  id: string
  name: string
  prefix: string
  scopes: string[]
  rate_per_min: number
  created_at: number
  last_used_at: number
  revoked: boolean
}
interface WebhookRow {
  id: string
  name?: string
  url: string
  events: string[]
  enabled: boolean
  has_secret: boolean
}
interface DeliveryRow {
  id: string
  webhook_id: string
  event: string
  status_code?: number
  attempts: number
  success: boolean
  error?: string
  created_at: number
}

function useFa() {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  return { fa, L: (en: string, faText: string) => (fa ? faText : en) }
}

function ScopedKeysCard() {
  const { L } = useFa()
  const { message, modal } = App.useApp()
  const qc = useQueryClient()
  const [name, setName] = useState('')
  const [scopes, setScopes] = useState<string[]>(['read'])
  const [rate, setRate] = useState(300)
  const [editing, setEditing] = useState<ScopedKey | null>(null)
  // Minting/upgrading/rotating a write-capable key (any scope beyond
  // read) from a session needs reauth server-side (current_password +
  // TOTP when on); the pending action waits here while ReauthModal
  // collects it. Read-only keys stay reauth-free, like the server.
  const sensitiveScopes = (list: string[]) => list.some((s) => s !== 'read')
  const [reauthFor, setReauthFor] = useState<
    { kind: 'create' } | { kind: 'update' } | { kind: 'rotate'; key: ScopedKey } | null
  >(null)
  const [editName, setEditName] = useState('')
  const [editScopes, setEditScopes] = useState<string[]>([])
  const [editRate, setEditRate] = useState(300)
  const keys = useQuery({
    queryKey: ['public-api-keys'],
    queryFn: () => request<{ ok: boolean; data: { items: ScopedKey[] } }>('/api/public-api/api-keys'),
  })
  const invalidate = () => void qc.invalidateQueries({ queryKey: ['public-api-keys'] })
  const showOnce = (raw: string) =>
    modal.success({
      title: L('Copy this key now — it is shown only once', 'همین حالا کپی کنید — فقط یک بار نشان داده می‌شود'),
      content: (
        <Space orientation="vertical" style={{ width: '100%' }}>
          <Input readOnly dir="ltr" value={raw} style={{ fontFamily: 'monospace' }} />
          <CopyButton type="primary" text={raw} label={L('Copy key', 'کپی کلید')} />
        </Space>
      ),
    })
  const create = useMutation({
    mutationFn: (r?: Reauth) =>
      post<{ ok: boolean; data: { api_key: string } }>('/api/public-api/api-keys', {
        name: name || 'API key',
        scopes,
        rate_per_min: rate,
        ...(r ?? {}),
      }),
    onSuccess: (r) => {
      invalidate()
      setName('')
      setReauthFor(null)
      showOnce(r.data.api_key)
    },
    onError: (e, r) => { if (!r) void message.error(errText(e, L('Failed', 'انجام نشد'))) },
  })
  const update = useMutation({
    mutationFn: (r?: Reauth) =>
      request(`/api/public-api/api-keys/${editing?.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ name: editName, scopes: editScopes, rate_per_min: editRate, ...(r ?? {}) }),
      }),
    onSuccess: () => {
      invalidate()
      setEditing(null)
      setReauthFor(null)
      void message.success(L('Key updated', 'کلید ویرایش شد'))
    },
    onError: (e, r) => { if (!r) void message.error(errText(e, L('Failed', 'انجام نشد'))) },
  })
  const act = useMutation({
    mutationFn: (v: { id: string; kind: 'rotate' | 'revoke'; reauth?: Reauth }) =>
      v.kind === 'rotate'
        ? post<{ ok: boolean; data: { api_key: string } }>(`/api/public-api/api-keys/${v.id}/rotate`, { ...(v.reauth ?? {}) })
        : request(`/api/public-api/api-keys/${v.id}`, { method: 'DELETE' }),
    onSuccess: (r: any, v) => {
      invalidate()
      setReauthFor(null)
      if (v.kind === 'rotate' && r?.data?.api_key) showOnce(r.data.api_key)
      else void message.success(L('Done', 'انجام شد'))
    },
    onError: (e, v) => { if (!v.reauth) void message.error(errText(e, L('Failed', 'انجام نشد'))) },
  })
  return (
    <Card title={L('Scoped API keys', 'کلیدهای API با دسترسی جدا')}>
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <Typography.Text type="secondary">
          {L(
            'One key per bot/site with only the scopes it needs. The master key above stays valid as admin.',
            'برای هر ربات/سایت یک کلید جدا با فقط دسترسی‌های لازمش. کلید مستر بالا همچنان ادمین است.',
          )}
        </Typography.Text>
        <Space wrap align="start">
          <Input value={name} disabled={create.isPending} onChange={(e) => setName(e.target.value)} placeholder={L('Key name (e.g. my bot)', 'نام کلید (مثلاً ربات من)')} style={{ width: '100%', maxWidth: 200 }} />
          <Select
            mode="multiple"
            value={scopes}
            onChange={setScopes}
            style={{ minWidth: 260 }}
            options={API_SCOPES.map((s) => ({ value: s, label: s }))}
            placeholder={L('scopes', 'دسترسی‌ها')}
          />
          <InputNumber value={rate} min={1} max={100000} onChange={(v) => setRate(v ?? 300)} addonAfter={L('/min', 'در دقیقه')} />
          <Button type="primary" loading={create.isPending} disabled={scopes.length === 0 || create.isPending} onClick={() => { if (create.isPending) return; if (sensitiveScopes(scopes)) setReauthFor({ kind: 'create' }); else create.mutate(undefined) }}>
            {L('Create key', 'ساخت کلید')}
          </Button>
        </Space>
        {keys.error && !keys.data && <LoadError error={keys.error} onRetry={() => void keys.refetch()} />}
        <Table<ScopedKey>
          rowKey="id"
          size="small"
          loading={keys.isLoading}
          pagination={false}
          dataSource={keys.data?.data.items ?? []}
          columns={[
            { title: L('Name', 'نام'), dataIndex: 'name' },
            { title: L('Key', 'کلید'), responsive: ['md'], render: (_, k) => <code dir="ltr">{k.prefix}</code> },
            {
              title: 'Scopes',
              responsive: ['md'],
              render: (_, k) => (
                <Space wrap size={4}>
                  {k.scopes.map((s) => (
                    <Tag key={s}>{s}</Tag>
                  ))}
                </Space>
              ),
            },
            { title: L('Rate/min', 'نرخ/دقیقه'), responsive: ['md'], render: (_, k) => k.rate_per_min || 300 },
            {
              title: L('Status', 'وضعیت'),
              render: (_, k) => (k.revoked ? <Tag color="red">{L('Revoked', 'لغوشده')}</Tag> : <Tag color="green">{L('Active', 'فعال')}</Tag>),
            },
            {
              title: L('Actions', 'عملیات'),
              render: (_, k) =>
                k.revoked ? null : (
                  <Space wrap>
                    <Button
                      size="small"
                      disabled={act.isPending || update.isPending}
                      onClick={() => {
                        setEditing(k)
                        setEditName(k.name)
                        setEditScopes(k.scopes)
                        setEditRate(k.rate_per_min || 300)
                      }}
                    >
                      {L('Edit', 'ویرایش')}
                    </Button>
                    {sensitiveScopes(k.scopes) ? (
                      <Button size="small" loading={act.isPending} disabled={act.isPending} onClick={() => { if (!act.isPending) setReauthFor({ kind: 'rotate', key: k }) }}>
                        {L('Rotate', 'چرخش')}
                      </Button>
                    ) : (
                      <Popconfirm
                        title={L(
                          `Rotate key “${k.name}”? The old key stops working immediately.`,
                          `کلید «${k.name}» بچرخد؟ کلید قبلی همین حالا از کار می‌افتد.`,
                        )}
                        okText={L('Yes, rotate', 'بله، بچرخان')}
                        cancelText={L('Cancel', 'انصراف')}
                        okButtonProps={{ danger: true, loading: act.isPending, disabled: act.isPending }}
                        onConfirm={() => { if (!act.isPending) act.mutate({ id: k.id, kind: 'rotate' }) }}
                      >
                        <Button size="small" loading={act.isPending} disabled={act.isPending}>
                          {L('Rotate', 'چرخش')}
                        </Button>
                      </Popconfirm>
                    )}
                    <Popconfirm
                      title={L(`Revoke key “${k.name}”? It stops working immediately.`, `کلید «${k.name}» لغو شود؟ همین حالا از کار می‌افتد.`)}
                      okText={L('Yes, revoke', 'بله، لغو کن')}
                      cancelText={L('Cancel', 'انصراف')}
                      okButtonProps={{ danger: true, loading: act.isPending, disabled: act.isPending }}
                      onConfirm={() => { if (!act.isPending) act.mutate({ id: k.id, kind: 'revoke' }) }}
                    >
                      <Button size="small" danger loading={act.isPending} disabled={act.isPending}>
                        {L('Revoke', 'لغو')}
                      </Button>
                    </Popconfirm>
                  </Space>
                ),
            },
          ]}
        />
      </Space>
      <Modal
        open={!!editing}
        title={L('Edit API key', 'ویرایش کلید API')}
        okText={L('Save changes', 'ذخیرهٔ تغییرات')}
        cancelText={L('Cancel', 'انصراف')}
        confirmLoading={update.isPending}
        closable={!update.isPending}
        maskClosable={!update.isPending}
        keyboard={!update.isPending}
        cancelButtonProps={{ disabled: update.isPending }}
        okButtonProps={{ disabled: editScopes.length === 0 || update.isPending }}
        onOk={() => { if (update.isPending) return; if (sensitiveScopes(editScopes)) setReauthFor({ kind: 'update' }); else update.mutate(undefined) }}
        onCancel={() => { if (!update.isPending) setEditing(null) }}
      >
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <div>
            <Typography.Text>{L('Name', 'نام')}</Typography.Text>
            <Input value={editName} maxLength={80} onChange={(e) => setEditName(e.target.value)} />
          </div>
          <div>
            <Typography.Text>{L('Scopes', 'دسترسی‌ها (scope)')}</Typography.Text>
            <Select
              mode="multiple"
              value={editScopes}
              onChange={setEditScopes}
              style={{ width: '100%' }}
              options={API_SCOPES.map((s) => ({ value: s, label: s }))}
              placeholder={L('scopes', 'دسترسی‌ها')}
            />
          </div>
          <div>
            <Typography.Text>{L('Rate limit (requests/minute)', 'سقف درخواست در دقیقه')}</Typography.Text>
            <InputNumber
              value={editRate}
              min={0}
              max={100000}
              style={{ width: '100%' }}
              onChange={(v) => setEditRate(v ?? 300)}
            />
          </div>
        </Space>
      </Modal>
      <ReauthModal
        open={!!reauthFor}
        danger={reauthFor?.kind === 'rotate'}
        title={L('Confirm with your password', 'تأیید با رمز عبور')}
        body={L(
          'A write-capable key is a durable credential, so creating, upgrading or rotating one needs your current password (and the two-factor code when it is on).',
          'کلید دارای دسترسی نوشتن یک اعتبار ماندگار است؛ برای ساخت، ارتقا یا چرخش آن رمز فعلی‌تان لازم است (و کد دومرحله‌ای اگر فعال باشد).',
        )}
        okText={
          reauthFor?.kind === 'create'
            ? L('Create key', 'ساخت کلید')
            : reauthFor?.kind === 'rotate'
              ? L('Yes, rotate', 'بله، بچرخان')
              : L('Save changes', 'ذخیرهٔ تغییرات')
        }
        onCancel={() => setReauthFor(null)}
        onSubmit={async (r) => {
          if (!reauthFor) return
          if (reauthFor.kind === 'create') await create.mutateAsync(r)
          else if (reauthFor.kind === 'update') await update.mutateAsync(r)
          else await act.mutateAsync({ id: reauthFor.key.id, kind: 'rotate', reauth: r })
        }}
      />
    </Card>
  )
}

function WebhooksCard() {
  const { fa, L } = useFa()
  const { message, modal } = App.useApp()
  const qc = useQueryClient()
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [events, setEvents] = useState<string[]>(['order.paid'])
  const [editing, setEditing] = useState<WebhookRow | null>(null)
  const [editName, setEditName] = useState('')
  const [editUrl, setEditUrl] = useState('')
  const [editEvents, setEditEvents] = useState<string[]>([])
  const [editEnabled, setEditEnabled] = useState(true)
  const [editSecret, setEditSecret] = useState('')
  const hooks = useQuery({
    queryKey: ['public-webhooks'],
    queryFn: () => request<{ ok: boolean; data: { items: WebhookRow[] } }>('/api/public-api/webhooks'),
  })
  const deliveries = useQuery({
    queryKey: ['public-webhook-deliveries'],
    queryFn: () =>
      request<{ ok: boolean; data: { items: DeliveryRow[] } }>('/api/public-api/webhooks/deliveries?limit=20'),
  })
  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['public-webhooks'] })
    void qc.invalidateQueries({ queryKey: ['public-webhook-deliveries'] })
  }
  const create = useMutation({
    mutationFn: () =>
      post<{ ok: boolean; data: { secret: string } }>('/api/public-api/webhooks', { name, url, events }),
    onSuccess: (r) => {
      invalidate()
      setName('')
      setUrl('')
      modal.success({
        title: L('Webhook secret — shown only once', 'سیکرت وبهوک — فقط یک بار نشان داده می‌شود'),
        content: (
          <Space orientation="vertical" style={{ width: '100%' }}>
            <Typography.Text type="secondary">
              {L(
                'Verify X-RMD-Signature: t=<unix>,v1=HMAC-SHA256(secret, t + "." + body)',
                'امضا را بررسی کنید: X-RMD-Signature با HMAC-SHA256 روی t + "." + body',
              )}
            </Typography.Text>
            <Input readOnly dir="ltr" value={r.data.secret} style={{ fontFamily: 'monospace' }} />
            <CopyButton type="primary" text={r.data.secret} label={L('Copy secret', 'کپی سیکرت')} />
          </Space>
        ),
      })
    },
    onError: (e) => void message.error(errText(e, L('Failed', 'انجام نشد'))),
  })
  const update = useMutation({
    mutationFn: () =>
      request(`/api/public-api/webhooks/${editing?.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          name: editName,
          url: editUrl,
          events: editEvents,
          enabled: editEnabled,
          ...(editSecret.trim() ? { secret: editSecret.trim() } : {}),
        }),
      }),
    onSuccess: () => {
      invalidate()
      setEditing(null)
      setEditSecret('')
      void message.success(L('Webhook updated', 'وبهوک ویرایش شد'))
    },
    onError: (e) => void message.error(errText(e, L('Failed', 'انجام نشد'))),
  })
  const rotateSecret = useMutation({
    mutationFn: (id: string) => post<{ ok: boolean; data: { secret: string } }>(`/api/public-api/webhooks/${id}/rotate-secret`, {}),
    onSuccess: (r) => {
      invalidate()
      modal.success({
        title: L('Webhook secret — shown only once', 'سیکرت وبهوک — فقط یک بار نشان داده می‌شود'),
        content: (
          <Space orientation="vertical" style={{ width: '100%' }}>
            <Input readOnly dir="ltr" value={r.data.secret} style={{ fontFamily: 'monospace' }} />
            <CopyButton type="primary" text={r.data.secret} label={L('Copy secret', 'کپی سیکرت')} />
          </Space>
        ),
      })
    },
    onError: (e) => void message.error(errText(e, L('Failed', 'انجام نشد'))),
  })
  const act = useMutation({
    mutationFn: (v: { id: string; kind: 'test' | 'toggle' | 'delete'; enabled?: boolean }) => {
      if (v.kind === 'test') return post<any>(`/api/public-api/webhooks/${v.id}/test`, {})
      if (v.kind === 'delete') return request(`/api/public-api/webhooks/${v.id}`, { method: 'DELETE' })
      return request(`/api/public-api/webhooks/${v.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: v.enabled }),
      })
    },
    onSuccess: (r: any, v) => {
      invalidate()
      if (v.kind === 'test') {
        const d = r?.data?.delivery
        void message[d?.success ? 'success' : 'warning'](
          d?.success
            ? L(`Ping delivered (HTTP ${d.status_code})`, `پینگ تحویل شد (HTTP ${d.status_code})`)
            : L(`Ping failed: ${d?.error ?? 'unknown'}`, `پینگ ناموفق: ${friendlyApiError(d?.error ?? '')}`),
        )
      } else void message.success(L('Done', 'انجام شد'))
    },
    onError: (e) => void message.error(errText(e, L('Failed', 'انجام نشد'))),
  })
  return (
    <Card title={L('Webhooks', 'وب‌هوک‌ها')}>
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <Typography.Text type="secondary">
          {L(
            'Signed event delivery (HMAC-SHA256) with retry and a delivery log. Public HTTPS, or HTTP on localhost.',
            'ارسال رویداد با امضای HMAC-SHA256، تلاش مجدد و لاگ تحویل. HTTPS عمومی یا HTTP روی لوکال‌هاست.',
          )}
        </Typography.Text>
        <Space wrap align="start">
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder={L('Name (optional)', 'نام (اختیاری)')} style={{ width: 170 }} />
          <Input value={url} onChange={(e) => setUrl(e.target.value)} dir="ltr" placeholder="https://example.com/hook" style={{ width: '100%', maxWidth: 280 }} />
          <Select
            mode="multiple"
            value={events}
            onChange={setEvents}
            style={{ minWidth: 240 }}
            options={WEBHOOK_EVENTS.map((e) => ({ value: e, label: e }))}
            placeholder="events"
          />
          <Button type="primary" loading={create.isPending} disabled={!url.trim() || events.length === 0 || create.isPending} onClick={() => { if (!create.isPending) create.mutate() }}>
            {L('Add webhook', 'افزودن وبهوک')}
          </Button>
        </Space>
        {hooks.error && !hooks.data && <LoadError error={hooks.error} onRetry={() => void hooks.refetch()} />}
        <Table<WebhookRow>
          rowKey="id"
          size="small"
          loading={hooks.isLoading}
          pagination={false}
          dataSource={hooks.data?.data.items ?? []}
          columns={[
            { title: L('Name', 'نام'), responsive: ['md'], render: (_, h) => h.name || '—' },
            { title: 'URL', render: (_, h) => <code dir="ltr" style={{ overflowWrap: 'anywhere' }}>{h.url}</code> },
            {
              title: L('Events', 'رویدادها'),
              responsive: ['md'],
              render: (_, h) => (
                <Space wrap size={4}>
                  {h.events.map((e) => (
                    <Tag key={e}>{e}</Tag>
                  ))}
                </Space>
              ),
            },
            {
              title: L('Enabled', 'فعال'),
              render: (_, h) => (
                <Switch checked={h.enabled} loading={act.isPending} disabled={act.isPending} onChange={(v) => { if (!act.isPending) act.mutate({ id: h.id, kind: 'toggle', enabled: v }) }} aria-label={`${L('Webhook enabled', 'فعال بودن وبهوک')}: ${h.url}`} />
              ),
            },
            {
              title: L('Actions', 'عملیات'),
              render: (_, h) => (
                <Space wrap>
                  <Button
                    size="small"
                    disabled={act.isPending || update.isPending || rotateSecret.isPending}
                    onClick={() => {
                      setEditing(h)
                      setEditName(h.name ?? '')
                      setEditUrl(h.url)
                      setEditEvents(h.events)
                      setEditEnabled(h.enabled)
                      setEditSecret('')
                    }}
                  >
                    {L('Edit', 'ویرایش')}
                  </Button>
                  <Button
                    size="small"
                    loading={act.isPending}
                    disabled={act.isPending || !h.enabled}
                    title={h.enabled ? undefined : L('Enable the webhook first — the server rejects test pings for a disabled webhook', 'اول وبهوک را فعال کنید؛ سرور تست پینگ وبهوک خاموش را رد می‌کند')}
                    aria-label={h.enabled ? undefined : L('Test ping (enable the webhook first)', 'تست پینگ (اول وبهوک را فعال کنید)')}
                    onClick={() => { if (!act.isPending && h.enabled) act.mutate({ id: h.id, kind: 'test' }) }}
                  >
                    {L('Test ping', 'تست پینگ')}
                  </Button>
                  {!h.enabled && (
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      {L('Enable to test', 'برای تست فعال کنید')}
                    </Typography.Text>
                  )}
                  <Popconfirm
                    title={L(
                      `Rotate the secret of “${h.name || h.url}”? The old secret stops working immediately.`,
                      `سیکرت «${h.name || h.url}» بچرخد؟ سیکرت قبلی همین حالا از کار می‌افتد.`,
                    )}
                    okText={L('Yes, rotate', 'بله، بچرخان')}
                    cancelText={L('Cancel', 'انصراف')}
                    okButtonProps={{ danger: true, loading: rotateSecret.isPending, disabled: rotateSecret.isPending }}
                    onConfirm={() => { if (!rotateSecret.isPending) rotateSecret.mutate(h.id) }}
                  >
                    <Button size="small" loading={rotateSecret.isPending} disabled={rotateSecret.isPending}>
                      {L('Rotate secret', 'چرخش سیکرت')}
                    </Button>
                  </Popconfirm>
                  <Popconfirm
                    title={L(`Delete webhook “${h.name || h.url}”?`, `وبهوک «${h.name || h.url}» حذف شود؟`)}
                    okText={L('Yes, delete', 'بله، حذف کن')}
                    cancelText={L('Cancel', 'انصراف')}
                    okButtonProps={{ danger: true, loading: act.isPending, disabled: act.isPending }}
                    onConfirm={() => { if (!act.isPending) act.mutate({ id: h.id, kind: 'delete' }) }}
                  >
                    <Button size="small" danger loading={act.isPending} disabled={act.isPending}>
                      {L('Delete', 'حذف')}
                    </Button>
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
        <Typography.Text strong>{L('Recent deliveries', 'تحویل‌های اخیر')}</Typography.Text>
        {deliveries.error && !deliveries.data && <LoadError error={deliveries.error} onRetry={() => void deliveries.refetch()} />}
        <Table<DeliveryRow>
          rowKey="id"
          size="small"
          loading={deliveries.isLoading}
          pagination={false}
          dataSource={deliveries.data?.data.items ?? []}
          columns={[
            { title: L('Event', 'رویداد'), dataIndex: 'event' },
            {
              title: L('Result', 'نتیجه'),
              render: (_, d) =>
                d.success ? <Tag color="green">HTTP {d.status_code}</Tag> : <Tag color="red">{d.error || `HTTP ${d.status_code ?? 0}`}</Tag>,
            },
            { title: L('Attempts', 'تلاش'), dataIndex: 'attempts', responsive: ['md'] },
            { title: L('Time', 'زمان'), responsive: ['md'], render: (_, d) => fmtUnixDateTime(fa, d.created_at) },
          ]}
        />
      </Space>
      <Modal
        open={!!editing}
        title={L('Edit webhook', 'ویرایش وبهوک')}
        okText={L('Save changes', 'ذخیرهٔ تغییرات')}
        cancelText={L('Cancel', 'انصراف')}
        confirmLoading={update.isPending}
        closable={!update.isPending}
        maskClosable={!update.isPending}
        keyboard={!update.isPending}
        cancelButtonProps={{ disabled: update.isPending }}
        okButtonProps={{ disabled: !editUrl.trim() || editEvents.length === 0 || update.isPending }}
        onOk={() => update.mutate()}
        onCancel={() => { if (!update.isPending) { setEditSecret(''); setEditing(null) } }}
      >
        <Space orientation="vertical" size={12} style={{ width: '100%' }}>
          <div>
            <Typography.Text>{L('Name', 'نام')}</Typography.Text>
            <Input value={editName} maxLength={80} onChange={(e) => setEditName(e.target.value)} />
          </div>
          <div>
            <Typography.Text>{L('URL', 'آدرس (URL)')}</Typography.Text>
            <Input value={editUrl} dir="ltr" onChange={(e) => setEditUrl(e.target.value)} placeholder="https://example.com/hook" />
          </div>
          <div>
            <Typography.Text>{L('Events', 'رویدادها')}</Typography.Text>
            <Select
              mode="multiple"
              value={editEvents}
              onChange={setEditEvents}
              style={{ width: '100%' }}
              options={WEBHOOK_EVENTS.map((e) => ({ value: e, label: e }))}
              placeholder="events"
            />
          </div>
          <div>
            <Typography.Text>{L('New secret (optional, empty = keep current)', 'سیکرت تازه (اختیاری، خالی = فعلی می‌ماند)')}</Typography.Text>
            <Input.Password value={editSecret} dir="ltr" autoComplete="new-password" onChange={(e) => setEditSecret(e.target.value)} />
          </div>
          <Space>
            <Switch checked={editEnabled} onChange={setEditEnabled} aria-label={L('Enabled', 'فعال')} />
            <Typography.Text>{L('Enabled', 'فعال')}</Typography.Text>
          </Space>
        </Space>
      </Modal>
    </Card>
  )
}
