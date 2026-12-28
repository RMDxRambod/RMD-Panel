import { CopyOutlined, EyeInvisibleOutlined, EyeOutlined, ReloadOutlined } from '@ant-design/icons'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { App, Button, Collapse, Form, Input, InputNumber, Modal, Radio, Select, Space, Switch, Typography } from 'antd'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { post, request } from '../../api/client'
import type { ClientRow, PolicyEntry } from '../../api/types'
import { gamingOnlyPlans, profileLabel } from '../../lib/panel'
import { fmtDate, localeNumberParserProps } from '../../lib/locale'
import { LoadError } from '../../components/ui'
import { copyText, fromLocalInput, isProbablyIP, toLocalInput } from './helpers'

interface FormValues {
  name: string
  customer: string
  duration: string // '7' | '30' | '90' | '180' | '365' | 'unlimited' | 'manual'
  manualDays: number | null
  expiry: string
  ip: string
  traffic: number | null
  cycle: string
  policies: string[]
  game_downloads: boolean
  profile_plan: string
  note: string
  enabled: boolean
  uuid: string
  node_id: string
  max_clients: number
}

const QUICK_DAYS = [7, 30, 90, 180, 365]
// Gaming-only: non-gaming categories are never shown or attached.
const NON_GAMING_POLICIES = new Set([
  'enable_discord', 'enable_twitch', 'enable_kick', 'enable_spotify',
  'enable_soundcloud', 'enable_google', 'enable_social',
  'enable_platforms_extra', 'enable_ai', 'enable_dev403',
  'enable_adblock', 'enable_familysafe',
])
// Game downloads are the one exception, matching the host panel's
// «دانلود بازی: باز» option: the matcher opens a download only when this
// custom policy is present AND an enabled game category proxies the
// domain. It is surfaced solely as its own switch below, so it stays
// out of the generic policy picker (and Select all) like the
// non-gaming keys above.
const GAME_DOWNLOADS_POLICY = 'enable_downloads'
const hiddenFromPicker = (key: string) => NON_GAMING_POLICIES.has(key) || key === GAME_DOWNLOADS_POLICY
const expiryForDays = (days: number) => toLocalInput(new Date(Date.now() + days * 86400000).toISOString())

// client === null creates; otherwise edits that client. onCreated receives the server's record
// so the page can show the one-time credentials.
//
// Short form first (name, quick duration, volume, plan, optional initial IP);
// exact expiry, reset cycle, custom policies, note, UUID, secret and traffic
// reset live under "Advanced". The quick-duration control only rewrites the
// exact-expiry field when the admin actually picks a duration, so editing a
// user without touching it never moves their expiry. The device cap
// (max_clients, round 34 host parity) bounds how many IPs may bind at
// once; the IP field is the optional initial/registered address.
export default function ClientFormModal({ open, client, onClose, onCreated, allowedPlans = [] }: { open: boolean; client: ClientRow | null; onClose: () => void; onCreated: (c: ClientRow) => void; allowedPlans?: string[] }) {
  const { t, i18n } = useTranslation()
  const { message, modal } = App.useApp()
  const qc = useQueryClient()
  const [form] = Form.useForm<FormValues>()
  const [secret, setSecret] = useState('')
  const [showSecret, setShowSecret] = useState(true)
  const editing = client !== null
  const duration = Form.useWatch('duration', form)
  const expiry = Form.useWatch('expiry', form)

  // Node assignment: the built-in default node plus every external
  // logical node, exactly like the Nodes page lists them.
  const gateways = useQuery({
    queryKey: ['gateways'],
    queryFn: () => request<{ gateways: Array<{ id: string; name: string; is_internal?: boolean; enabled: boolean; nodes: Array<{ id: string; name: string; is_internal?: boolean }> }> }>('/api/nodes/gateways'),
    enabled: open,
  })
  const nodeOptions = (gateways.data?.gateways ?? []).flatMap((g) =>
    (g.nodes ?? []).map((n) => ({
      value: n.id,
      label: `${g.name} / ${n.name}${n.is_internal ? (i18n.language === 'fa' ? ' (پیش‌فرض/داخلی)' : ' (default/internal)') : ''}${g.enabled ? '' : (i18n.language === 'fa' ? ' — غیرفعال' : ' — disabled')}`,
    })),
  )
  const defaultNodeID = nodeOptions.find((o) => o.value === 'default-internal-node')?.value ?? nodeOptions[0]?.value ?? ''

  const catalog = useQuery({
    queryKey: ['policy-catalog'],
    queryFn: () => request<{ catalog: PolicyEntry[] | null }>('/api/policies'),
    enabled: open,
    staleTime: 5 * 60_000,
  })

  // Re-seed once per open (per client) so an abandoned attempt never
  // leaks into the next one. The Clients page polls every 15s and hands
  // us a fresh client object / allowedPlans array each time; neither may
  // re-seed (and wipe) a form the admin is typing in, so allowedPlans is
  // not a dependency and a ref guards re-seeding for the same client.
  // New users default to 30 days, unlimited volume, first allowed plan.
  const seededFor = useRef<string | null>(null)
  useEffect(() => {
    if (!open) {
      seededFor.current = null
      setSecret('')
      setShowSecret(false)
      return
    }
    const seedKey = client?.id ?? '__new__'
    if (seededFor.current === seedKey) return
    seededFor.current = seedKey
    setShowSecret(false)
    setSecret(client?.register_secret ?? '')
    form.resetFields()
    form.setFieldsValue({
      name: client?.name ?? '',
      customer: client?.customer ?? '',
      duration: client ? 'manual' : '30',
      manualDays: client?.expires_at && !client.expires_at.startsWith('0001-')
        ? Math.max(1, Math.ceil((new Date(client.expires_at).getTime() - Date.now()) / 86400000))
        : 30,
      expiry: client ? toLocalInput(client.expires_at) : expiryForDays(30),
      ip: (client?.allowed_ips ?? []).join(', '),
      traffic: client?.traffic_limit_gb || null,
      cycle: ['daily', 'weekly', 'monthly'].includes(client?.traffic_reset_cycle ?? '') ? client?.traffic_reset_cycle : '',
      policies: (client?.custom_policies ?? []).filter((k) => !hiddenFromPicker(k)),
      // Host parity: game downloads default OPEN on create.
      game_downloads: client ? (client.custom_policies ?? []).includes(GAME_DOWNLOADS_POLICY) : true,
      // Legacy social/combined records edit as gaming.
      profile_plan: 'gaming',
      note: client?.note ?? '',
      enabled: client?.enabled ?? true,
      uuid: client?.uuid ?? '',
      node_id: client?.node_id || 'default-internal-node',
      max_clients: Math.max(1, client?.max_clients || 1),
    })
  }, [open, client, form])

  const pickDuration = (value: string) => {
    if (value === 'unlimited') form.setFieldValue('expiry', '')
    else if (value === 'manual') {
      const days = form.getFieldValue('manualDays')
      if (days && days > 0) form.setFieldValue('expiry', expiryForDays(days))
    } else form.setFieldValue('expiry', expiryForDays(Number(value)))
  }

  const refresh = () => qc.invalidateQueries({ queryKey: ['clients'] })
  const fail = (e: Error) => void message.error(e.message)

  const save = useMutation({
    mutationFn: async (v: FormValues) => {
      const lockedKeys = new Set((catalog.data?.catalog ?? []).filter((p) => p.locked).map((p) => p.key))
      // The picker never carries the downloads key, so filtering it out
      // here and re-adding it only when the switch is on adds/removes
      // exactly that one policy and leaves the rest untouched.
      const selectedPolicies = (v.policies ?? []).filter((k) => !hiddenFromPicker(k) && !lockedKeys.has(k))
      const base = {
        traffic_limit_gb: v.traffic ?? 0,
        traffic_reset_cycle: v.cycle ?? '',
        custom_policies: v.game_downloads ? [...selectedPolicies, GAME_DOWNLOADS_POLICY] : selectedPolicies,
        profile_plan: 'gaming',
        max_clients: Math.min(100, Math.max(1, Math.round(v.max_clients || 1))),
      }
      const exp = fromLocalInput(v.expiry)
      // Host parity: the full registered-IP list at creation and
      // on edit (comma-separated, bounded by the device cap).
      const allowedIps = (v.ip ?? '').split(/[,;\s]+/).map((x) => x.trim()).filter(Boolean)
      if (!client) {
        return post<ClientRow>('/api/clients/add', {
          ...base,
          name: v.name.trim(),
          customer: (v.customer ?? '').trim(),
          allowed_ips: allowedIps,
          expires_at: exp || undefined,
          enabled: v.enabled,
          note: (v.note ?? '').trim(),
          node_id: v.node_id || defaultNodeID,
        })
      }
      return request<ClientRow>(`/api/clients/${client.id}`, {
        method: 'PUT',
        body: JSON.stringify({
          ...base,
          name: v.name.trim(),
          customer: (v.customer ?? '').trim(),
          uuid: v.uuid.trim(),
          allowed_ips: allowedIps,
          expires_at: exp || '0001-01-01T00:00:00Z',
          enabled: v.enabled,
          note: (v.note ?? '').trim(),
          node_id: v.node_id || defaultNodeID,
        }),
      })
    },
    onSuccess: async (res) => {
      await refresh()
      onClose()
      if (client) void message.success(t('clients.saved'))
      else onCreated(res)
    },
    onError: fail,
  })

  const regenSecret = useMutation({
    mutationFn: () => post<{ register_secret: string }>(`/api/clients/${client?.id}/regenerate-register-secret`, {}),
    onSuccess: (r) => {
      setSecret(r.register_secret)
      setShowSecret(true)
      void refresh()
      void message.success(t('clients.secretRegen'))
    },
    onError: fail,
  })
  const regenUuid = useMutation({
    mutationFn: () => post<{ uuid: string }>(`/api/clients/${client?.id}/regenerate-uuid`, {}),
    onSuccess: (r) => {
      form.setFieldValue('uuid', r.uuid)
      void refresh()
      void message.success(t('clients.uuidRegen'))
    },
    onError: fail,
  })
  const resetTraffic = useMutation({
    mutationFn: () => post(`/api/clients/${client?.id}/reset-traffic`, {}),
    onSuccess: () => {
      void refresh()
      void message.success(t('clients.trafficReset'))
    },
    onError: fail,
  })

  const expiryHint = expiry
    ? t('clients.durationUntil', { date: fmtDate(i18n.language === 'fa', new Date(expiry)) })
    : t('clients.lifetime')

  const pending = save.isPending || regenSecret.isPending || regenUuid.isPending || resetTraffic.isPending
  return (
    <Modal
      open={open}
      title={editing ? t('clients.edit') : t('clients.add')}
      closable={!pending}
      maskClosable={!pending}
      keyboard={!pending}
      cancelButtonProps={{ disabled: pending }}
      okButtonProps={{ disabled: pending || (editing && catalog.isLoading && !catalog.data) }}
      onCancel={() => { if (!pending) onClose() }}
      onOk={() => form.submit()}
      okText={editing ? t('clients.save') : t('clients.add')}
      cancelText={t('common.cancel')}
      confirmLoading={save.isPending}
      destroyOnHidden
      width="min(520px, calc(100vw - 24px))"
    >
      <Form form={form} layout="vertical" onFinish={(v) => save.mutate(v)} style={{ marginTop: 16 }}>
        <Space align="start" style={{ display: 'flex', flexWrap: 'wrap' }} styles={{ item: { flex: '1 1 200px' } }}>
          <Form.Item name="name" label={t('clients.fName')} rules={[{ required: true, whitespace: true, message: t('clients.required') }]}>
            <Input maxLength={80} autoFocus />
          </Form.Item>
          <Form.Item name="customer" label={i18n.language === 'fa' ? 'مشتری' : 'Customer'}>
            <Input maxLength={80} />
          </Form.Item>
        </Space>

        <Form.Item name="duration" label={t('clients.fDuration')} extra={expiryHint}>
          <Radio.Group
            optionType="button"
            style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}
            onChange={(e) => pickDuration(e.target.value as string)}
            options={[
              ...QUICK_DAYS.map((d) => ({ value: String(d), label: t('clients.days', { n: d }) })),
              { value: 'unlimited', label: t('clients.unlimited') },
              { value: 'manual', label: t('clients.manualDays') },
            ]}
          />
        </Form.Item>
        {duration === 'manual' && (
          <Form.Item name="manualDays" label={t('clients.manualDaysLabel')}>
            <InputNumber {...localeNumberParserProps}
              min={1}
              step={1}
              style={{ width: '100%' }}
              onChange={(days) => {
                if (days && days > 0) form.setFieldValue('expiry', expiryForDays(days))
              }}
            />
          </Form.Item>
        )}

        <Space align="start" style={{ display: 'flex', flexWrap: 'wrap' }} styles={{ item: { flex: '1 1 160px' } }}>
          <Form.Item name="traffic" label={t('clients.fTrafficShort')} extra={t('clients.fTrafficShortHint')}>
            <InputNumber {...localeNumberParserProps} min={0} step={0.5} style={{ width: '100%' }} placeholder={t('clients.unlimited')} />
          </Form.Item>
          <Form.Item
            name="max_clients"
            label={i18n.language === 'fa' ? 'تعداد دستگاه' : 'Devices'}
            extra={i18n.language === 'fa' ? 'حداکثر IP هم‌زمان (۱ تا ۱۰۰)' : 'Max simultaneous IPs (1-100)'}
            rules={[{ type: 'number', min: 1, max: 100, message: i18n.language === 'fa' ? 'بین ۱ تا ۱۰۰' : 'Between 1 and 100' }]}
          >
            <InputNumber {...localeNumberParserProps} min={1} max={100} step={1} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item name="profile_plan" label={t('clients.fProfile')}>
            <Select
              options={gamingOnlyPlans(allowedPlans).map((p) => ({
                value: p,
                label: profileLabel(p, i18n.language === 'fa'),
              }))}
            />
          </Form.Item>
        </Space>

        {gateways.error && !gateways.data && (
          <LoadError error={gateways.error} onRetry={() => void gateways.refetch()} />
        )}
        {catalog.error && !catalog.data && (
          <>
            <LoadError error={catalog.error} onRetry={() => void catalog.refetch()} />
            <Typography.Text type="warning" style={{ display: 'block', marginBottom: 12, fontSize: 12.5 }}>
              {i18n.language === 'fa'
                ? 'فهرست سیاست‌ها بارگذاری نشد، اما ساخت/ذخیرهٔ سادهٔ کاربر همچنان ممکن است؛ سیاست‌های فعلی دست‌نخورده می‌مانند.'
                : 'The policy catalog failed to load, but a simple create/save still works; existing policies stay untouched.'}
            </Typography.Text>
          </>
        )}
        <Form.Item name="node_id" label={i18n.language === 'fa' ? 'نود' : 'Node'}
          extra={i18n.language === 'fa' ? 'کاربر روی همین نود سرویس می‌گیرد؛ نود پیش‌فرض موتور داخلی خود پنل است.' : 'The user is served by this node; the default node is the panel\'s internal engine.'}>
          <Select options={nodeOptions} loading={gateways.isLoading} disabled={gateways.isLoading || (gateways.isError && !gateways.data)} />
        </Form.Item>

        <Form.Item
          name="game_downloads"
          label={i18n.language === 'fa' ? 'دانلود بازی: باز' : 'Game downloads: open'}
          valuePropName="checked"
          extra={i18n.language === 'fa' ? 'دانلود فقط برای دسته‌های بازیِ فعال باز می‌شود.' : 'Downloads open only for enabled game categories.'}
        >
          <Switch />
        </Form.Item>

        <Collapse
          ghost
          items={[
            {
              key: 'advanced',
              label: t('clients.advanced'),
              forceRender: true,
              children: (
                <>
                  <Form.Item
                    name="ip"
                    label={editing ? t('clients.colIp') : t('clients.fIpOptional')}
                    extra={i18n.language === 'fa' ? 'IPهای عمومی مشتری؛ با کاما جدا کنید (تا سقف تعداد دستگاه). خالی یعنی مشتری خودش از لینک اشتراک ثبت کند.' : 'Buyer public IPs, comma-separated (up to the device cap). Empty = the buyer registers from the subscription link.'}
                    rules={[{ validator: (_, v: string) => (!v || v.split(/[,;\s]+/).filter(Boolean).every((x) => isProbablyIP(x.trim())) ? Promise.resolve() : Promise.reject(new Error(t('clients.ipInvalid')))) }]}
                  >
                    <Input dir="ltr" placeholder="2.189.86.32" />
                  </Form.Item>

                  <Form.Item name="enabled" label={t('clients.fEnabled')} valuePropName="checked">
                    <Switch />
                  </Form.Item>

                  <Form.Item name="expiry" label={t('clients.fExpiry')} extra={t('clients.fExpiryHint')}>
                    <Input
                      type="datetime-local"
                      dir="ltr"
                      onChange={(e) => {
                        // Keep the duration control honest: a hand-edited
                        // expiry is a manual duration (or lifetime).
                        const v = e.target.value
                        if (!v) {
                          form.setFieldValue('duration', 'unlimited')
                        } else {
                          const days = Math.ceil((new Date(v).getTime() - Date.now()) / 86400000)
                          form.setFieldValue('duration', 'manual')
                          if (Number.isFinite(days)) form.setFieldValue('manualDays', Math.max(1, days))
                        }
                      }}
                    />
                  </Form.Item>
                  <Form.Item name="cycle" label={t('clients.fCycle')}>
                    <Select
                      options={[
                        { value: '', label: t('clients.cycleNone') },
                        { value: 'daily', label: t('clients.cycleDaily') },
                        { value: 'weekly', label: t('clients.cycleWeekly') },
                        { value: 'monthly', label: t('clients.cycleMonthly') },
                      ]}
                    />
                  </Form.Item>
                  {/* Buttons live outside the named Form.Item: with two
                      children antd cannot bind value/onChange to the
                      Select and the chosen policies never save. */}
                  <Form.Item label={t('clients.fPolicies')} extra={t('clients.fPoliciesHint')}>
                    <Space style={{ marginBottom: 8 }}>
                      <Button
                        size="small"
                        disabled={!catalog.data}
                        onClick={() =>
                          form.setFieldValue(
                            'policies',
                            (catalog.data?.catalog ?? []).filter((p) => !p.locked && !hiddenFromPicker(p.key)).map((p) => p.key),
                          )
                        }
                      >
                        {i18n.language === 'fa' ? 'انتخاب همه' : 'Select all'}
                      </Button>
                      <Button size="small" disabled={!catalog.data} onClick={() => form.setFieldValue('policies', [])}>
                        {i18n.language === 'fa' ? 'پاک‌کردن همه' : 'Clear all'}
                      </Button>
                    </Space>
                    <Form.Item name="policies" noStyle>
                      <Select
                        mode="multiple"
                        allowClear
                        disabled={!catalog.data}
                        loading={catalog.isLoading}
                        optionFilterProp="label"
                        options={(catalog.data?.catalog ?? []).filter((p) => !p.locked && !hiddenFromPicker(p.key)).map((p) => ({ value: p.key, label: p.label || p.key }))}
                      />
                    </Form.Item>
                  </Form.Item>
                  <Form.Item name="note" label={t('clients.fNote')}>
                    <Input.TextArea rows={2} maxLength={500} />
                  </Form.Item>
                  {editing && (
                    <>
                      <Form.Item label={t('clients.fUuid')}>
                        <Space.Compact style={{ width: '100%' }}>
                          <Form.Item
                            name="uuid"
                            noStyle
                            rules={[
                              {
                                pattern: /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/,
                                message: i18n.language === 'fa' ? 'UUID معتبر وارد کنید' : 'Enter a valid UUID',
                              },
                            ]}
                          >
                            <Input dir="ltr" />
                          </Form.Item>
                          <Button icon={<ReloadOutlined />} title={t('clients.regenUuid')} aria-label={t('clients.regenUuid')} loading={regenUuid.isPending} disabled={pending} onClick={() => { if (!pending) modal.confirm({ title: t('clients.regenUuid'), content: t('clients.regenUuidConfirm'), okText: t('clients.regenUuid'), okButtonProps: { danger: true }, cancelText: t('common.cancel'), onOk: () => regenUuid.mutateAsync() }) }} />
                        </Space.Compact>
                      </Form.Item>
                      <Form.Item label={t('clients.fSecret')}>
                        <Space.Compact style={{ width: '100%' }}>
                          <Input dir="ltr" readOnly value={showSecret ? secret : '•'.repeat(Math.min(secret.length, 24))} />
                          <Button icon={showSecret ? <EyeInvisibleOutlined /> : <EyeOutlined />} title={showSecret ? t('clients.hide') : t('clients.show')} aria-label={showSecret ? t('clients.hide') : t('clients.show')} onClick={() => setShowSecret((s) => !s)} />
                          <Button icon={<CopyOutlined />} aria-label={t('clients.copy')} disabled={!secret} onClick={async () => void ((await copyText(secret)) ? message.success(t('clients.copied')) : message.error(t('shared.copyFailed')))} />
                          <Button
                            icon={<ReloadOutlined />}
                            title={t('clients.regenSecret')}
                            aria-label={t('clients.regenSecret')}
                            loading={regenSecret.isPending}
                            onClick={() => modal.confirm({ title: t('clients.regenSecret'), content: t('clients.regenSecretConfirm'), okText: t('clients.regenSecret'), cancelText: t('common.cancel'), onOk: () => regenSecret.mutateAsync() })}
                          />
                        </Space.Compact>
                      </Form.Item>
                      <Button danger loading={resetTraffic.isPending} disabled={pending} onClick={() => { if (!pending) modal.confirm({ title: t('clients.resetTraffic'), content: t('clients.resetTrafficConfirm'), okText: t('clients.resetTraffic'), okButtonProps: { danger: true }, cancelText: t('common.cancel'), onOk: () => resetTraffic.mutateAsync() }) }}>
                        {t('clients.resetTraffic')}
                      </Button>
                    </>
                  )}
                  {!editing && (
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      {t('clients.fPoliciesHint')}
                    </Typography.Text>
                  )}
                </>
              ),
            },
          ]}
        />
      </Form>
    </Modal>
  )
}
