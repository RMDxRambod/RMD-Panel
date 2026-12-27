import {
  CheckCircleOutlined,
  CopyOutlined,
  DeleteOutlined,
  EditOutlined,
  FieldTimeOutlined,
  InfoCircleOutlined,
  LinkOutlined,
  MoreOutlined,
  PlusOutlined,
  SearchOutlined,
  SendOutlined,
  StopOutlined,
} from '@ant-design/icons'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Alert, App, Button, Card, Descriptions, Dropdown, Empty, Form, Grid, Input, Modal, Pagination, Progress, Select, Space, Table, Typography } from 'antd'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { getToken, post, request } from '../api/client'
import type { ClientRow, ClientsResponse, PanelConfig } from '../api/types'
import { PageHeader, StatusPill } from '../components/ui'
import { profileLabel, useRole } from '../lib/panel'
import { fmtDate, fmtDateTime, fmtNum } from '../lib/locale'
import CopyButton from '../components/CopyButton'
import ClientFormModal from './clients/ClientFormModal'
import { KNOWN, NON_GAMING_KEYS } from './policyMeta'
import { copyText, expiryDate, formatBytes, isProbablyIP, lastSeenDate, linksFor, statusOf, type Status } from './clients/helpers'

// Clean users page: title, search, one status filter, one primary
// "Create user" button and a quiet table. Each row carries only a status
// badge and a three-dot menu — edit, renew, copy links, IP, details,
// enable/disable and delete all live in that menu, never as a button row.
interface Actions {
  readOnly: boolean
  busy: boolean
  edit: (c: ClientRow) => void
  toggle: (c: ClientRow) => void
  renew: (c: ClientRow) => void
  remove: (c: ClientRow) => void
  setIp: (c: ClientRow) => void
  removeIp: (c: ClientRow, ip: string) => void
  details: (c: ClientRow) => void
  copy: (text: string, doneMsg?: string) => void
  copyClient: (c: ClientRow, kind: 'portal' | 'reg' | 'card') => void
}

function Expiry({ c }: { c: ClientRow }) {
  const { t, i18n } = useTranslation()
  const d = expiryDate(c)
  if (!d) return <Typography.Text type="secondary">{t('clients.lifetime')}</Typography.Text>
  const ms = d.getTime() - Date.now()
  return (
    <div style={{ whiteSpace: 'nowrap' }}>
      <div>{fmtDate(i18n.language === 'fa', d)}</div>
      <Typography.Text type={ms > 0 ? 'secondary' : 'danger'} style={{ fontSize: 12 }}>
        {ms > 0 ? t('clients.remaining', { d: Math.floor(ms / 86400000), h: Math.floor((ms % 86400000) / 3600000) }) : t('clients.expired')}
      </Typography.Text>
    </div>
  )
}

function Traffic({ c }: { c: ClientRow }) {
  const { t, i18n } = useTranslation()
  const used = c.traffic_used_bytes > 0 ? c.traffic_used_bytes : 0
  const limit = c.traffic_limit_gb > 0 ? c.traffic_limit_gb : 0
  const next = c.next_traffic_reset ? new Date(c.next_traffic_reset) : null
  const pct = limit ? Math.min(100, Math.round((used / (limit * 1024 ** 3)) * 100)) : 0
  return (
    <div style={{ minWidth: 132 }}>
      <Typography.Text style={{ fontSize: 12.5 }}>
        <bdi dir="ltr">
          {formatBytes(used)}
          {limit ? ` / ${limit} GB` : ''}
        </bdi>
        {!limit && <Typography.Text type="secondary"> · {t('clients.unlimited')}</Typography.Text>}
      </Typography.Text>
      {limit > 0 && (
        <Progress
          percent={pct}
          size="small"
          showInfo={false}
          status={c.quota_exceeded ? 'exception' : 'normal'}
          strokeColor={c.quota_exceeded ? undefined : pct >= 80 ? '#f59e0b' : 'var(--neon-text, #22d3ee)'}
          style={{ margin: '2px 0 0', lineHeight: 1 }}
        />
      )}
      {next && !isNaN(next.getTime()) && (
        <Typography.Text type="secondary" style={{ fontSize: 11 }}>
          {t('clients.resets', { date: fmtDate(i18n.language === 'fa', next) })}
        </Typography.Text>
      )}
    </div>
  )
}

function RowMenu({ c, a }: { c: ClientRow; a: Actions }) {
  const { t } = useTranslation()
  const ips = c.allowed_ips ?? []
  return (
    <Dropdown
      trigger={['click']}
      placement="bottomRight"
      menu={{
        items: [
          ...(a.readOnly
            ? []
            : [
                { key: 'edit', icon: <EditOutlined />, label: t('clients.edit'), disabled: a.busy, onClick: () => a.edit(c) },
                // Lifetime (zero expiry): renewal would cap it, so the
                // item is disabled and says so instead of offering +30d.
                expiryDate(c)
                  ? { key: 'renew', icon: <FieldTimeOutlined />, label: t('clients.renew'), disabled: a.busy, onClick: () => a.renew(c) }
                  : { key: 'renew', icon: <FieldTimeOutlined />, label: t('clients.lifetime'), disabled: true },
              ]),
          { key: 'details', icon: <InfoCircleOutlined />, label: t('clients.details'), onClick: () => a.details(c) },
          // Copy links carry the register secret (card/DoH): a
          // read-only viewer never gets them.
          ...(a.readOnly
            ? []
            : [
                { type: 'divider' as const },
                { key: 'portal', icon: <LinkOutlined />, label: t('clients.copyPortal'), onClick: () => a.copyClient(c, 'portal') },
                { key: 'reg', icon: <LinkOutlined />, label: t('clients.copyReg'), onClick: () => a.copyClient(c, 'reg') },
                { key: 'card', icon: <SendOutlined />, label: t('clients.copyCard'), onClick: () => a.copyClient(c, 'card') },
                { key: 'uuid', icon: <CopyOutlined />, label: t('clients.copyUuid'), disabled: !c.uuid, onClick: () => a.copy(c.uuid) },
              ]),
          { type: 'divider' },
          ...(a.readOnly
            ? []
            : [
                { key: 'setip', icon: <LinkOutlined />, label: ips.length ? t('clients.changeIp') : t('clients.setIp'), disabled: a.busy, onClick: () => a.setIp(c) },
                // Every registered IP is removable on its own, not just ips[0].
                ...ips.map((ip) => ({
                  key: `removeip-${ip}`,
                  icon: <StopOutlined />,
                  label: `${t('clients.removeIp')}: ${ip}`,
                  disabled: a.busy,
                  onClick: () => a.removeIp(c, ip),
                })),
                { type: 'divider' as const },
                {
                  key: 'toggle',
                  icon: c.enabled ? <StopOutlined /> : <CheckCircleOutlined />,
                  label: c.enabled ? t('clients.disable') : t('clients.enable'),
                  disabled: a.busy,
                  onClick: () => a.toggle(c),
                },
                { key: 'delete', icon: <DeleteOutlined />, label: t('clients.delete'), danger: true, disabled: a.busy, onClick: () => a.remove(c) },
              ]),
        ],
      }}
    >
      <Button type="text" icon={<MoreOutlined style={{ fontSize: 18 }} />} aria-label={`${t('clients.colActions')}: ${c.name}`} />
    </Dropdown>
  )
}

function DetailsModal({ c, onClose }: { c: ClientRow | null; onClose: () => void }) {
  const { t, i18n } = useTranslation()
  const { readOnly } = useRole()
  const seen = c ? lastSeenDate(c) : null
  const exp = c ? expiryDate(c) : null
  return (
    <Modal open={c !== null} title={c?.name} onCancel={onClose} footer={null} destroyOnHidden width="min(480px, calc(100vw - 24px))">
      {c && (
        <Descriptions column={1} size="small" styles={{ label: { width: 130 } }}>
          <Descriptions.Item label={t('clients.colStatus')}>
            <StatusPill c={c} />
          </Descriptions.Item>
          <Descriptions.Item label="ID">
            <Typography.Text code dir="ltr">{c.id}</Typography.Text>
          </Descriptions.Item>
          {c.token ? (
            <Descriptions.Item label={t('clients.slug')}>
              <span dir="ltr"><Typography.Text code style={{ fontSize: 12 }}>{c.token}</Typography.Text> {!readOnly && <CopyButton text={c.token} name={t('clients.slug')} />}</span>
            </Descriptions.Item>
          ) : null}
          <Descriptions.Item label={t('clients.colProfile')}>{profileLabel(c.profile_plan, i18n.language === 'fa')}</Descriptions.Item>
          <Descriptions.Item label={t('clients.colIp')}>
            {(c.allowed_ips ?? []).length ? <span dir="ltr">{(c.allowed_ips ?? []).join(', ')}</span> : t('clients.noIp')}
          </Descriptions.Item>
          <Descriptions.Item label={t('clients.colExpiry')}>{exp ? fmtDateTime(i18n.language === 'fa', exp) : t('clients.lifetime')}</Descriptions.Item>
          <Descriptions.Item label={t('clients.colTraffic')}>
            <bdi dir="ltr">
              {formatBytes(Math.max(0, c.traffic_used_bytes || 0))}
              {c.traffic_limit_gb > 0 ? ` / ${c.traffic_limit_gb} GB` : ''}
            </bdi>
          </Descriptions.Item>
          <Descriptions.Item label={t('clients.colQueries')}>{fmtNum(i18n.language === 'fa', c.total_queries)}</Descriptions.Item>
          <Descriptions.Item label={t('clients.colSeen')}>{seen ? fmtDateTime(i18n.language === 'fa', seen) : t('clients.never')}</Descriptions.Item>
          {(() => {
            const shown = (c.custom_policies ?? []).filter((k) => KNOWN.has(k) && !NON_GAMING_KEYS.has(k))
            return shown.length ? (
              <Descriptions.Item label={t('clients.fPolicies')}>
                {shown.map((k) => t(`policies.preset.${k.replace('enable_', '')}.name`, { defaultValue: k.replace('enable_', '') })).join('، ')}
              </Descriptions.Item>
            ) : null
          })()}
          {c.note ? <Descriptions.Item label={t('clients.fNote')}>{c.note}</Descriptions.Item> : null}
          {c.uuid ? (
            <Descriptions.Item label="UUID">
              <span dir="ltr"><Typography.Text code style={{ fontSize: 12 }}>{c.uuid}</Typography.Text> {!readOnly && <CopyButton text={c.uuid} name="UUID" />}</span>
            </Descriptions.Item>
          ) : null}
        </Descriptions>
      )}
    </Modal>
  )
}

function ClientCard({ c, a }: { c: ClientRow; a: Actions }) {
  const { t, i18n } = useTranslation()
  const ips = c.allowed_ips ?? []
  return (
    <Card size="small" styles={{ body: { padding: '12px 14px' } }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <b style={{ overflowWrap: 'anywhere', minWidth: 0 }}>{c.name}</b>
        <StatusPill c={c} />
        <span style={{ marginInlineStart: 'auto', flex: 'none' }}>
          <RowMenu c={c} a={a} />
        </span>
      </div>
      <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
        {profileLabel(c.profile_plan, i18n.language === 'fa')}
        {ips.length ? (
          <>
            {' · '}
            <span dir="ltr">{ips.join(', ')}</span>
          </>
        ) : (
          <> · {t('clients.noIp')}</>
        )}
        {c.token ? (
          <>
            {' · '}
            <span dir="ltr">{c.token.slice(0, 10)}…</span>
          </>
        ) : null}
      </Typography.Text>
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16, marginTop: 10 }}>
        <div>
          <Typography.Text type="secondary" style={{ fontSize: 11.5 }}>{t('clients.colExpiry')}</Typography.Text>
          <Expiry c={c} />
        </div>
        <div style={{ flex: 1, maxWidth: 200 }}>
          <Typography.Text type="secondary" style={{ fontSize: 11.5 }}>{t('clients.colTraffic')}</Typography.Text>
          <Traffic c={c} />
        </div>
      </div>
    </Card>
  )
}

function SetIpModal({ client, onClose }: { client: ClientRow | null; onClose: () => void }) {
  const { t } = useTranslation()
  const { message } = App.useApp()
  const qc = useQueryClient()
  const [form] = Form.useForm<{ ip: string }>()
  const save = useMutation({
    mutationFn: (ip: string) => post('/api/clients/add_ip', { id: client?.id, ip }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['clients'] })
      void message.success(t('clients.ipSet'))
      onClose()
    },
    onError: (e: Error) => void message.error(e.message),
  })
  return (
    <Modal
      open={client !== null}
      title={t('clients.setIpTitle')}
      closable={!save.isPending}
      maskClosable={!save.isPending}
      keyboard={!save.isPending}
      cancelButtonProps={{ disabled: save.isPending }}
      onCancel={() => { if (!save.isPending) onClose() }}
      onOk={() => form.submit()}
      okText={t('clients.save')}
      cancelText={t('common.cancel')}
      confirmLoading={save.isPending}
      afterOpenChange={(o) => o && form.setFieldsValue({ ip: '' })}
      destroyOnHidden
      width="min(420px, calc(100vw - 24px))"
    >
      {(client?.allowed_ips?.length ?? 0) > 0 && (
        <Typography.Paragraph type="secondary" style={{ marginTop: 12 }}>
          <span dir="ltr">{(client?.allowed_ips ?? []).join(', ')}</span>
        </Typography.Paragraph>
      )}
      <Form form={form} layout="vertical" onFinish={(v) => save.mutate(v.ip.trim())} initialValues={{ ip: '' }} style={{ marginTop: 12 }}>
        <Form.Item name="ip" label={t('clients.ipLabel')} extra={t('clients.setIpHint')} rules={[{ required: true, whitespace: true, message: t('clients.required') }, { validator: (_, v: string) => (!v || isProbablyIP(v.trim()) ? Promise.resolve() : Promise.reject(new Error(t('clients.ipInvalid')))) }]}>
          <Input dir="ltr" placeholder="2.189.86.32" autoFocus />
        </Form.Item>
      </Form>
    </Modal>
  )
}

export default function Clients() {
  const { readOnly, roleLoaded } = useRole()
  const { t, i18n } = useTranslation()
  const { message, modal } = App.useApp()
  const qc = useQueryClient()
  const screens = Grid.useBreakpoint()
  const mobile = !screens.md
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState<Status | 'all'>('all')
  const [formFor, setFormFor] = useState<ClientRow | null | undefined>(undefined) // undefined = closed, null = create
  const [ipFor, setIpFor] = useState<ClientRow | null>(null)
  const [detailsFor, setDetailsFor] = useState<ClientRow | null>(null)
  const [created, setCreated] = useState<ClientRow | null>(null)
  const [mobilePage, setMobilePage] = useState(1)
  const mobileListRef = useRef<HTMLDivElement>(null)
  // A page change swaps the cards under the pager at the bottom:
  // bring view and keyboard focus back to the top of the list.
  const changeMobilePage = (page: number) => {
    setMobilePage(page)
    requestAnimationFrame(() => {
      mobileListRef.current?.scrollIntoView({ block: 'start' })
      mobileListRef.current?.focus({ preventScroll: true })
    })
  }
  const [secretShown, setSecretShown] = useState(false)
  const [params, setParams] = useSearchParams()
  useEffect(() => {
    if (params.get('new') === '1' && roleLoaded) {
      // A viewer deep-linking ?new=1 gets no create form.
      if (!readOnly) setFormFor(null)
      const next = new URLSearchParams(params)
      next.delete('new')
      setParams(next, { replace: true })
    }
    const q = params.get('q')
    if (q !== null) {
      setSearch(q)
      const next = new URLSearchParams(params)
      next.delete('q')
      setParams(next, { replace: true })
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params, roleLoaded, readOnly])

  const list = useQuery({ queryKey: ['clients'], queryFn: () => request<ClientsResponse>('/api/clients'), refetchInterval: 15_000 })
  const config = useQuery({ queryKey: ['config'], queryFn: () => request<PanelConfig>('/api/config'), staleTime: 60_000 })

  const invalidate = () => qc.invalidateQueries({ queryKey: ['clients'] })
  const fail = (e: Error) => void message.error(e.message)
  const act = useMutation({
    mutationFn: ({ path, body }: { path: string; body: unknown; ok: string }) => post(path, body),
    onSuccess: async (_r, v) => {
      await invalidate()
      void message.success(v.ok)
    },
    onError: fail,
  })

  const data = list.data
  const all = useMemo(() => data?.clients ?? [], [data])
  const origin = config.data?.subscription_origin ?? ''
  const dohUrl = config.data?.doh_url ?? ''
  const publicIp = data?.public_ip ?? ''

  const filtered = useMemo(() => {
    const q = search.toLowerCase().trim()
    return all.filter(
      (c) =>
        (statusFilter === 'all' || statusOf(c) === statusFilter) &&
        (!q || c.name.toLowerCase().includes(q) || c.id.includes(q) || (c.token ?? '').toLowerCase().includes(q) || (c.allowed_ips ?? []).some((ip) => ip.includes(q))),
    )
  }, [all, search, statusFilter])

  const actions: Actions = {
    readOnly,
    busy: act.isPending,
    edit: (c) => setFormFor(all.find((x) => x.id === c.id) ?? c),
    toggle: (c) => {
      if (act.isPending) return
      const fresh = all.find((x) => x.id === c.id) ?? c
      const run = () => act.mutate({ path: '/api/clients/toggle', body: { id: fresh.id, enabled: !fresh.enabled }, ok: fresh.enabled ? t('clients.toggledOff') : t('clients.toggledOn') })
      if (!fresh.enabled) return run()
      modal.confirm({
        title: `${t('clients.disable')}: ${fresh.name}`,
        content: i18n.language === 'fa' ? 'دسترسی این کاربر قطع می‌شود تا دوباره فعالش کنید.' : 'This user loses access until re-enabled.',
        okText: t('clients.disable'), okButtonProps: { danger: true }, cancelText: t('common.cancel'),
        onOk: run,
      })
    },
    renew: (c) => {
      if (act.isPending || !expiryDate(c)) return
      modal.confirm({
        title: `${t('clients.renew')}: ${c.name}`,
        content: i18n.language === 'fa' ? '۳۰ روز به اشتراک اضافه می‌شود.' : '30 days are added to the subscription.',
        okText: t('clients.renew'), cancelText: t('common.cancel'),
        onOk: () => act.mutateAsync({ path: '/api/clients/renew', body: { id: c.id, extend_days: 30 }, ok: t('clients.renewed') }),
      })
    },
    remove: (c) =>
      modal.confirm({
        title: t('clients.deleteTitle'),
        content: t('clients.deleteBody', { name: c.name, id: c.id }),
        okText: t('clients.deleteOk'),
        okButtonProps: { danger: true, loading: act.isPending, disabled: act.isPending },
        cancelText: t('common.cancel'),
        onOk: () => (act.isPending ? Promise.resolve() : act.mutateAsync({ path: '/api/clients/delete', body: { id: c.id }, ok: t('clients.deleted') })),
      }),
    setIp: (c) => setIpFor(c),
    removeIp: (c, ip) =>
      modal.confirm({
        title: t('clients.removeIpTitle'),
        content: t('clients.removeIpBody', { ip }),
        okText: t('clients.removeIp'),
        okButtonProps: { danger: true, loading: act.isPending, disabled: act.isPending },
        cancelText: t('common.cancel'),
        onOk: () => (act.isPending ? Promise.resolve() : act.mutateAsync({ path: '/api/clients/remove_ip', body: { id: c.id, ip }, ok: t('clients.ipRemoved') })),
      }),
    details: (c) => setDetailsFor(c),
    copy: async (text, doneMsg) => void ((await copyText(text)) ? message.success(doneMsg ?? t('clients.copied')) : message.error(t('shared.copyFailed'))),
    // Per-client links come from the backend (/api/sub/<token>,
    // root path — not the admin namespace) on the owner's domain.
    // Rebuilding them here from /api/config put the MASTER domain
    // on a reseller-owned client's delivery card. For an owned
    // client there is no local fallback: copying nothing beats
    // leaking the master domain.
    copyClient: async (c, kind) => {
      let backend: { portal?: string; reg?: string; doh?: string; dnsPrimary?: string; dnsSecondary?: string; ipRegisterNoPassword?: boolean } | undefined
      try {
        // The dashboard session rides along: the backend serves the
        // per-client owner links to an owner session even when the
        // client is expired or the public portal is switched off,
        // which used to dead-end reseller-owned cards (round 9).
        const res = await fetch(`/api/sub/${encodeURIComponent(c.token)}`, {
          headers: { Authorization: `Bearer ${getToken()}` },
        })
        if (res.ok) {
          const data = (await res.json()) as { subscription_link?: string; register_link?: string; doh_url?: string; server_dns?: string; server_dns_secondary?: string; ip_register_no_password?: boolean }
          backend = { portal: data.subscription_link, reg: data.register_link, doh: data.doh_url, dnsPrimary: data.server_dns, dnsSecondary: data.server_dns_secondary, ipRegisterNoPassword: data.ip_register_no_password }
        }
      } catch {
        backend = undefined
      }
      if (c.owner_reseller_id && !backend?.portal) {
        // Backend answered but with no link: the reseller has no
        // subscription domain of their own, and the master domain
        // must not leak onto their card.
        void message.error(
          backend
            ? i18n.language === 'fa'
              ? 'برای نمایندهٔ این کاربر دامنهٔ اشتراک تنظیم نشده است؛ برای جلوگیری از نشت دامنهٔ اصلی، چیزی کپی نشد.'
              : 'This client’s reseller has no subscription domain set; nothing was copied, to avoid leaking the main domain.'
            : i18n.language === 'fa'
              ? 'لینک اختصاصی این کاربر از سرور گرفته نشد؛ برای جلوگیری از نشت دامنهٔ اصلی، چیزی کپی نشد.'
              : 'Could not fetch this client’s own link from the server; nothing was copied, to avoid leaking the main domain.',
        )
        return
      }
      const l = linksFor(c, origin, dohUrl, publicIp, backend, config.data?.ip_register_no_password)
      const text = kind === 'portal' ? l.portal : kind === 'reg' ? l.reg : l.card(c, t('clients.lifetime'))
      void ((await copyText(text)) ? message.success(kind === 'card' ? t('clients.cardCopied') : t('clients.copied')) : message.error(t('shared.copyFailed')))
    },
  }

  if (list.error && !data) {
    return <Alert type="error" showIcon title={t('clients.loadFailed')} description={`${list.error.message}. ${t('clients.loadFailedBody')}`} action={<Button size="small" onClick={() => void list.refetch()}>{t('common.retry')}</Button>} />
  }

  const empty =
    all.length === 0 ? (
      <Empty description={<><div><b>{t('clients.emptyTitle')}</b></div>{t('clients.emptyBody')}</>}>
        {!readOnly && (
          <Button type="primary" icon={<PlusOutlined />} onClick={() => setFormFor(null)}>{t('clients.add')}</Button>
        )}
      </Empty>
    ) : (
      <Empty description={<><div><b>{t('clients.noMatch')}</b></div>{t('clients.noMatchBody', { n: all.length })}</>}>
        <Button onClick={() => { setSearch(''); setStatusFilter('all') }}>{t('clients.clearFilters')}</Button>
      </Empty>
    )

  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <PageHeader
        title={t('clients.title')}
        subtitle={t('clients.countSubtitle', { n: fmtNum(i18n.language === 'fa', all.length) })}
        action={
          readOnly ? undefined : (
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setFormFor(null)}>
              {t('clients.add')}
            </Button>
          )
        }
      />

      {data && data.allow_all && <Alert type="warning" showIcon title={t('clients.modeWarnTitle')} description={t('clients.modeWarnBody')} />}

      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        <Input
          type="search"
          allowClear
          prefix={<SearchOutlined style={{ opacity: 0.5 }} />}
          placeholder={t('clients.search')}
          aria-label={t('clients.search')}
          value={search}
          onChange={(e) => { setSearch(e.target.value); setMobilePage(1) }}
          style={{ flex: '1 1 220px', minWidth: 0, maxWidth: mobile ? undefined : 360 }}
        />
        <Select
          value={statusFilter}
          onChange={(v) => { setStatusFilter(v); setMobilePage(1) }}
          style={{ flex: mobile ? '1 1 150px' : undefined, minWidth: 150 }}
          aria-label={t('clients.colStatus')}
          options={[{ value: 'all', label: t('clients.allStatuses') }, ...(['active', 'disabled', 'expired', 'noQuota'] as const).map((s) => ({ value: s, label: t(`clients.${s}`) }))]}
        />
      </div>

      {mobile ? (
        <div ref={mobileListRef} tabIndex={-1} aria-label={t('clients.title')} style={{ scrollMarginTop: 72, outline: 'none' }}>
        <Space orientation="vertical" size={10} style={{ width: '100%' }}>
          {!data && <Card loading />}
          {data && filtered.length === 0 && <Card>{empty}</Card>}
          {filtered
            .slice(
              (Math.min(mobilePage, Math.max(1, Math.ceil(filtered.length / 20))) - 1) * 20,
              Math.min(mobilePage, Math.max(1, Math.ceil(filtered.length / 20))) * 20,
            )
            .map((c) => (
              <ClientCard key={c.id} c={c} a={actions} />
            ))}
          {filtered.length > 20 && (
            <Pagination
              current={Math.min(mobilePage, Math.ceil(filtered.length / 20))}
              pageSize={20}
              total={filtered.length}
              showSizeChanger={false}
              onChange={changeMobilePage}
              style={{ textAlign: 'center' }}
            />
          )}
        </Space>
        </div>
      ) : (
        <Card styles={{ body: { padding: '4px 6px 8px' } }}>
          <Table<ClientRow>
            rowKey="id"
            size="middle"
            loading={list.isLoading}
            dataSource={filtered}
            pagination={filtered.length > 20 ? { pageSize: 20, showSizeChanger: false } : false}
            locale={{ emptyText: empty }}
            scroll={{ x: 'max-content' }}
            columns={[
              {
                title: t('clients.colName'),
                key: 'name',
                render: (_, c) => (
                  <div style={{ minWidth: 0 }}>
                    <b style={{ overflowWrap: 'anywhere' }}>{c.name}</b>
                    <div>
                      <Typography.Text type="secondary" style={{ fontSize: 12 }} dir="ltr">
                        {c.id}
                        {c.token ? ` · ${c.token.slice(0, 10)}…` : ''}
                      </Typography.Text>
                    </div>
                  </div>
                ),
              },
              { title: t('clients.colStatus'), key: 'status', render: (_, c) => <StatusPill c={c} /> },
              {
                title: t('clients.colProfile'),
                key: 'profile',
                render: (_, c) => <Typography.Text type="secondary">{profileLabel(c.profile_plan, i18n.language === 'fa')}</Typography.Text>,
              },
              {
                title: t('clients.colIp'),
                key: 'ip',
                render: (_, c) =>
                  (c.allowed_ips ?? []).length ? (
                    <span dir="ltr" style={{ fontSize: 13 }}>{(c.allowed_ips ?? []).join(', ')}</span>
                  ) : (
                    <Typography.Text type="secondary">—</Typography.Text>
                  ),
              },
              { title: t('clients.colExpiry'), key: 'exp', render: (_, c) => <Expiry c={c} /> },
              { title: t('clients.colTraffic'), key: 'traffic', render: (_, c) => <Traffic c={c} /> },
              { title: '', key: 'actions', fixed: 'end', width: 52, render: (_, c) => <RowMenu c={c} a={actions} /> },
            ]}
          />
        </Card>
      )}

      <ClientFormModal open={formFor !== undefined && !readOnly} client={formFor ? (all.find((x) => x.id === formFor.id) ?? formFor) : null} allowedPlans={data?.allowed_plans ?? []} onClose={() => setFormFor(undefined)} onCreated={(c) => { setSecretShown(false); setCreated(c) }} />
      <SetIpModal client={ipFor ? (all.find((x) => x.id === ipFor.id) ?? ipFor) : null} onClose={() => setIpFor(null)} />
      <DetailsModal c={detailsFor ? (all.find((x) => x.id === detailsFor.id) ?? detailsFor) : null} onClose={() => setDetailsFor(null)} />
      <Modal open={created !== null} title={t('clients.created')} onCancel={() => { setSecretShown(false); setCreated(null) }} footer={<Button onClick={() => { setSecretShown(false); setCreated(null) }}>{t('common.ok')}</Button>} destroyOnHidden width="min(480px, calc(100vw - 24px))">
        {created && (() => {
          return (
            <Space orientation="vertical" style={{ width: '100%' }}>
              <Typography.Text>{t('clients.createdBody')}</Typography.Text>
              <Typography.Text strong>{created.name} · {created.id}</Typography.Text>
              {!config.data?.ip_register_no_password && (<>
              <Typography.Text type="secondary">{t('clients.fSecret')}</Typography.Text>
              <Space wrap>
                <Typography.Text code dir="ltr">
                  {secretShown ? created.register_secret : '••••••••••••'}
                </Typography.Text>
                <Button size="small" onClick={() => setSecretShown((v) => !v)}>
                  {secretShown ? t('clients.hide') : t('clients.show')}
                </Button>
                <Button size="small" icon={<CopyOutlined />} onClick={() => actions.copy(created.register_secret)}>
                  {t('clients.copy')}
                </Button>
              </Space>
              </>)}
              {created.token ? (
                <>
                  <Typography.Text type="secondary">{t('clients.slug')}</Typography.Text>
                  <span dir="ltr"><Typography.Text code>{created.token}</Typography.Text> <CopyButton text={created.token} name={t('clients.slug')} /></span>
                </>
              ) : null}
              <Space wrap>
                <Button icon={<LinkOutlined />} onClick={() => actions.copyClient(created, 'portal')}>{t('clients.copyPortal')}</Button>
                <Button icon={<SendOutlined />} onClick={() => actions.copyClient(created, 'card')}>{t('clients.copyCard')}</Button>
              </Space>
            </Space>
          )
        })()}
      </Modal>
    </Space>
  )
}
