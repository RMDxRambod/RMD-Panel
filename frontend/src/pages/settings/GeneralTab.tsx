import { App, Button, Card, Form, Input, InputNumber, Popconfirm, Space, Switch, Typography } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ADMIN_BASE, post, request, signOutTo } from '../../api/client'
import type { ClientsResponse, Stats } from '../../api/types'
import CopyButton from '../../components/CopyButton'
import ReauthModal, { type Reauth } from '../../components/ReauthModal'
import { LoadError } from '../../components/ui'
import { errText, useConfig } from '../../lib/panel'
import { fmtNum, localeNumberParserProps } from '../../lib/locale'

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/

export default function GeneralTab() {
  const { t, i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const stats = useQuery({ queryKey: ['stats'], queryFn: () => request<Stats>('/api/stats'), refetchInterval: 5000 })
  const { message, modal } = App.useApp()
  const qc = useQueryClient()
  const { data: cfg } = useConfig()
  const [ip, setIp] = useState('')
  const [secondaryIp, setSecondaryIp] = useState('')
  const [doh, setDoh] = useState('')
  const [idle, setIdle] = useState<number | null>(15)

  // Seed each field only when its own stored value changes, so saving one card
  // never discards an unsaved edit in another.
  const storedIp = cfg?.server?.public_ip ?? ''
  const storedSecondaryIp = cfg?.server?.secondary_public_ip ?? ''
  const storedDoh = cfg?.public_doh_url ?? ''
  const storedIdle = Number(cfg?.server?.session_idle_minutes)
  const dirty = useRef({ ip: false, secondaryIp: false, doh: false, idle: false })
  useEffect(() => { if (!dirty.current.ip) setIp(storedIp) }, [storedIp])
  useEffect(() => { if (!dirty.current.secondaryIp) setSecondaryIp(storedSecondaryIp) }, [storedSecondaryIp])
  useEffect(() => { if (!dirty.current.doh) setDoh(storedDoh) }, [storedDoh])
  useEffect(() => { if (!dirty.current.idle) setIdle(Number.isFinite(storedIdle) && storedIdle > 0 ? storedIdle : 15) }, [storedIdle])

  const refresh = () => qc.invalidateQueries({ queryKey: ['config'] })
  const onErr = (e: unknown) => void message.error(errText(e, t('shared.failed')))

  const saveIp = useMutation({
    mutationFn: () => post('/api/settings', { public_ip: ip.trim() }),
    onSuccess: () => { void message.success(t('settings.general.ipSaved')); void refresh() },
    onError: onErr,
  })
  const saveSecondaryIp = useMutation({
    mutationFn: () => post('/api/settings', { secondary_public_ip: secondaryIp.trim() }),
    onSuccess: () => { void message.success(t('settings.general.secondarySaved')); void refresh() },
    onError: onErr,
  })
  const saveDoh = useMutation({
    mutationFn: () => post('/api/settings/doh-url', { url: doh.trim() }),
    onSuccess: () => { void message.success(t('settings.general.dohSaved')); void refresh() },
    onError: onErr,
  })
  const saveNoPassword = useMutation({
    mutationFn: (v: boolean) => post('/api/settings', { ip_register_no_password: v }),
    onSuccess: () => { void message.success(fa ? 'ذخیره شد' : 'Saved'); void refresh() },
    onError: onErr,
  })
  const saveIdle = useMutation({
    mutationFn: () => post('/api/settings', { session_idle_minutes: Math.round(idle ?? 15) }),
    onSuccess: () => { void message.success(t('settings.general.idleSaved')); void refresh() },
    onError: onErr,
  })
  const [regenOpen, setRegenOpen] = useState(false)
  const regen = useMutation({
    // Sensitive: server requires current_password (+ TOTP when on).
    mutationFn: (r: Reauth) => post<{ admin_path: string }>('/api/settings/regenerate-admin-path', { confirm: true, ...r }),
    onSuccess: (r) => {
      // All sessions died server-side; the login now lives under the new path.
      void message.success(t('settings.general.pathRegenerated'))
      signOutTo(r.admin_path ? `/${r.admin_path}/login` : `${ADMIN_BASE}/login`)
    },
  })

  // DNS access mode (whitelist/public) — moved here from the Users page so
  // that page stays a quiet table; the warning banner still shows there.
  const clientsList = useQuery({ queryKey: ['clients'], queryFn: () => request<ClientsResponse>('/api/clients'), staleTime: 15_000 })
  const whitelistKnown = !!clientsList.data
  const whitelist = clientsList.data ? !clientsList.data.allow_all : false
  const mode = useMutation({
    mutationFn: (allowAll: boolean) => post('/api/access/mode', { allow_all: allowAll }),
    onSuccess: async (_r, allowAll) => {
      await qc.invalidateQueries({ queryKey: ['clients'] })
      void message.info(allowAll ? t('clients.modeOff') : t('clients.modeOn'))
    },
    onError: onErr,
  })
  const onMode = (wl: boolean) => {
    if (wl) return mode.mutate(false)
    modal.confirm({ title: t('clients.modeConfirmTitle'), content: t('clients.modeConfirmBody'), okText: t('clients.modeConfirmOk'), okButtonProps: { danger: true }, cancelText: t('common.cancel'), onOk: () => mode.mutateAsync(true) })
  }

  const ipOk = IPV4.test(ip.trim())
  const secondaryIpOk = secondaryIp.trim() === '' || (IPV4.test(secondaryIp.trim()) && secondaryIp.trim() !== storedIp)
  const adminPath = cfg?.server?.admin_path ?? ADMIN_BASE.slice(1)

  return (
    <div className="card-columns">
      <Card title={t('clients.modeTitle')} loading={clientsList.isLoading}>
        {clientsList.error && !clientsList.data && (
          <LoadError error={clientsList.error} onRetry={() => void clientsList.refetch()} />
        )}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16, flexWrap: 'wrap', minWidth: 0 }}>
          <Typography.Text type="secondary" style={{ fontSize: 12.5, flex: '1 1 220px', minWidth: 0 }}>{t('clients.modeHint')}</Typography.Text>
          <Space wrap>
            <Typography.Text>{!whitelistKnown ? '—' : whitelist ? t('clients.modeWhitelist') : t('clients.modePublic')}</Typography.Text>
            <Switch checked={whitelist} disabled={!whitelistKnown} loading={mode.isPending} onChange={onMode} aria-label={t('clients.modeTitle')} />
            <Typography.Text type="secondary">
              {fa ? 'دسترسی ردشده' : 'Access denied'}: {stats.data ? fmtNum(fa, stats.data.access_denied) : '—'}
            </Typography.Text>
          </Space>
        </div>
      </Card>

      <Card loading={!cfg} title={fa ? 'ثبت IP بدون رمز' : 'Register IP without password'}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
          <Typography.Text type="secondary" style={{ fontSize: 12.5, flex: '1 1 220px' }}>
            {fa ? 'وقتی روشن است مشتری از لینک اشتراک بدون رمز IP خودش را ثبت می‌کند؛ سقف دستگاه و مالکیت همچنان اعمال می‌شود.' : 'When on, the buyer registers their IP from the subscription link with no password. Device cap and ownership still apply.'}
          </Typography.Text>
          <Switch checked={!!cfg?.ip_register_no_password} loading={saveNoPassword.isPending}
            onChange={(v) => saveNoPassword.mutate(v)} aria-label={fa ? 'ثبت IP بدون رمز' : 'Register IP without password'} />
        </div>
      </Card>

      <Card loading={!cfg} title={t('settings.general.network')}>
        <Form layout="vertical">
          <Form.Item label={t('settings.general.relayIp')} help={t('settings.general.relayIpHelp')} validateStatus={ip && !ipOk ? 'error' : undefined}>
            <Space.Compact style={{ width: '100%' }}>
              <Input dir="ltr" value={ip} onChange={(e) => { dirty.current.ip = true; setIp(e.target.value) }} placeholder="203.0.113.10" />
              <Button type="primary" loading={saveIp.isPending} disabled={!ipOk || ip.trim() === storedIp} onClick={() => saveIp.mutate()}>
                {t('settings.general.apply')}
              </Button>
            </Space.Compact>
          </Form.Item>
          <Form.Item label={t('settings.general.secondaryIp')} help={t('settings.general.secondaryIpHelp')} validateStatus={secondaryIp && !secondaryIpOk ? 'error' : undefined}>
            <Space.Compact style={{ width: '100%' }}>
              <Input dir="ltr" value={secondaryIp} onChange={(e) => { dirty.current.secondaryIp = true; setSecondaryIp(e.target.value) }} placeholder="203.0.113.11" />
              <Button type="primary" loading={saveSecondaryIp.isPending} disabled={!secondaryIpOk || secondaryIp.trim() === storedSecondaryIp} onClick={() => saveSecondaryIp.mutate()}>
                {t('shared.save')}
              </Button>
            </Space.Compact>
            <Typography.Text type={cfg?.server?.secondary_serving ? 'success' : 'warning'} style={{ fontSize: 12.5 }}>
              {cfg?.server?.dns_pair_status === 'pair' ? t('settings.general.secondaryServing') : t('settings.general.secondaryNotServing')}
            </Typography.Text>
          </Form.Item>
          <Form.Item label={t('settings.general.dohUrl')} help={t('settings.general.dohUrlHelp')} style={{ marginBottom: 0 }}>
            <Space.Compact style={{ width: '100%' }}>
              <Input dir="ltr" value={doh} onChange={(e) => { dirty.current.doh = true; setDoh(e.target.value) }} placeholder="https://doh.example.com/dns-query" />
              <Button type="primary" loading={saveDoh.isPending} disabled={doh.trim() === storedDoh} onClick={() => saveDoh.mutate()}>
                {t('shared.save')}
              </Button>
            </Space.Compact>
          </Form.Item>
        </Form>
      </Card>

      <Card loading={!cfg} title={t('settings.general.session')}>
        <Form layout="vertical">
          <Form.Item label={t('settings.general.idle')} help={t('settings.general.idleHelp')} style={{ marginBottom: 0 }}>
            <Space>
              <InputNumber {...localeNumberParserProps} min={5} max={1440} value={idle} onChange={(v) => { dirty.current.idle = true; setIdle(v) }} style={{ width: 140 }} />
              <Button type="primary" loading={saveIdle.isPending} disabled={idle === null || idle < 5 || idle > 1440} onClick={() => saveIdle.mutate()}>
                {t('shared.save')}
              </Button>
            </Space>
          </Form.Item>
        </Form>
      </Card>

      <Card loading={!cfg} title={t('settings.general.adminPath')}>
        <Space orientation="vertical" style={{ width: '100%' }}>
          <Typography.Text type="secondary">{t('settings.general.adminPathHelp')}</Typography.Text>
          <Space wrap>
            {adminPath ? (
              <>
                <code dir="ltr" style={{ wordBreak: 'break-all' }}>{`${window.location.origin}/${adminPath}/`}</code>
                <CopyButton text={`${window.location.origin}/${adminPath}/`} />
              </>
            ) : (
              <Typography.Text type="secondary">—</Typography.Text>
            )}
          </Space>
          <Popconfirm
            title={t('settings.general.regenTitle')}
            description={t('settings.general.regenBody')}
            okText={t('settings.general.regen')}
            okButtonProps={{ danger: true, loading: regen.isPending }}
            cancelText={t('common.cancel')}
            onConfirm={() => setRegenOpen(true)}
          >
            <Button danger>{t('settings.general.regen')}</Button>
          </Popconfirm>
          <ReauthModal
            open={regenOpen}
            danger
            title={t('settings.general.regenTitle')}
            body={t('settings.general.regenBody')}
            okText={t('settings.general.regen')}
            onCancel={() => setRegenOpen(false)}
            onSubmit={async (r) => { await regen.mutateAsync(r); setRegenOpen(false) }}
          />
        </Space>
      </Card>
    </div>
  )
}
