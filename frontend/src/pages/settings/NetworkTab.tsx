import { Alert, App, Button, Card, Input, Popconfirm, Space, Table, Tag, Typography } from 'antd'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ApiError, post, request } from '../../api/client'
import { LoadError } from '../../components/ui'
import type { DiagReport, Stats } from '../../api/types'
import { copyText, errText } from '../../lib/panel'

function Upstreams() {
  const { t } = useTranslation()
  const { message } = App.useApp()
  const qc = useQueryClient()
  const [addr, setAddr] = useState('')
  const stats = useQuery({ queryKey: ['stats'], queryFn: () => request<Stats>('/api/stats'), refetchInterval: 4000 })
  const refresh = () => qc.invalidateQueries({ queryKey: ['stats'] })
  const onErr = (e: unknown) => void message.error(errText(e, t('shared.failed')))

  const add = useMutation({
    mutationFn: () => post('/api/upstreams/add', { address: addr.trim() }),
    onSuccess: () => {
      setAddr('')
      void message.success(t('settings.network.upstreamAdded'))
      void refresh()
    },
    onError: onErr,
  })
  const remove = useMutation({
    mutationFn: (address: string) => post('/api/upstreams/delete', { address }),
    onSuccess: () => {
      void message.info(t('settings.network.upstreamRemoved'))
      void refresh()
    },
    onError: onErr,
  })
  const bench = useMutation({
    mutationFn: () => post('/api/benchmark', {}),
    onSuccess: () => {
      void message.info(t('settings.network.benchStarted'))
      setTimeout(() => void refresh(), 1500)
      setTimeout(() => void refresh(), 4000)
    },
    // Only 409 (a run is already in flight) is informational; every
    // other failure is a real error toast.
    onError: (e) =>
      e instanceof ApiError && e.status === 409
        ? void message.info(errText(e, t('settings.network.benchRunning')))
        : void message.error(errText(e, t('shared.failed'))),
  })

  const rows = stats.data?.upstreams ?? []
  return (
    <Card
      title={t('settings.network.upstreams')}
      extra={
        <Button loading={bench.isPending} onClick={() => bench.mutate()}>
          {t('settings.network.benchmark')}
        </Button>
      }
    >
      <Space orientation="vertical" style={{ width: '100%' }}>
        <Space.Compact style={{ width: '100%', maxWidth: 420 }}>
          <Input dir="ltr" value={addr} onChange={(e) => setAddr(e.target.value)} onPressEnter={() => addr.trim() && add.mutate()} placeholder="1.1.1.1:53" />
          <Button type="primary" loading={add.isPending} disabled={!addr.trim()} onClick={() => add.mutate()}>
            {t('shared.add')}
          </Button>
        </Space.Compact>
        {stats.error && !stats.data ? (
          <Alert type="error" showIcon title={errText(stats.error, t('shared.failed'))} action={<Button size="small" onClick={() => void stats.refetch()}>{t('common.retry')}</Button>} />
        ) : (
          <Table
            size="small"
            rowKey="address"
            loading={stats.isLoading}
            dataSource={rows}
            pagination={false}
            scroll={{ x: 'max-content' }}
            locale={{ emptyText: t('overview.noData') }}
            columns={[
              { title: t('overview.address'), dataIndex: 'address', render: (v: string) => <code dir="ltr">{v}</code> },
              { title: t('overview.status'), dataIndex: 'healthy', render: (v: boolean | undefined) => (v === undefined ? <Tag>—</Tag> : v === false ? <Tag color="red">{t('overview.degraded')}</Tag> : <Tag color="green">{t('overview.healthy')}</Tag>) },
              { title: 'ms', dataIndex: 'latency_ms', render: (v: number | undefined) => (typeof v === 'number' && v > 0 ? v.toFixed(1) : '—') },
              {
                key: 'rm',
                align: 'end' as const,
                render: (_: unknown, r: { address: string }) => (
                  <Popconfirm
                    title={t('settings.network.removeTitle')}
                    description={t('settings.network.removeBody', { addr: r.address })}
                    okText={t('shared.remove')}
                    okButtonProps={{ danger: true }}
                    cancelText={t('common.cancel')}
                    disabled={rows.length <= 1}
                    onConfirm={() => remove.mutate(r.address)}
                  >
                    <Button size="small" danger disabled={rows.length <= 1} title={rows.length <= 1 ? t('settings.network.lastUpstream') : undefined}>
                      {t('shared.remove')}
                    </Button>
                  </Popconfirm>
                ),
              },
            ]}
          />
        )}
      </Space>
    </Card>
  )
}

function Maintenance() {
  const { t } = useTranslation()
  const { message } = App.useApp()
  const flush = useMutation({
    mutationFn: () => post('/api/cache/flush', {}),
    onSuccess: () => void message.success(t('settings.network.flushed')),
    onError: (e) => void message.error(errText(e, t('shared.failed'))),
  })
  const diag = useMutation({ mutationFn: () => post<DiagReport>('/api/diagnostics/run', {}) })
  const d = diag.data
  return (
    <Card title={t('settings.network.maintenance')}>
      <Space orientation="vertical" style={{ width: '100%' }}>
        <Typography.Text type="secondary">{t('settings.network.flushHelp')}</Typography.Text>
        <div>
          <Popconfirm title={t('settings.network.flushTitle')} description={t('settings.network.flushBody')} okText={t('settings.network.flush')} cancelText={t('common.cancel')} onConfirm={() => flush.mutate()}>
            <Button loading={flush.isPending}>{t('settings.network.flush')}</Button>
          </Popconfirm>
        </div>
        <Typography.Text type="secondary">{t('settings.network.diagHelp')}</Typography.Text>
        <div>
          <Button type="primary" loading={diag.isPending} onClick={() => diag.mutate()}>
            {diag.isPending ? t('settings.network.diagRunning') : t('settings.network.diagRun')}
          </Button>
        </div>
        {diag.error && <Alert type="error" showIcon title={errText(diag.error, t('shared.failed'))} />}
        {d && (
          <>
            <Space wrap>
              <Tag color={d.overall_score >= 70 ? 'green' : d.overall_score >= 50 ? 'orange' : 'red'}>{d.overall_quality}</Tag>
              <Typography.Text>{t('settings.network.diagSummary', { ok: d.reachable, total: d.total, avg: d.avg_latency_ms })}</Typography.Text>
            </Space>
            <Table
              size="small"
              rowKey="target"
              pagination={false}
              dataSource={d.results}
              scroll={{ x: 'max-content' }}
              columns={[
                { title: t('settings.network.target'), dataIndex: 'name' },
                { title: t('overview.status'), dataIndex: 'success', render: (v: boolean) => (v ? <Tag color="green">{t('settings.network.reachable')}</Tag> : <Tag color="red">{t('settings.network.unreachable')}</Tag>) },
                { title: 'ms', dataIndex: 'latency_ms', render: (v: number, r: { success: boolean }) => (r.success ? v.toFixed(0) : '—') },
              ]}
            />
          </>
        )}
      </Space>
    </Card>
  )
}


// DoH secret tokens: add/remove, saved through /api/config/access.
// Tokens are secrets — masked in the list, copy on demand.
function DohTokens() {
  const { i18n } = useTranslation()
  const fa = i18n.language === 'fa'
  const { message } = App.useApp()
  const qc = useQueryClient()
  const [value, setValue] = useState('')
  const [shown, setShown] = useState<string | null>(null)
  const access = useQuery({
    queryKey: ['config-access'],
    queryFn: () => request<{ doh_tokens?: string[] }>('/api/config/access'),
  })
  const tokens = access.data?.doh_tokens ?? []
  const save = useMutation({
    mutationFn: (next: string[]) => post('/api/config/access', { doh_tokens: next }),
    onSuccess: () => {
      setValue('')
      void message.success(fa ? 'ذخیره شد' : 'Saved')
      void qc.invalidateQueries({ queryKey: ['config-access'] })
      void qc.invalidateQueries({ queryKey: ['config'] })
    },
    onError: (e) => void message.error(errText(e, fa ? 'انجام نشد' : 'Failed')),
  })
  const locked = access.isLoading || access.isError || !access.data || save.isPending
  const add = () => {
    if (locked) return
    const v = value.trim()
    if (!v) return
    if (tokens.includes(v)) {
      void message.warning(fa ? 'این توکن از قبل هست' : 'Token already exists')
      return
    }
    save.mutate([...tokens, v])
  }
  return (
    <Card title={fa ? 'توکن‌های مخفی DoH' : 'DoH secret tokens'}>
      <Space orientation="vertical" style={{ width: '100%' }}>
        <Typography.Text type="secondary">
          {fa
            ? 'مسیر DoH با این توکن‌ها محافظت می‌شود؛ هر توکن یک آدرس اختصاصی می‌سازد.'
            : 'These tokens protect the DoH path; each one is its own endpoint secret.'}
        </Typography.Text>
        <Space.Compact style={{ width: '100%', maxWidth: 480 }}>
          <Input dir="ltr" value={value} disabled={locked} onChange={(e) => setValue(e.target.value)} onPressEnter={add} placeholder="token…" />
          <Button type="primary" loading={save.isPending} disabled={locked || !value.trim()} onClick={add}>
            {fa ? 'افزودن' : 'Add'}
          </Button>
        </Space.Compact>
        {access.error && !access.data ? (
          <LoadError error={access.error} onRetry={() => void access.refetch()} />
        ) : access.isLoading ? (
          <Typography.Text type="secondary">{fa ? 'در حال بارگذاری…' : 'Loading…'}</Typography.Text>
        ) : tokens.length === 0 ? (
          <Typography.Text type="secondary">{fa ? 'توکنی ثبت نشده است.' : 'No tokens yet.'}</Typography.Text>
        ) : (
          tokens.map((tok) => (
            <div key={tok} style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <code dir="ltr" style={{ flex: 1, overflowWrap: 'anywhere' }}>
                {shown === tok ? tok : `${tok.slice(0, 4)}••••${tok.slice(-2)}`}
              </code>
              <Button size="small" onClick={() => setShown(shown === tok ? null : tok)}>
                {shown === tok ? (fa ? 'پنهان' : 'Hide') : fa ? 'نمایش' : 'Show'}
              </Button>
              <Button
                size="small"
                onClick={async () => {
                  if (await copyText(tok)) void message.success(fa ? 'کپی شد' : 'Copied')
                  else void message.error(fa ? 'کپی نشد' : 'Copy failed')
                }}
              >
                {fa ? 'کپی' : 'Copy'}
              </Button>
              <Popconfirm
                title={fa ? 'این توکن حذف شود؟' : 'Remove this token?'}
                okText={fa ? 'حذف' : 'Remove'}
                cancelText={fa ? 'انصراف' : 'Cancel'}
                disabled={locked}
                okButtonProps={{ danger: true, loading: save.isPending, disabled: locked }}
                onConfirm={() => { if (!locked) save.mutate(tokens.filter((x) => x !== tok)) }}
              >
                <Button size="small" danger loading={save.isPending} disabled={locked}>
                  {fa ? 'حذف' : 'Remove'}
                </Button>
              </Popconfirm>
            </div>
          ))
        )}
      </Space>
    </Card>
  )
}

export default function NetworkTab() {
  return (
    <div className="card-columns">
      <Upstreams />
      <DohTokens />
      <Maintenance />
    </div>
  )
}
