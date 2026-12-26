import { PlusOutlined } from '@ant-design/icons'
import { useQuery } from '@tanstack/react-query'
import { Button, Card, Col, Empty, Row, Space, Table, Tag, Typography } from 'antd'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import { request } from '../api/client'
import type { ClientsResponse, Stats } from '../api/types'
import { useQueryStream } from '../hooks/useQueryStream'
import { initialQps, qpsFailure, qpsPollDelay, qpsSample, recentQueries, telemetryLabel, type QpsState } from '../lib/qps'
import { LoadError, PageHeader, StatusPill } from '../components/ui'
import { profileLabel, useRole, useSalesBot } from '../lib/panel'
import { fmtDate } from '../lib/locale'
import { expiryDate, formatBytes, lastSeenDate, statusOf } from './clients/helpers'

// Clean dashboard: four stat cards and the recent users table.
// No action rows — creating users happens on the Users page, technical
// stats live under Settings > Advanced, bot settings under Orders.
function StatCard({ title, value, sub, loading, extra }: { title: string; value: string; sub?: React.ReactNode; loading?: boolean; extra?: React.ReactNode }) {
  return (
    <Card size="small" style={{ height: '100%' }} loading={loading}>
      <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
        {title}
      </Typography.Text>
      <div style={{ fontSize: 'clamp(20px, 5.5vw, 26px)', fontWeight: 700, lineHeight: 1.3, overflowWrap: 'anywhere' }}>{value}</div>
      {extra}
      {sub && (
        <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
          {sub}
        </Typography.Text>
      )}
    </Card>
  )
}


// Live QPS: 60 one-second points polled from /api/stats with the
// telemetry badge (WAITING/LIVE/STALE). Hidden tabs do not poll.
function QpsCard({ fa }: { fa: boolean }) {
  const [state, setState] = useState<QpsState>(initialQps)
  const failures = useRef(0)
  useEffect(() => {
    let stop = false
    let inFlight = false
    let timer: ReturnType<typeof setTimeout> | undefined
    const poll = async () => {
      // One poll at a time: the visibility handler and the timer
      // must never run parallel polls (double samples, timer leaks).
      if (stop || inFlight) return
      if (document.visibilityState === 'hidden') {
        clearTimeout(timer)
        timer = setTimeout(poll, 1000)
        return
      }
      inFlight = true
      try {
        const st = await request<Stats>('/api/stats')
        if (stop) return
        failures.current = 0
        setState((s) => qpsSample(s, st.qps))
      } catch {
        if (stop) return
        failures.current += 1
        setState((s) => qpsFailure(s))
      } finally {
        inFlight = false
      }
      if (!stop) {
        clearTimeout(timer)
        timer = setTimeout(poll, qpsPollDelay(failures.current))
      }
    }
    void poll()
    const onVis = () => {
      if (document.visibilityState === 'visible') {
        clearTimeout(timer)
        void poll()
      }
    }
    document.addEventListener('visibilitychange', onVis)
    return () => {
      stop = true
      clearTimeout(timer)
      document.removeEventListener('visibilitychange', onVis)
    }
  }, [])
  const max = Math.max(1, ...state.points.map((v) => v ?? 0))
  const W = 600
  const H = 120
  // Null samples are gaps: draw one polyline per contiguous run
  // instead of bridging missing seconds with a fake straight line.
  const segments: string[] = []
  let run: string[] = []
  state.points.forEach((v, i) => {
    if (v === null) {
      if (run.length) segments.push(run.join(' '))
      run = []
    } else {
      run.push(`${(i / (state.points.length - 1)) * W},${H - (v / max) * (H - 8) - 4}`)
    }
  })
  if (run.length) segments.push(run.join(' '))
  const last = [...state.points].reverse().find((v) => v !== null)
  const color = state.telemetry === 'live' ? 'green' : state.telemetry === 'stale' ? 'red' : 'default'
  return (
    <Card
      size="small"
      title={fa ? 'نرخ کوئری (۶۰ ثانیه)' : 'Query rate (60s)'}
      extra={
        <Space>
          <b dir="ltr">{last === undefined ? '—' : `${last} qps`}</b>
          <Tag color={color}>{telemetryLabel(state.telemetry)}</Tag>
        </Space>
      }
    >
      <svg viewBox={`0 0 ${W} ${H}`} style={{ width: '100%', height: 120, display: 'block' }} preserveAspectRatio="none" role="img"
        aria-label={fa ? `نمودار نرخ کوئری: آخرین ${last ?? '—'} کوئری بر ثانیه، بیشینه ${max}، وضعیت ${telemetryLabel(state.telemetry)}` : `Query rate chart: latest ${last ?? '—'} qps, peak ${max}, status ${telemetryLabel(state.telemetry)}`}>
        {segments.map((pts, i) =>
          pts.includes(' ') ? (
            <polyline key={i} points={pts} fill="none" stroke="var(--neon-text, #22d3ee)" strokeWidth="2" />
          ) : (
            <circle key={i} cx={pts.split(',')[0]} cy={pts.split(',')[1]} r="2.5" fill="var(--neon-text, #22d3ee)" />
          ),
        )}
      </svg>
    </Card>
  )
}

function RecentQueriesCard({ fa }: { fa: boolean }) {
  const nav = useNavigate()
  const { rows, status, retryIn } = useQueryStream(false)
  const recent = recentQueries(rows)
  return (
    <Card
      size="small"
      title={fa ? '۵ کوئری اخیر' : 'Last 5 queries'}
      extra={
        <Button type="link" size="small" onClick={() => nav('/logs')}>
          {fa ? 'کوئری‌های زنده' : 'Live queries'}
        </Button>
      }
    >
      {recent.length === 0 ? (
        <Empty
          description={
            status === 'reconnecting'
              ? fa
                ? `اتصال کوئری‌های زنده قطع است؛ تلاش مجدد تا ${Math.max(retryIn, 0)} ثانیه دیگر`
                : `Live queries disconnected; retrying in ${Math.max(retryIn, 0)}s`
              : status === 'connecting'
                ? fa
                  ? 'در حال اتصال به کوئری‌های زنده…'
                  : 'Connecting to the live log…'
                : fa
                  ? 'هنوز کوئری‌ای نیامده است'
                  : 'No queries yet'
          }
        />
      ) : (
        recent.map((r, i) => (
          <div key={r.id ?? i} style={{ display: 'flex', justifyContent: 'space-between', gap: 8, padding: '4px 0' }}>
            <span dir="ltr" style={{ overflowWrap: 'anywhere' }}>{String(r.domain ?? '')}</span>
            <Typography.Text type="secondary" dir="ltr">
              {String(r.client_ip ?? '')} · {String(r.action ?? '')}
              {r.latency_ms !== undefined ? ` · ${r.latency_ms}ms` : ''}
            </Typography.Text>
          </div>
        ))
      )}
    </Card>
  )
}

export default function Overview() {
  const { t, i18n } = useTranslation()
  const nav = useNavigate()
  const { isAdmin, readOnly, roleLoaded } = useRole()
  const bot = useSalesBot(isAdmin)
  const clients = useQuery({
    queryKey: ['clients'],
    queryFn: () => request<ClientsResponse>('/api/clients'),
    refetchInterval: 15_000,
  })

  const all = clients.data?.clients ?? []
  const userCount = all.length
  const activeCount = all.filter((c) => statusOf(c) === 'active').length
  const expiredCount = all.filter((c) => statusOf(c) === 'expired').length
  const totalUsed = all.reduce((sum, c) => sum + Math.max(0, c.traffic_used_bytes || 0), 0)
  const recent = [...all]
    .sort((a, b) => (lastSeenDate(b)?.getTime() ?? 0) - (lastSeenDate(a)?.getTime() ?? 0))
    .slice(0, 5)

  const botName = bot.data?.bot_username || bot.data?.username
  // The bot status endpoint is admin-only and the query stays disabled
  // for everyone else, so a non-admin card could only ever show '—'.
  // Hide it once the role is known; while it loads, keep the slot.
  const showBotCard = isAdmin || !roleLoaded
  const statCol = showBotCard ? 6 : 8

  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <PageHeader title={t('overview.dashTitle')} subtitle={t('overview.dashSubtitle')} />
      {clients.error && !clients.data && <LoadError error={clients.error} onRetry={() => void clients.refetch()} />}
      {isAdmin && bot.error && !bot.data && <LoadError error={bot.error} onRetry={() => void bot.refetch()} />}

      <Row gutter={[16, 16]}>
        <Col xs={12} xl={statCol}>
          <StatCard
            title={t('overview.users')}
            value={clients.data ? String(userCount) : '—'}
            loading={clients.isLoading}
            sub={clients.data ? t('overview.activeUsers', { n: activeCount }) : '—'}
          />
        </Col>
        <Col xs={12} xl={statCol}>
          <StatCard
            title={t('overview.activeUsersTitle')}
            value={clients.data ? String(activeCount) : '—'}
            loading={clients.isLoading}
            sub={!clients.data ? '—' : t('overview.expiredUsers', { n: expiredCount })}
          />
        </Col>
        <Col xs={12} xl={statCol}>
          <StatCard title={t('overview.totalUsage')} value={clients.data ? formatBytes(totalUsed) : '—'} loading={clients.isLoading} sub={clients.data && userCount ? `${formatBytes(totalUsed / userCount)} / ${t('overview.users')}` : '—'} />
        </Col>
        {showBotCard && (
        <Col xs={12} xl={6}>
          <StatCard
            title={t('overview.bot')}
            value={bot.data ? (!bot.data.enabled ? t('overview.botOff') : !bot.data.has_token ? t('overview.botNoToken') : bot.data.webhook_connected ? t('overview.botOn') : t('overview.botNotConnected')) : '—'}
            loading={bot.isLoading}
            sub={
              isAdmin && bot.data ? (
                <Button type="link" size="small" style={{ padding: 0, height: 'auto' }} onClick={() => nav('/settings?tab=bot')}>
                  {botName ? `@${botName.replace(/^@/, '')}` : t('overview.botSettings')}
                </Button>
              ) : (
                bot.data?.webhook_connected ? t('overview.botConnected') : t('overview.botSettings')
              )
            }
          />
        </Col>
        )}
      </Row>

      <Row gutter={[16, 16]}>
        <Col xs={24} xl={12}>
          <QpsCard fa={i18n.language === 'fa'} />
        </Col>
        <Col xs={24} xl={12}>
          <RecentQueriesCard fa={i18n.language === 'fa'} />
        </Col>
      </Row>

      <Card
        size="small"
        title={t('overview.recentUsers')}
        extra={
          <Button type="link" size="small" onClick={() => nav('/clients')}>
            {t('overview.viewAll')}
          </Button>
        }
        loading={clients.isLoading}
        styles={{ body: { padding: recent.length ? '4px 6px 8px' : undefined } }}
      >
        {!clients.data ? (
          <Empty description="—" />
        ) : recent.length === 0 ? (
          <Empty description={t('overview.noUsersYet')}>
            {!readOnly && (
              <Button type="primary" icon={<PlusOutlined />} onClick={() => nav('/clients?new=1')}>
                {t('overview.createUser')}
              </Button>
            )}
          </Empty>
        ) : (
          <Table
            size="middle"
            rowKey="id"
            pagination={false}
            dataSource={recent}
            scroll={{ x: 'max-content' }}
            onRow={(c) => ({
              onClick: () => nav(`/clients?q=${encodeURIComponent(c.name)}`),
              // The row is a navigation control, so it must be one for
              // the keyboard too, not only for the mouse.
              tabIndex: 0,
              'aria-label': c.name,
              onKeyDown: (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  nav(`/clients?q=${encodeURIComponent(c.name)}`)
                }
              },
              style: { cursor: 'pointer' },
            })}
            columns={[
              {
                title: t('clients.colName'),
                key: 'name',
                render: (_, c) => (
                  <Space size={8}>
                    <b style={{ overflowWrap: 'anywhere' }}>{c.name}</b>
                    <StatusPill c={c} />
                  </Space>
                ),
              },
              {
                title: t('clients.colProfile'),
                key: 'profile',
                responsive: ['md'],
                render: (_, c) => <Typography.Text type="secondary">{profileLabel(c.profile_plan, i18n.language === 'fa')}</Typography.Text>,
              },
              {
                title: t('clients.colExpiry'),
                key: 'exp',
                render: (_, c) => {
                  const d = expiryDate(c)
                  return d ? fmtDate(i18n.language === 'fa', d) : t('clients.lifetime')
                },
              },
              {
                title: t('clients.colTraffic'),
                key: 'traffic',
                responsive: ['md'],
                render: (_, c) => <bdi dir="ltr">{formatBytes(Math.max(0, c.traffic_used_bytes || 0))}</bdi>,
              },
            ]}
          />
        )}
      </Card>
    </Space>
  )
}
