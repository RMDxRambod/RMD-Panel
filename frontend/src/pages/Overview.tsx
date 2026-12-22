import { PlusOutlined } from '@ant-design/icons'
import { useQuery } from '@tanstack/react-query'
import { Button, Card, Col, Empty, Grid, Row, Space, Table, Typography } from 'antd'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import { request } from '../api/client'
import type { ClientsResponse } from '../api/types'
import { PageHeader, StatusPill } from '../components/ui'
import { profileLabel, useMe, useSalesBot } from '../lib/panel'
import { expiryDate, formatBytes, lastSeenDate, statusOf } from './clients/helpers'

// Pasarguard-style dashboard: four stat cards and the recent users table.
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

export default function Overview() {
  const { t, i18n } = useTranslation()
  const nav = useNavigate()
  const { data: me } = useMe()
  const isAdmin = !me || me.role === 'admin'
  const bot = useSalesBot(isAdmin)
  const mobile = !Grid.useBreakpoint().md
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

  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <PageHeader title={t('overview.dashTitle')} subtitle={t('overview.dashSubtitle')} />

      <Row gutter={[16, 16]}>
        <Col xs={12} xl={6}>
          <StatCard
            title={t('overview.users')}
            value={String(userCount)}
            loading={clients.isLoading}
            sub={t('overview.activeUsers', { n: activeCount })}
          />
        </Col>
        <Col xs={12} xl={6}>
          <StatCard
            title={t('overview.activeUsersTitle')}
            value={String(activeCount)}
            loading={clients.isLoading}
            sub={expiredCount > 0 ? t('overview.expiredUsers', { n: expiredCount }) : t('overview.users')}
          />
        </Col>
        <Col xs={12} xl={6}>
          <StatCard title={t('overview.totalUsage')} value={formatBytes(totalUsed)} loading={clients.isLoading} sub={t('overview.users')} />
        </Col>
        <Col xs={12} xl={6}>
          <StatCard
            title={t('overview.bot')}
            value={bot.data ? (bot.data.enabled ? t('overview.botOn') : t('overview.botOff')) : '—'}
            loading={bot.isLoading}
            sub={
              isAdmin && bot.data ? (
                <a onClick={() => nav('/settings?tab=bot')} style={{ color: 'inherit', textDecoration: 'underline', textUnderlineOffset: 3 }}>
                  {botName ? `@${botName.replace(/^@/, '')}` : t('overview.botSettings')}
                </a>
              ) : (
                t('overview.users')
              )
            }
          />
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
        {recent.length === 0 ? (
          <Empty description={t('overview.noUsersYet')}>
            <Button type="primary" icon={<PlusOutlined />} onClick={() => nav('/clients?new=1')}>
              {t('overview.createUser')}
            </Button>
          </Empty>
        ) : (
          <Table
            size="middle"
            rowKey="id"
            pagination={false}
            dataSource={recent}
            scroll={mobile ? undefined : { x: 'max-content' }}
            onRow={() => ({ onClick: () => nav('/clients'), style: { cursor: 'pointer' } })}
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
                  return d ? d.toLocaleDateString(i18n.language) : t('clients.lifetime')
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
