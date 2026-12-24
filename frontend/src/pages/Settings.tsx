import {
  ApiOutlined,
  AppstoreOutlined,
  ArrowLeftOutlined,
  BarChartOutlined,
  BgColorsOutlined,
  DatabaseOutlined,
  ExportOutlined,
  FileTextOutlined,
  GlobalOutlined,
  LockOutlined,
  RightOutlined,
  RobotOutlined,
  SafetyCertificateOutlined,
  SyncOutlined,
} from '@ant-design/icons'
import { Alert, Button, Card, Grid, Segmented as AntSegmented, Space, Typography } from 'antd'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router'
import { ADMIN_BASE } from '../api/client'
import { PageHeader } from '../components/ui'
import { errText, useConfig } from '../lib/panel'
import { useMode, type Mode } from '../theme'
import CertificatesTab from './settings/CertificatesTab'
import GeneralTab from './settings/GeneralTab'
import NetworkTab from './settings/NetworkTab'
import AdminsSection from './settings/panelSections/AdminsSection'
import ApiGuideSection from './settings/panelSections/ApiGuideSection'
import BackupSection from './settings/panelSections/BackupSection'
import BrandSection from './settings/panelSections/BrandSection'
import SalesBotSection from './settings/panelSections/SalesBotSection'
import SecurityTab from './settings/SecurityTab'
import StatsTab from './settings/StatsTab'
import SubscriptionTab from './settings/SubscriptionTab'
import UpdateTab from './settings/UpdateTab'

// Settings unified with the host panel: the sidebar accordion and this
// page share one tab set — General / Sales bot / Backup / Appearance /
// Update / Advanced — each mapped to the real server pane that owns it:
//   general    -> relay/session/admin-path (GeneralTab) + staff accounts
//   bot        -> sales bot (SalesBotSection)
//   backup     -> encrypted backup (BackupSection)
//   appearance -> neon/slogan/language (BrandSection) + theme mode
//   update     -> panel update (UpdateTab)
//   advanced   -> security, subscription portal, certificates, resolvers,
//                 stats, policies/logs/API/guide, API guide, classic panel
// Nothing was dropped: admins moved under General (the host keeps the
// account there), brand became Appearance, and update was promoted out of
// Advanced. Legacy ?tab= values still resolve to their new home.
const TABS = ['general', 'bot', 'backup', 'appearance', 'update', 'advanced'] as const
const ADVANCED_TABS = ['security', 'subscription', 'certs', 'network', 'stats', 'apiguide'] as const

type Tab = (typeof TABS)[number]
type AdvancedTab = (typeof ADVANCED_TABS)[number]

function resolveTab(raw: string | null, sub: string | null): { tab: Tab; sub: AdvancedTab | null } {
  if (raw && (ADVANCED_TABS as readonly string[]).includes(raw)) {
    return { tab: 'advanced', sub: raw as AdvancedTab }
  }
  if (raw === 'brand' || raw === 'panel') return { tab: 'appearance', sub: null }
  if (raw === 'admins') return { tab: 'general', sub: null }
  const tab = raw && (TABS as readonly string[]).includes(raw) ? (raw as Tab) : 'general'
  const adv = sub && (ADVANCED_TABS as readonly string[]).includes(sub) ? (sub as AdvancedTab) : null
  return { tab, sub: tab === 'advanced' ? adv : null }
}

function ListRow({ icon, label, onClick }: { icon: ReactNode; label: string; onClick: () => void }) {
  return (
    <button type="button" className="rmd-list-row" onClick={onClick}>
      <span style={{ opacity: 0.65, display: 'flex' }}>{icon}</span>
      <span>{label}</span>
      <RightOutlined className="rmd-list-chevron" />
    </button>
  )
}

// Appearance also owns the theme mode (light / dark / ultra), the same
// control the profile menu carries — a real switch, not a preview.
function AppearancePane() {
  const { t } = useTranslation()
  const { mode, setMode } = useMode()
  const modes: Mode[] = ['light', 'dark', 'ultra']
  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <BrandSection />
      <Card title={t('common.theme')}>
        <AntSegmented
          value={mode}
          onChange={(v) => setMode(v as Mode)}
          options={modes.map((m) => ({ value: m, label: t(`common.${m}`) }))}
        />
      </Card>
    </Space>
  )
}

function AdvancedSettings({ sub, onSub }: { sub: AdvancedTab | null; onSub: (k: AdvancedTab | null) => void }) {
  const { t } = useTranslation()
  const nav = useNavigate()
  const panes: Record<AdvancedTab, ReactNode> = {
    security: <SecurityTab />,
    subscription: <SubscriptionTab />,
    certs: <CertificatesTab />,
    network: <NetworkTab />,
    stats: <StatsTab />,
    apiguide: <ApiGuideSection />,
  }
  if (sub) {
    return (
      <Space orientation="vertical" size={12} style={{ width: '100%' }}>
        <Button type="text" icon={<ArrowLeftOutlined />} onClick={() => onSub(null)} style={{ paddingInline: 4 }}>
          {t('settings.tabs.advanced')}
        </Button>
        <Typography.Title level={5} style={{ margin: 0, fontSize: 16 }}>
          {sub === 'apiguide' ? t('settings.apiGuide') : sub === 'stats' ? t('settings.tabs.stats') : t(`settings.tabs.${sub}`)}
        </Typography.Title>
        {panes[sub]}
      </Space>
    )
  }
  return (
    <Card styles={{ body: { padding: '6px 0' } }}>
      <ListRow icon={<LockOutlined />} label={t('settings.tabs.security')} onClick={() => onSub('security')} />
      <ListRow icon={<GlobalOutlined />} label={t('settings.tabs.subscription')} onClick={() => onSub('subscription')} />
      <ListRow icon={<SafetyCertificateOutlined />} label={t('settings.tabs.certs')} onClick={() => onSub('certs')} />
      <ListRow icon={<ApiOutlined />} label={t('settings.tabs.network')} onClick={() => onSub('network')} />
      <ListRow icon={<BarChartOutlined />} label={t('settings.tabs.stats')} onClick={() => onSub('stats')} />
      <ListRow icon={<SafetyCertificateOutlined />} label={t('nav.policies')} onClick={() => nav('/policies')} />
      <ListRow icon={<FileTextOutlined />} label={t('nav.logs')} onClick={() => nav('/logs')} />
      <ListRow icon={<ApiOutlined />} label={t('nav.api')} onClick={() => nav('/api')} />
      <ListRow icon={<AppstoreOutlined />} label={t('nav.guide')} onClick={() => nav('/guide')} />
      <ListRow icon={<FileTextOutlined />} label={t('settings.apiGuide')} onClick={() => onSub('apiguide')} />
      <ListRow icon={<ExportOutlined />} label={t('nav.classic')} onClick={() => window.location.assign(`${ADMIN_BASE}/dash/`)} />
    </Card>
  )
}

export default function Settings() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const { error, data, refetch } = useConfig()
  const screens = Grid.useBreakpoint()
  const mobile = !screens.md
  const { tab: active, sub } = resolveTab(params.get('tab'), params.get('sub'))

  const panes: Record<Tab, ReactNode> = {
    general: (
      <Space orientation="vertical" size={16} style={{ width: '100%' }}>
        <GeneralTab />
        <AdminsSection />
      </Space>
    ),
    bot: <SalesBotSection />,
    backup: <BackupSection />,
    appearance: <AppearancePane />,
    update: <UpdateTab />,
    advanced: (
      <AdvancedSettings
        sub={sub}
        onSub={(k) => setParams(k ? { tab: 'advanced', sub: k } : { tab: 'advanced' }, { replace: true })}
      />
    ),
  }

  const sections: { key: Tab; icon: ReactNode; label: string }[] = [
    { key: 'general', icon: <GlobalOutlined />, label: t('settings.tabs.general') },
    { key: 'bot', icon: <RobotOutlined />, label: t('settings.tabs.bot') },
    { key: 'backup', icon: <DatabaseOutlined />, label: t('settings.tabs.backup') },
    { key: 'appearance', icon: <BgColorsOutlined />, label: t('settings.tabs.appearance') },
    { key: 'update', icon: <SyncOutlined />, label: t('settings.tabs.update') },
    { key: 'advanced', icon: <ApiOutlined />, label: t('settings.tabs.advanced') },
  ]

  const go = (k: Tab) => setParams({ tab: k }, { replace: true })

  return (
    <Space orientation="vertical" size={16} style={{ width: '100%', minWidth: 0 }}>
      <PageHeader title={t('settings.title')} subtitle={t('settings.subtitle')} />
      {error && !data && (
        <Alert
          type="error"
          showIcon
          title={errText(error, t('shared.failed'))}
          action={
            <a onClick={() => void refetch()}>{t('common.retry')}</a>
          }
        />
      )}
      {mobile ? (
        <>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {sections.map((s) => (
              <Button key={s.key} type={active === s.key ? 'primary' : 'default'} icon={s.icon} onClick={() => go(s.key)} style={{ flex: '1 1 auto' }}>
                {s.label}
              </Button>
            ))}
          </div>
          <div style={{ minWidth: 0 }}>{panes[active]}</div>
        </>
      ) : (
        <div style={{ display: 'flex', gap: 16, alignItems: 'flex-start' }}>
          <Card styles={{ body: { padding: '6px 0' } }} style={{ width: 224, flex: 'none', position: 'sticky', top: 80 }}>
            {sections.map((s) => (
              <button
                key={s.key}
                type="button"
                className="rmd-list-row"
                onClick={() => go(s.key)}
                style={
                  active === s.key
                    ? { background: 'rgba(34,211,238,0.10)', color: 'var(--neon, #22d3ee)', fontWeight: 600 }
                    : undefined
                }
              >
                <span style={{ opacity: 0.65, display: 'flex' }}>{s.icon}</span>
                <span>{s.label}</span>
              </button>
            ))}
          </Card>
          <div style={{ flex: 1, minWidth: 0 }}>{panes[active]}</div>
        </div>
      )}
    </Space>
  )
}
