import {
  ApiOutlined,
  BgColorsOutlined,
  CloudServerOutlined,
  CrownOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  GlobalOutlined,
  LogoutOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  RobotOutlined,
  SearchOutlined,
  SettingOutlined,
  ShopOutlined,
  SyncOutlined,
  TeamOutlined,
} from '@ant-design/icons'
import { Avatar, Button, Drawer, Dropdown, Grid, Input, Layout, Menu, Typography } from 'antd'
import type { MenuProps } from 'antd'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Outlet, useLocation, useNavigate } from 'react-router'
import { post, signOut } from '../api/client'
import { useConfig, useMe } from '../lib/panel'
import i18n from '../i18n'
import { useMode, type Mode } from '../theme'
import UpdateBanner from './UpdateBanner'

const { Sider, Header, Content } = Layout

// Sidebar unified with the host panel: section headings (Main menu /
// Management / Configuration), dashboard, nodes, users, resellers, a
// Settings accordion (General / Sales bot / Backup / Appearance / Update /
// Advanced — the same tabs the Settings page renders), and the bot web
// panel as the last item, going to the real bot route (/sales: packages,
// orders, payment and bot texts). Everything else — policies, logs, API,
// guide, classic panel — lives under Settings > Advanced or the profile
// menu, exactly where it was.
const SETTINGS_TABS = [
  { tab: 'general', icon: <GlobalOutlined />, label: 'settings.tabs.general' },
  { tab: 'bot', icon: <RobotOutlined />, label: 'settings.tabs.bot' },
  { tab: 'backup', icon: <DatabaseOutlined />, label: 'settings.tabs.backup' },
  { tab: 'appearance', icon: <BgColorsOutlined />, label: 'settings.tabs.appearance' },
  { tab: 'update', icon: <SyncOutlined />, label: 'settings.tabs.update' },
  { tab: 'advanced', icon: <ApiOutlined />, label: 'settings.tabs.advanced' },
]

// Legacy ?tab= values land on the tab that now owns them, so the sidebar
// highlights the same section the Settings page shows.
const LEGACY_TAB: Record<string, string> = {
  brand: 'appearance',
  panel: 'appearance',
  admins: 'general',
  security: 'advanced',
  subscription: 'advanced',
  certs: 'advanced',
  network: 'advanced',
  stats: 'advanced',
  apiguide: 'advanced',
}

export default function AppLayout() {
  const { t } = useTranslation()
  const { mode, setMode, slogan } = useMode()
  const { data: me } = useMe()
  const { data: cfg } = useConfig()
  const nav = useNavigate()
  const { pathname, search } = useLocation()
  const screens = Grid.useBreakpoint()
  const mobile = screens.md === false
  const [collapsed, setCollapsed] = useState(false)
  const [drawer, setDrawer] = useState(false)
  const [query, setQuery] = useState('')
  const [openKeys, setOpenKeys] = useState<string[]>(pathname.startsWith('/settings') ? ['settings'] : [])

  const isAdmin = !me || me.role === 'admin'
  const onSettings = pathname.startsWith('/settings')
  // Arriving on a settings tab opens the accordion (the operator can still
  // close it afterwards); adjusted during render, not in an effect.
  const [wasOnSettings, setWasOnSettings] = useState(onSettings)
  if (onSettings !== wasOnSettings) {
    setWasOnSettings(onSettings)
    if (onSettings) setOpenKeys((k) => (k.includes('settings') ? k : [...k, 'settings']))
  }

  const rawTab = new URLSearchParams(search).get('tab') ?? 'general'
  const settingsTab = SETTINGS_TABS.some((s) => s.tab === rawTab) ? rawTab : (LEGACY_TAB[rawTab] ?? 'general')
  const selected = pathname.startsWith('/clients')
    ? '/clients'
    : pathname.startsWith('/servers')
      ? '/servers'
      : pathname.startsWith('/resellers')
        ? '/resellers'
        : pathname.startsWith('/sales')
          ? '/sales'
          : onSettings
            ? `/settings?tab=${settingsTab}`
            : '/overview'

  const items: MenuProps['items'] = [
    {
      type: 'group',
      label: t('nav.mainMenu'),
      children: [{ key: '/overview', icon: <DashboardOutlined />, label: t('nav.dashboard') }],
    },
    {
      type: 'group',
      label: t('nav.management'),
      children: [
        { key: '/servers', icon: <CloudServerOutlined />, label: t('nav.servers') },
        { key: '/clients', icon: <TeamOutlined />, label: t('nav.users') },
        ...(isAdmin ? [{ key: '/resellers', icon: <CrownOutlined />, label: t('nav.resellers') }] : []),
      ],
    },
    {
      type: 'group',
      label: t('nav.configuration'),
      children: [
        ...(isAdmin
          ? [
              {
                key: 'settings',
                icon: <SettingOutlined />,
                label: t('nav.settings'),
                children: SETTINGS_TABS.map((s) => ({
                  key: `/settings?tab=${s.tab}`,
                  icon: s.icon,
                  label: t(s.label),
                })),
              },
              { key: '/sales', icon: <ShopOutlined />, label: t('nav.botWebPanel') },
            ]
          : []),
      ],
    },
  ]

  const menu = (
    <Menu
      mode="inline"
      selectedKeys={[selected]}
      openKeys={collapsed && !mobile ? undefined : openKeys}
      onOpenChange={setOpenKeys}
      items={items}
      onClick={({ key }) => {
        if (key.startsWith('/')) {
          nav(key)
          setDrawer(false)
        }
      }}
      style={{ borderInline: 0, background: 'transparent', flex: '1 1 auto', overflowY: 'auto' }}
    />
  )

  const modes: Mode[] = ['light', 'dark', 'ultra']
  const username = me?.username ?? 'admin'
  const version = cfg?.version?.display

  // Host-style brand block: the square mark, clear at 38px (the wide
  // wordmark squeezed into a square slot was illegible), name and the
  // slogan — or "Master panel" when no slogan is saved.
  const brand = (compact: boolean) => (
    <div className="rmd-side-brand" style={compact ? { justifyContent: 'center', paddingInline: 6 } : undefined}>
      <img
        src="/brand/rmd-panel-mark.svg"
        alt="RMD PANEL"
        width={38}
        height={38}
        style={{ width: 38, height: 38, flex: 'none', display: 'block' }}
        onError={(e) => {
          e.currentTarget.replaceWith(document.createTextNode('R'))
        }}
      />
      {!compact && (
        <span style={{ minWidth: 0 }}>
          <span className="rmd-side-brand-name">RMD PANEL</span>
          <span className="rmd-side-brand-sub">{slogan || t('nav.masterPanel')}</span>
        </span>
      )}
    </div>
  )

  // Host-style sidebar footer: mark, "Version", the running version.
  const footer = (compact: boolean) => (
    <div className="rmd-side-foot" style={compact ? { justifyContent: 'center' } : undefined}>
      <img src="/brand/rmd-panel-mark.svg" alt="" width={24} height={24} style={{ width: 24, height: 24, flex: 'none', display: 'block' }} />
      {!compact && (
        <>
          <span>Version</span>
          <span className="rmd-side-foot-ver" dir="ltr">
            {version ?? '—'}
          </span>
        </>
      )}
    </div>
  )

  const profileMenu = {
    items: [
      {
        key: 'who',
        disabled: true,
        label: (
          <span>
            <b>{username}</b>
            {me?.role && <Typography.Text type="secondary"> · {me.role}</Typography.Text>}
          </span>
        ),
      },
      { type: 'divider' as const },
      {
        key: 'theme',
        label: t('common.theme'),
        children: modes.map((m) => ({ key: `theme:${m}`, label: t(`common.${m}`) })),
      },
      { type: 'divider' as const },
      { key: 'signout', icon: <LogoutOutlined />, label: t('common.signOut') },
    ],
    onClick: ({ key }: { key: string }) => {
      if (key === 'signout') signOut()
      else if (key.startsWith('theme:')) setMode(key.slice(6) as Mode)
    },
  }

  return (
    <Layout style={{ minHeight: '100vh' }}>
      {!mobile && (
        <Sider
          collapsible
          collapsed={collapsed}
          onCollapse={setCollapsed}
          trigger={null}
          theme={mode === 'light' ? 'light' : 'dark'}
          width={240}
          collapsedWidth={64}
          style={{ position: 'sticky', top: 0, height: '100vh', borderInlineEnd: '1px solid rgba(148,163,184,0.12)' }}
        >
          <div style={{ display: 'flex', flexDirection: 'column', height: '100%', padding: '14px 10px 10px' }}>
            {brand(collapsed)}
            {menu}
            {footer(collapsed)}
          </div>
        </Sider>
      )}
      {mobile && (
        <Drawer
          open={drawer}
          onClose={() => setDrawer(false)}
          placement={i18n.dir() === 'rtl' ? 'right' : 'left'}
          size={272}
          styles={{ body: { padding: '10px 10px 12px', display: 'flex', flexDirection: 'column' }, header: { padding: '12px 14px' } }}
          title={brand(false)}
        >
          {menu}
          {footer(false)}
        </Drawer>
      )}
      <Layout>
        <Header
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            height: 56,
            lineHeight: '56px',
            paddingInline: mobile ? 10 : 18,
            position: 'sticky',
            top: 0,
            zIndex: 10,
            borderBottom: '1px solid rgba(148,163,184,0.12)',
          }}
        >
          <Button
            type="text"
            aria-label="Toggle menu"
            icon={mobile || collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
            onClick={() => (mobile ? setDrawer(true) : setCollapsed((c) => !c))}
          />
          {mobile && (
            <img src="/brand/rmd-panel-mark.svg" alt="RMD PANEL" width={30} height={30} style={{ width: 30, height: 30, flex: 'none', display: 'block' }} />
          )}
          <Input
            allowClear
            prefix={<SearchOutlined style={{ opacity: 0.5 }} />}
            placeholder={t('clients.search')}
            aria-label={t('clients.search')}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onPressEnter={() => {
              const q = query.trim()
              nav(q ? `/clients?q=${encodeURIComponent(q)}` : '/clients')
            }}
            style={{ flex: '1 1 auto', minWidth: 0, maxWidth: mobile ? undefined : 320, background: 'transparent' }}
          />
          <div style={{ marginInlineStart: mobile ? 0 : 'auto', display: 'flex', alignItems: 'center', gap: 4, flex: 'none' }}>
            <Dropdown
              trigger={['click']}
              menu={{
                selectedKeys: [i18n.language],
                items: [
                  { key: 'en', label: 'English' },
                  { key: 'fa', label: 'فارسی' },
                ],
                onClick: ({ key }) => {
                  try {
                    localStorage.setItem('wpdns_ui_lang', key)
                  } catch {
                    /* storage blocked */
                  }
                  void i18n.changeLanguage(key)
                  void post('/api/settings/panel', { language: key }).catch(() => {})
                },
              }}
            >
              <Button type="text" icon={<GlobalOutlined />} aria-label={t('common.language')} />
            </Dropdown>
            <Dropdown trigger={['click']} menu={profileMenu} placement="bottomRight">
              <Button type="text" aria-label={username} style={{ display: 'flex', alignItems: 'center', gap: 8, height: 40, paddingInline: 6 }}>
                <Avatar size={28} style={{ background: 'rgba(34,211,238,0.16)', color: 'var(--neon, #22d3ee)', fontWeight: 700, fontSize: 13 }}>
                  {username.slice(0, 1).toUpperCase()}
                </Avatar>
                {!mobile && <span style={{ fontSize: 13.5 }}>{username}</span>}
              </Button>
            </Dropdown>
          </div>
        </Header>
        <UpdateBanner />
        <Content style={{ padding: mobile ? '16px 12px 28px' : '24px 24px 40px' }}>
          <div style={{ maxWidth: 1240, margin: '0 auto', width: '100%' }}>
            <Outlet />
          </div>
        </Content>
      </Layout>
    </Layout>
  )
}
