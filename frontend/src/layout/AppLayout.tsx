import {
  DashboardOutlined,
  GlobalOutlined,
  LogoutOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  SearchOutlined,
  SettingOutlined,
  ShoppingOutlined,
  TeamOutlined,
  CloudServerOutlined,
  CrownOutlined,
} from '@ant-design/icons'
import { Avatar, Button, Drawer, Dropdown, Grid, Input, Layout, Menu, Typography } from 'antd'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Outlet, useLocation, useNavigate } from 'react-router'
import { post, signOut } from '../api/client'
import { useMe } from '../lib/panel'
import i18n from '../i18n'
import { useMode, type Mode } from '../theme'
import UpdateBanner from './UpdateBanner'

const { Sider, Header, Content } = Layout

// Clean shell: a narrow sidebar with four entries (dashboard,
// users, orders/sales bot, settings) and a quiet topbar (search, language,
// profile). Everything else — policies, logs, API, guide, classic panel,
// theme, sign-out — lives under Settings or the profile menu.
const ITEMS = [
  { key: '/overview', icon: <DashboardOutlined />, label: 'nav.dashboard', adminOnly: false },
  { key: '/servers', icon: <CloudServerOutlined />, label: 'nav.servers', adminOnly: false },
  { key: '/clients', icon: <TeamOutlined />, label: 'nav.users', adminOnly: false },
  { key: '/resellers', icon: <CrownOutlined />, label: 'nav.resellers', adminOnly: true },
  { key: '/sales', icon: <ShoppingOutlined />, label: 'nav.orders', adminOnly: true },
  { key: '/settings', icon: <SettingOutlined />, label: 'nav.settings', adminOnly: true },
]

export default function AppLayout() {
  const { t } = useTranslation()
  const { mode, setMode, slogan } = useMode()
  const { data: me } = useMe()
  const nav = useNavigate()
  const { pathname } = useLocation()
  const screens = Grid.useBreakpoint()
  const mobile = screens.md === false
  const [collapsed, setCollapsed] = useState(false)
  const [drawer, setDrawer] = useState(false)
  const [query, setQuery] = useState('')

  const menu = (
    <Menu
      mode="inline"
      selectedKeys={[
        pathname.startsWith('/clients') ? '/clients'
          : pathname.startsWith('/servers') ? '/servers'
          : pathname.startsWith('/resellers') ? '/resellers'
          : pathname.startsWith('/sales') ? '/sales'
          : pathname.startsWith('/settings') ? '/settings'
          : '/overview',
      ]}
      items={ITEMS.filter((i) => !i.adminOnly || !me || me.role === 'admin').map((i) => ({ key: i.key, icon: i.icon, label: t(i.label) }))}
      onClick={({ key }) => {
        nav(key)
        setDrawer(false)
      }}
      style={{ borderInline: 0, background: 'transparent' }}
    />
  )

  const modes: Mode[] = ['light', 'dark', 'ultra']
  const username = me?.username ?? 'admin'
  const brand = (
    <div style={{ minHeight: 56, padding: '10px 18px 6px', display: 'flex', flexDirection: 'column', gap: 2, whiteSpace: 'nowrap' }}>
      <img
        src="/brand/rmd-panel.svg"
        alt="RMD PANEL"
        style={
          collapsed && !mobile
            ? { width: 32, height: 32, objectFit: 'cover', objectPosition: '0 50%', borderRadius: 8 }
            : { height: 34, width: 'auto', alignSelf: 'flex-start' }
        }
        onError={(e) => { e.currentTarget.replaceWith(document.createTextNode('RMD PANEL')) }}
      />
      {slogan && !(collapsed && !mobile) && (
        <Typography.Text type="secondary" style={{ fontSize: 11, overflow: 'hidden', textOverflow: 'ellipsis' }}>
          {slogan}
        </Typography.Text>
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
          width={208}
          collapsedWidth={64}
          style={{ position: 'sticky', top: 0, height: '100vh', overflow: 'auto', borderInlineEnd: '1px solid rgba(148,163,184,0.12)' }}
        >
          {brand}
          {menu}
        </Sider>
      )}
      {mobile && (
        <Drawer open={drawer} onClose={() => setDrawer(false)} placement={i18n.dir() === 'rtl' ? 'right' : 'left'} size={240} styles={{ body: { padding: 0 } }} title="RMD PANEL">
          {menu}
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
