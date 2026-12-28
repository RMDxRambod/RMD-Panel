import {
  ApiOutlined,
  BgColorsOutlined,
  CloudServerOutlined,
  CopyOutlined,
  CrownOutlined,
  DashboardOutlined,
  DatabaseOutlined,
  GlobalOutlined,
  ImportOutlined,
  LogoutOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  ReloadOutlined,
  RobotOutlined,
  SearchOutlined,
  SettingOutlined,
  ShopOutlined,
  SyncOutlined,
  TeamOutlined,
  ThunderboltOutlined,
  ToolOutlined,
} from '@ant-design/icons'
import { useQueryClient } from '@tanstack/react-query'
import { App, Avatar, Button, Drawer, Dropdown, Form, Grid, Input, Layout, Menu, Modal, Typography } from 'antd'
import type { MenuProps } from 'antd'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Outlet, useLocation, useNavigate } from 'react-router'
import { post, setToken, signOut } from '../api/client'
import type { DiagReport } from '../api/types'
import { copyText, errText, roleCanView, useConfig, useMe, type PanelPage } from '../lib/panel'
import { SALES_TREE, salesHref, salesKeyFromSearch } from '../lib/salesTree'
import i18n from '../i18n'
import { useMode, type Mode } from '../theme'
import UpdateBanner from './UpdateBanner'
import SessionExpiredGuard from '../components/SessionExpiredGuard'

const { Sider, Header, Content } = Layout

// Sidebar exactly like the host panel: brand block, Main menu >
// Dashboard, Management > Nodes/Users/Resellers, Configuration >
// Settings accordion, Subscription themes accordion, and last the
// Bot web panel accordion with its three groups. The public API
// page (scoped keys, webhooks, docs) sits in Configuration too;
// policies/logs/guide live inside Settings > Advanced.
const SETTINGS_TABS = [
  { tab: 'general', icon: <GlobalOutlined />, label: 'settings.tabs.general' },
  { tab: 'bot', icon: <RobotOutlined />, label: 'settings.tabs.bot' },
  { tab: 'backup', icon: <DatabaseOutlined />, label: 'settings.tabs.backup' },
  { tab: 'appearance', icon: <BgColorsOutlined />, label: 'settings.tabs.appearance' },
  { tab: 'update', icon: <SyncOutlined />, label: 'settings.tabs.update' },
  { tab: 'advanced', icon: <ApiOutlined />, label: 'settings.tabs.advanced' },
]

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
  const fa = i18n.language === 'fa'
  const { mode, setMode, slogan } = useMode()
  const { data: me } = useMe()
  const { data: cfg } = useConfig()
  const nav = useNavigate()
  const qc = useQueryClient()
  const { message, modal } = App.useApp()
  const { pathname, search } = useLocation()
  const screens = Grid.useBreakpoint()
  const mobile = screens.md === false
  const [collapsed, setCollapsed] = useState(false)
  const [drawer, setDrawer] = useState(false)
  const [query, setQuery] = useState('')
  const section = pathname.startsWith('/settings')
    ? 'settings'
    : pathname.startsWith('/themes')
      ? 'themes'
      : pathname.startsWith('/sales')
        ? 'sales'
        : ''
  const salesGroupKey = pathname.startsWith('/sales')
    ? (() => {
        const cur = salesKeyFromSearch(search)
        const g = SALES_TREE.find((gr) => gr.items.some((it) => it.key === cur))
        return g ? `sales-group:${g.groupEn.toLowerCase()}` : ''
      })()
    : ''
  const [openKeys, setOpenKeys] = useState<string[]>(
    [section, salesGroupKey].filter(Boolean),
  )
  const [wasSection, setWasSection] = useState(`${section}|${salesGroupKey}`)
  const sectionSig = `${section}|${salesGroupKey}`
  if (sectionSig !== wasSection) {
    setWasSection(sectionSig)
    const add = [section, salesGroupKey].filter(Boolean)
    if (add.length) setOpenKeys((k) => Array.from(new Set([...k, ...add])))
  }

  // Nav links follow the backend role gates (lib/panel.ts
  // roleCanView): a page that would 403 for this role gets no
  // link at all. Until /api/auth/me loads, restricted links stay
  // hidden rather than flashing in.
  const canView = (page: PanelPage) => roleCanView(me?.role, page)
  const rawTab = new URLSearchParams(search).get('tab') ?? 'general'
  const settingsTab = SETTINGS_TABS.some((s) => s.tab === rawTab) ? rawTab : (LEGACY_TAB[rawTab] ?? 'general')
  useEffect(() => {
    const titles: Record<string, string> = {
      '/overview': t('nav.dashboard'), '/clients': t('nav.users'), '/servers': t('nav.servers'),
      '/resellers': t('nav.resellers'), '/policies': t('nav.policies'), '/logs': t('nav.logs'),
      '/guide': t('nav.guide'), '/sales': t('nav.botWebPanel'), '/themes': t('nav.themes'),
      '/api': t('nav.api'), '/settings': t('nav.settings'),
    }
    const key = Object.keys(titles).find((k) => pathname.startsWith(k))
    document.title = key ? `${titles[key]} · RMD PANEL` : 'RMD PANEL'
  }, [pathname, t, i18n.language])
  // Tables mounted after the route/language effect ran (async data,
  // filters, modals) must be keyboard-focusable scroll regions too:
  // observe DOM additions and decorate any table scroll box that
  // appears, throttled to one pass per frame.
  useEffect(() => {
    const label = fa ? 'جدول — برای اسکرول افقی فوکوس کنید' : 'Table — focus to scroll horizontally'
    const decorate = () => {
      document.querySelectorAll('.ant-table-content, .ant-table-body').forEach((el) => {
        if (el.getAttribute('tabindex') !== '0') el.setAttribute('tabindex', '0')
        if (el.getAttribute('role') !== 'region') el.setAttribute('role', 'region')
        if (el.getAttribute('aria-label') !== label) el.setAttribute('aria-label', label)
        el.classList.add('table-scroll')
      })
    }
    decorate()
    let queued = false
    const observer = new MutationObserver(() => {
      if (queued) return
      queued = true
      requestAnimationFrame(() => { queued = false; decorate() })
    })
    observer.observe(document.body, { childList: true, subtree: true })
    return () => observer.disconnect()
  }, [fa])
  // Focus moves to main ONLY on a route change. This used to ride
  // the effect above, so switching language in the header (t and
  // i18n.language change, pathname does not) yanked focus from the
  // language button to main.
  const prevPathname = useRef<string | null>(null)
  useEffect(() => {
    if (prevPathname.current === null || prevPathname.current === pathname) {
      prevPathname.current = pathname
      return
    }
    prevPathname.current = pathname
    document.getElementById('main-content')?.focus({ preventScroll: true })
  }, [pathname])
  const selected = pathname.startsWith('/api')
    ? '/api'
    : pathname.startsWith('/policies')
      ? '/policies'
      : pathname.startsWith('/logs')
        ? '/logs'
        : pathname.startsWith('/guide')
          ? '/guide'
          : pathname.startsWith('/clients')
    ? '/clients'
    : pathname.startsWith('/servers')
      ? '/servers'
      : pathname.startsWith('/resellers')
        ? '/resellers'
        : pathname.startsWith('/sales')
          ? salesHref(salesKeyFromSearch(search))
          : pathname.startsWith('/themes')
            ? `/themes?tab=${new URLSearchParams(search).get('tab') ?? 'builtin'}`
            : pathname.startsWith('/settings')
              ? `/settings?tab=${settingsTab}`
              : '/overview'

  // Same sidebar path/order as the host panel: Management =
  // Nodes, Users, Resellers; Configuration = Settings, Policies,
  // Live queries, Connect guide, Subscription themes, API gateway,
  // Bot web panel. Only physical differences (DNS engine/ports,
  // certificate, update mechanism) may differ between panels.
  const configChildren: MenuProps['items'] = [
    ...(canView('settings')
      ? [{
          key: 'settings',
          icon: <SettingOutlined />,
          label: t('nav.settings'),
          children: SETTINGS_TABS.map((s) => ({
            key: `/settings?tab=${s.tab}`,
            icon: s.icon,
            label: t(s.label),
          })),
        }]
      : []),
    { key: '/policies', icon: <ThunderboltOutlined />, label: t('nav.policies') },
    ...(canView('logs') ? [{ key: '/logs', icon: <GlobalOutlined />, label: t('nav.logs') }] : []),
    { key: '/guide', icon: <SearchOutlined />, label: t('nav.guide') },
    ...(canView('themes')
      ? [{
          key: 'themes',
          icon: <BgColorsOutlined />,
          label: t('nav.themes'),
          children: [
            { key: '/themes?tab=builtin', icon: <BgColorsOutlined />, label: t('nav.themeTemplates') },
            { key: '/themes?tab=import', icon: <ImportOutlined />, label: t('nav.themeImport') },
          ],
        }]
      : []),
    ...(canView('api')
      ? [{
          key: '/api',
          icon: <ApiOutlined />,
          label: t('nav.api'),
        }]
      : []),
    ...(canView('sales')
      ? [{
          key: 'sales',
          icon: <ShopOutlined />,
          label: t('nav.botWebPanel'),
          children: SALES_TREE.map((g) => ({
            key: `sales-group:${g.groupEn.toLowerCase()}`,
            label: fa ? g.groupFa : g.groupEn,
            children: g.items.map((it) => ({
              key: salesHref(it.key),
              label: fa ? it.fa : it.en,
            })),
          })),
        }]
      : []),
  ]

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
        ...(canView('servers') ? [{ key: '/servers', icon: <CloudServerOutlined />, label: t('nav.servers') }] : []),
        { key: '/clients', icon: <TeamOutlined />, label: t('nav.users') },
        ...(canView('resellers') ? [{ key: '/resellers', icon: <CrownOutlined />, label: t('nav.resellers') }] : []),
      ],
    },
    ...(configChildren.length
      ? [{ type: 'group' as const, label: t('nav.configuration'), children: configChildren }]
      : []),
  ]

  // Quick actions (operator+): copy public IP, diagnostics, cache
  // flush, runtime reset — real endpoints, results shown.
  const publicIP = cfg?.server?.public_ip ?? ''
  const quick = async (kind: 'ip' | 'diag' | 'flush' | 'restart') => {
    try {
      if (kind === 'ip') {
        if (!publicIP) throw new Error(fa ? 'آی‌پی عمومی ثبت نشده است' : 'No public IP configured')
        if (await copyText(publicIP)) message.success(`${fa ? 'کپی شد' : 'Copied'}: ${publicIP}`)
        else message.error(fa ? 'کپی نشد' : 'Copy failed')
      } else if (kind === 'flush') {
        await post('/api/cache/flush', {})
        message.success(fa ? 'کش پاک شد' : 'Cache flushed')
      } else if (kind === 'restart') {
        modal.confirm({
          title: fa ? 'ریست runtime و پاک‌کردن کش؟' : 'Reset runtime & flush cache?',
          content: fa
            ? 'پروسه و اتصال‌ها ری‌استارت نمی‌شوند؛ فقط کش و وضعیت runtime از نو ساخته می‌شود.'
            : 'The process and listeners keep running; only cache/runtime state is rebuilt.',
          okText: fa ? 'ریست runtime' : 'Reset runtime',
          cancelText: t('common.cancel'),
          onOk: async () => {
            await post('/api/server/restart', {})
            message.success(fa ? 'runtime ریست و کش پاک شد' : 'Runtime reset, cache flushed')
          },
        })
      } else {
        const hide = message.loading(fa ? 'در حال بررسی…' : 'Running diagnostics…', 0)
        try {
          const rep = await post<DiagReport>('/api/diagnostics/run', {})
          hide()
          modal.info({
            title: fa ? 'نتیجهٔ بررسی' : 'Diagnostics',
            width: 520,
            content: (
              <div>
                <p>
                  {fa ? 'امتیاز' : 'Score'}: <b>{rep.overall_score}</b> · {rep.overall_quality} · {rep.reachable}/{rep.total}
                </p>
                {(rep.results ?? []).map((r) => (
                  <div key={r.name} style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                    <span>{r.name}</span>
                    <span dir="ltr">{r.success ? `${r.latency_ms} ms` : '✗'}</span>
                  </div>
                ))}
              </div>
            ),
          })
        } catch (e) {
          hide()
          throw e
        }
      }
    } catch (e) {
      message.error(errText(e, fa ? 'انجام نشد' : 'Failed'))
    }
  }

  const quickRow = (compact: boolean) =>
    me?.role !== 'admin' && me?.role !== 'operator' ? null : (
      <div
        style={{
          display: 'flex',
          gap: 4,
          padding: '8px 2px 2px',
          flexDirection: compact ? 'column' : 'row',
          justifyContent: 'space-between',
        }}
      >
        <Button type="text" size="small" icon={<CopyOutlined />} title={fa ? 'کپی IP' : 'Copy IP'} aria-label={fa ? 'کپی IP' : 'Copy IP'} onClick={() => void quick('ip')} />
        <Button type="text" size="small" icon={<ToolOutlined />} title={fa ? 'عیب‌یابی' : 'Diagnostics'} aria-label={fa ? 'عیب‌یابی' : 'Diagnostics'} onClick={() => void quick('diag')} />
        <Button type="text" size="small" icon={<ThunderboltOutlined />} title={fa ? 'پاک‌کردن کش' : 'Flush cache'} aria-label={fa ? 'پاک‌کردن کش' : 'Flush cache'} onClick={() => void quick('flush')} />
        <Button type="text" size="small" icon={<ReloadOutlined />} title={fa ? 'ریست runtime' : 'Reset runtime'} aria-label={fa ? 'ریست runtime' : 'Reset runtime'} onClick={() => void quick('restart')} />
      </div>
    )

  // Closing the mobile drawer by picking an item: a route change
  // moves focus to main (effect above), but picking the CURRENT
  // route (or only changing its query) changes no pathname, and
  // the focused menu item unmounts with the drawer — focus fell
  // to <body>. Land it back on the header menu button, exactly
  // like Drawer onClose does.
  const closeDrawerForNav = (target: string) => {
    if (!mobile) return
    setDrawer(false)
    if (target.split('?')[0] === pathname) {
      requestAnimationFrame(() => document.getElementById('header-menu-btn')?.focus())
    }
  }

  const menu = (
    <nav aria-label={fa ? 'منوی اصلی' : 'Main menu'} style={{ display: 'flex', flex: '1 1 auto', minHeight: 0 }}>
    <Menu
      mode="inline"
      selectedKeys={[selected]}
      openKeys={collapsed && !mobile ? undefined : openKeys}
      onOpenChange={setOpenKeys}
      items={items}
      onClick={({ key }) => {
        if (key.startsWith('/')) {
          nav(key)
          closeDrawerForNav(key)
        }
      }}
      style={{ borderInline: 0, background: 'transparent', flex: '1 1 auto', overflowY: 'auto' }}
    />
    </nav>
  )

  const modes: Mode[] = ['light', 'dark', 'ultra']
  const username = me?.username ?? 'admin'
  const version = cfg?.version?.display
  const hash = cfg?.version?.hash

  const brand = (compact: boolean) => (
    <button
      type="button"
      className="rmd-side-brand"
      onClick={() => {
        nav('/overview')
        closeDrawerForNav('/overview')
      }}
      style={{
        ...(compact ? { justifyContent: 'center', paddingInline: 6 } : {}),
        background: 'transparent',
        cursor: 'pointer',
        width: '100%',
        textAlign: 'start',
        font: 'inherit',
        color: 'inherit',
      }}
    >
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
        <>
          <span style={{ minWidth: 0, flex: 1 }}>
            <span className="rmd-side-brand-name">RMD PANEL</span>
            <span className="rmd-side-brand-sub" title={slogan || t('nav.masterPanel')}>{slogan || t('nav.masterPanel')}</span>
          </span>
        </>
      )}
    </button>
  )

  const footer = (compact: boolean) => (
    <div className="rmd-side-foot" style={compact ? { justifyContent: 'center' } : undefined}>
      <img src="/brand/rmd-panel-mark.svg" alt="" width={24} height={24} style={{ width: 24, height: 24, flex: 'none', display: 'block' }} />
      {!compact && (
        <>
          <span>{fa ? 'نسخه' : 'Version'}</span>
          <span className="rmd-side-foot-ver" dir="ltr">
            {version ?? '—'}
            {hash ? ` · ${hash.slice(0, 7)}` : ''}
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
          <span title={username} style={{ display: 'inline-block', maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', verticalAlign: 'bottom' }}>
            <b>{username}</b>
            <Typography.Text type="secondary"> · {t('nav.masterPanel')}</Typography.Text>
          </span>
        ),
      },
      { type: 'divider' as const },
      ...(canView('settings') ? [{ key: 'settings', icon: <SettingOutlined />, label: t('nav.settings') }] : []),
      {
        key: 'theme',
        label: t('common.theme'),
        children: modes.map((m) => ({ key: `theme:${m}`, label: `${m === mode ? '✓ ' : ''}${t(`common.${m}`)}` })),
      },
      { type: 'divider' as const },
      { key: 'signout', icon: <LogoutOutlined />, label: t('common.signOut') },
    ],
    onClick: ({ key }: { key: string }) => {
      if (key === 'signout') void signOut()
      else if (key === 'settings') nav('/settings?tab=general')
      else if (key.startsWith('theme:')) setMode(key.slice(6) as Mode)
    },
  }

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <a className="skip-link" href="#main-content">{fa ? 'پرش به محتوای اصلی' : 'Skip to main content'}</a>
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
            {quickRow(collapsed)}
            {footer(collapsed)}
          </div>
        </Sider>
      )}
      {mobile && (
        <Drawer
          open={drawer}
          onClose={() => { setDrawer(false); document.getElementById('header-menu-btn')?.focus() }}
          placement={i18n.dir() === 'rtl' ? 'right' : 'left'}
          size={272}
          styles={{ body: { padding: '10px 10px 12px', display: 'flex', flexDirection: 'column' }, header: { padding: '12px 14px' } }}
          title={brand(false)}
        >
          {menu}
          {quickRow(false)}
          <Button type="text" icon={<LogoutOutlined />} onClick={() => void signOut()} style={{ justifyContent: 'flex-start' }}>
            {t('common.signOut')}
          </Button>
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
            id="header-menu-btn"
            type="text"
            aria-label={fa ? 'باز/بسته‌کردن منو' : 'Toggle menu'}
            icon={mobile || collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
            onClick={() => (mobile ? setDrawer(true) : setCollapsed((c) => !c))}
          />
          {/* Logo sits inside the mobile drawer so the 320px header gives Search room. */}
          <Input
            type="search"
            allowClear
            prefix={<SearchOutlined style={{ opacity: 0.5 }} />}
            placeholder={t('clients.search')}
            aria-label={`${t('clients.search')} — ${fa ? 'Enter برای جست‌وجوی کاربر' : 'press Enter to search users'}`}
            title={fa ? 'جست‌وجوی کاربر؛ Enter بزنید' : 'Search users; press Enter'}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              // The clear (×) button only emptied this box; the
              // /clients?q= filter it had set stayed applied.
              // Clearing on the clients page clears that filter
              // too (Clients consumes q= and drops the param).
              if (e.target.value === '' && query !== '' && pathname.startsWith('/clients')) {
                nav('/clients?q=', { replace: true })
              }
            }}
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
                  const prev = i18n.language
                  try {
                    localStorage.setItem('wpdns_ui_lang', key)
                  } catch {
                    /* storage blocked */
                  }
                  void i18n.changeLanguage(key)
                  if (me?.role !== 'admin') return
                  void post('/api/settings/panel', { language: key }).catch((e) => {
                    try {
                      localStorage.setItem('wpdns_ui_lang', prev)
                    } catch {
                      /* storage blocked */
                    }
                    void i18n.changeLanguage(prev)
                    message.error(errText(e, fa ? 'زبان ذخیره نشد' : 'Language was not saved'))
                  })
                },
              }}
            >
              <Button type="text" aria-label={`${t('common.language')}: ${fa ? 'فارسی' : 'English'}`} style={{ fontWeight: 600 }}>
                {fa ? 'فارسی' : 'English'}
              </Button>
            </Dropdown>
            <Dropdown trigger={['click']} menu={{ ...profileMenu, selectedKeys: [`theme:${mode}`] }} placement="bottomRight">
              <Button type="text" aria-label={username} title={username} style={{ display: 'flex', alignItems: 'center', gap: 8, height: 40, paddingInline: 6, maxWidth: mobile ? undefined : 240, minWidth: 0 }}>
                <Avatar size={28} style={{ background: 'rgba(34,211,238,0.16)', color: 'var(--neon-text, #22d3ee)', fontWeight: 700, fontSize: 13, flex: 'none' }}>
                  {username.slice(0, 1).toUpperCase()}
                </Avatar>
                {!mobile && (
                  <span style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-start', lineHeight: 1.15, minWidth: 0 }}>
                    {/* A long username must truncate, not push the
                        header (search/language) off the desktop bar. */}
                    <span style={{ fontSize: 13.5, maxWidth: 170, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{username}</span>
                    <span style={{ fontSize: 11, opacity: 0.6, whiteSpace: 'nowrap' }}>{t('nav.masterPanel')}</span>
                  </span>
                )}
              </Button>
            </Dropdown>
          </div>
        </Header>
        <SessionExpiredGuard />
        <UpdateBanner />
        <Content id="main-content" tabIndex={-1} style={{ padding: mobile ? '16px 12px 28px' : '24px 24px 40px', outline: 'none' }}>
          <div style={{ maxWidth: 1240, margin: '0 auto', width: '100%' }}>
            <Outlet />
          </div>
        </Content>
      </Layout>
      {me?.password_weak && (
        <WeakPasswordModal
          username={username}
          totp={!!me.totp_enabled}
          onDone={() => {
            void qc.invalidateQueries({ queryKey: ['me'] })
            void qc.invalidateQueries({ queryKey: ['config'] })
          }}
        />
      )}
    </Layout>
  )
}

// Forced weak/default password change: no cancel, no close, no
// mask/escape dismissal — the panel stays locked until it is set.
function WeakPasswordModal({ username, totp, onDone }: { username: string; totp: boolean; onDone: () => void }) {
  const fa = i18n.language === 'fa'
  const { message } = App.useApp()
  const [busy, setBusy] = useState(false)
  const [form] = Form.useForm()
  return (
    <Modal
      open
      closable={false}
      maskClosable={false}
      keyboard={false}
      title={fa ? 'رمز عبور را عوض کنید' : 'Change your password'}
      okText={fa ? 'ذخیره رمز جدید' : 'Save new password'}
      cancelText={fa ? 'خروج از حساب' : 'Sign out'}
      cancelButtonProps={{ disabled: busy }}
      confirmLoading={busy}
      onCancel={() => { if (!busy) void signOut() }}
      onOk={() => { if (!busy) form.submit() }}
    >
      <p>
        {fa
          ? 'رمز فعلی ضعیف یا پیش‌فرض است. برای ادامهٔ کار با پنل، همین حالا یک رمز قوی بگذارید.'
          : 'The current password is weak or the default. Set a strong one now to continue.'}
      </p>
      <Form
        form={form}
        layout="vertical"
        initialValues={{ admin_username: username }}
        onFinish={async (v: { admin_username?: string; current_password: string; admin_password: string; admin_password_confirm: string; code?: string }) => {
          if (busy) return
          setBusy(true)
          try {
            // The confirmation is a client-side typo guard only;
            // it never rides to the backend.
            const { admin_password_confirm: _confirm, ...payload } = v
            const r = await post<{ token?: string }>('/api/config/server', payload)
            if (r.token) setToken(r.token)
            message.success(fa ? 'رمز عوض شد' : 'Password changed')
            onDone()
          } catch (e) {
            message.error(errText(e, fa ? 'انجام نشد' : 'Failed'))
          } finally {
            setBusy(false)
          }
        }}
      >
        <Form.Item name="admin_username" label={fa ? 'نام کاربری' : 'Username'}>
          <Input autoComplete="username" disabled={busy} />
        </Form.Item>
        <Form.Item name="current_password" label={fa ? 'رمز فعلی' : 'Current password'} rules={[{ required: true }]}>
          <Input.Password autoComplete="current-password" disabled={busy} />
        </Form.Item>
        <Form.Item name="admin_password" label={fa ? 'رمز جدید' : 'New password'} rules={[{ required: true, min: 10, message: fa ? 'رمز جدید حداقل ۱۰ نویسه باشد' : 'New password must be at least 10 characters' }]}>
          <Input.Password autoComplete="new-password" disabled={busy} />
        </Form.Item>
        {/* Forced change with no way back in if mistyped: the
            repeat field (same wording as Settings > Security)
            must match before anything is sent. */}
        <Form.Item
          name="admin_password_confirm"
          label={fa ? 'تکرار رمز جدید' : 'Confirm new password'}
          dependencies={['admin_password']}
          rules={[
            { required: true, message: fa ? 'تکرار رمز جدید را وارد کنید' : 'Repeat the new password' },
            ({ getFieldValue }) => ({
              validator: (_, value) =>
                !value || getFieldValue('admin_password') === value
                  ? Promise.resolve()
                  : Promise.reject(new Error(fa ? 'رمزها یکسان نیستند' : 'Passwords do not match')),
            }),
          ]}
        >
          <Input.Password autoComplete="new-password" disabled={busy} />
        </Form.Item>
        {totp && (
          <Form.Item name="code" label={fa ? 'کد دومرحله‌ای' : 'Two-factor code'} rules={[{ required: true, pattern: /^\d{6}$/, message: fa ? 'کد دومرحله‌ای ۶ رقمی را وارد کنید' : 'Enter the 6-digit two-factor code' }]}>
            <Input inputMode="numeric" autoComplete="one-time-code" maxLength={6} dir="ltr" disabled={busy} />
          </Form.Item>
        )}
        <Typography.Text type="secondary" style={{ fontSize: 12.5 }}>
          {fa
            ? 'اگر رمز فعلی یا کد دومرحله‌ای را ندارید، با «خروج از حساب» بیرون بروید؛ پنل تا عوض‌کردن رمز قفل می‌ماند.'
            : 'If you do not have the current password or two-factor code, sign out instead; the panel stays locked until the password is changed.'}
        </Typography.Text>
      </Form>
    </Modal>
  )
}
