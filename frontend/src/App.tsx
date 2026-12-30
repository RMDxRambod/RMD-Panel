import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Alert, App as AntApp, Button, Card, ConfigProvider, Space } from 'antd'
import enUS from 'antd/locale/en_US'
import faIR from 'antd/locale/fa_IR'
import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { BrowserRouter, Navigate, Outlet, Route, Routes } from 'react-router'
import { ADMIN_BASE, ApiError, signOut } from './api/client'
import { isRtl } from './i18n'
import AppLayout from './layout/AppLayout'
import ApiGateway from './pages/ApiGateway'
import BotWebPanel from './pages/BotWebPanel'
import Clients from './pages/Clients'
import Guide from './pages/Guide'
import Logs from './pages/Logs'
import Overview from './pages/Overview'
import Policies from './pages/Policies'
import Settings from './pages/Settings'
import Themes from './pages/Themes'
import { Resellers, Servers } from './pages/Unified'
import { themeFor, ThemeModeProvider, useMode } from './theme'
import { errText, roleCanMutatePage, roleCanView, useRole, type PanelPage } from './lib/panel'

// A 401/403 will not heal by retrying; retrying only spams the dead
// session in the background while the operator reads the warning.
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 1000,
      refetchOnWindowFocus: false,
      retry: (count, error) => !(error instanceof ApiError && (error.status === 401 || error.status === 403)) && count < 2,
    },
  },
})

// Role paths match the backend gates (lib/panel.ts roleCanView):
// a page whose data endpoints 403 for the session role is bounced
// to the overview instead of opening a dead screen — servers for
// viewer, resellers/sales/themes/API/settings for viewer+operator,
// logs for operator. ReadOnlyPage still disables forms on pages a
// role may read but not mutate.
function AdminRoute({ page }: { page: PanelPage }) {
  const { role, roleGate, roleError, roleFetching, refetchRole } = useRole()
  const { i18n } = useTranslation()
  // Round 58: a failed/timed-out /api/auth/me settles here as a
  // definite error with retry and sign-in actions — the loading
  // card is only for the first attempt actually in flight, never
  // eternal. (A 401 also raises the session-expired guard.)
  if (roleGate === 'error') {
    const fa = i18n.language === 'fa'
    return (
      <Alert
        type="error"
        showIcon
        title={fa ? 'نقش حساب شما خوانده نشد' : 'Your account role could not be loaded'}
        description={errText(roleError, fa ? 'ارتباط با سرور برقرار نشد؛ دوباره تلاش کنید یا دوباره وارد شوید.' : 'The server could not be reached; retry or sign in again.')}
        action={
          <Space wrap>
            <Button size="small" loading={roleFetching} disabled={roleFetching} onClick={() => void refetchRole()}>
              {fa ? 'تلاش دوباره' : 'Retry'}
            </Button>
            <Button size="small" type="primary" onClick={() => void signOut()}>
              {fa ? 'ورود دوباره' : 'Sign in again'}
            </Button>
          </Space>
        }
      />
    )
  }
  if (roleGate === 'loading') return <Card loading />
  return roleCanView(role, page) ? <Outlet /> : <Navigate to="/overview" replace />
}

function ReadOnlyPage({ page, children }: { page: PanelPage; children: React.ReactNode }) {
  const { role, roleLoaded } = useRole()
  const { i18n } = useTranslation()
  if (!roleLoaded || roleCanMutatePage(role, page)) return <>{children}</>
  const fa = i18n.language === 'fa'
  return (
    <>
      <Alert
        type="warning"
        showIcon
        style={{ marginBottom: 16 }}
        message={role === 'viewer'
          ? (fa ? 'نقش viewer فقط خواندن است: فرم‌ها غیرفعال‌اند.' : 'Read-only (viewer) role: forms are disabled.')
          : (fa ? 'نقش operator: فقط عملیات کاربران و سیاست‌ها مجاز است؛ فرم‌های این صفحه غیرفعال‌اند.' : 'Operator role: only subscriber and policy actions are available; forms on this page are disabled.')}
      />
      <fieldset disabled aria-label={fa ? 'فرم‌های غیرفعال (فقط خواندن)' : 'Disabled forms (read-only)'} style={{ border: 0, margin: 0, padding: 0, minWidth: 0 }}>
        {children}
      </fieldset>
    </>
  )
}

function Themed() {
  const { mode, neon } = useMode()
  const { i18n } = useTranslation()
  const rtl = isRtl(i18n.language)
  useEffect(() => {
    document.documentElement.dir = rtl ? 'rtl' : 'ltr'
    document.documentElement.lang = i18n.language
    document.title = 'RMD PANEL'
  }, [rtl, i18n.language])

  return (
    <ConfigProvider theme={themeFor(mode, neon)} direction={rtl ? 'rtl' : 'ltr'} locale={rtl ? faIR : enUS}>
      <AntApp>
        <BrowserRouter basename={`${ADMIN_BASE}/ui`}>
          <Routes>
            <Route element={<AppLayout />}>
              <Route index element={<Navigate to="/overview" replace />} />
              <Route path="overview" element={<Overview />} />
              <Route path="clients" element={<Clients />} />
              <Route element={<AdminRoute page="servers" />}>
                <Route path="servers" element={<ReadOnlyPage page="servers"><Servers /></ReadOnlyPage>} />
              </Route>
              <Route path="policies" element={<Policies />} />
              <Route path="guide" element={<Guide />} />
              <Route element={<AdminRoute page="resellers" />}>
                <Route path="resellers" element={<Resellers />} />
              </Route>
              <Route element={<AdminRoute page="sales" />}>
                <Route path="sales" element={<BotWebPanel />} />
              </Route>
              <Route element={<AdminRoute page="themes" />}>
                <Route path="themes" element={<Themes />} />
              </Route>
              <Route element={<AdminRoute page="logs" />}>
                <Route path="logs" element={<Logs />} />
              </Route>
              <Route element={<AdminRoute page="api" />}>
                <Route path="api" element={<ApiGateway />} />
              </Route>
              <Route element={<AdminRoute page="settings" />}>
                <Route path="settings" element={<Settings />} />
              </Route>
              <Route path="*" element={<Navigate to="/overview" replace />} />
            </Route>
          </Routes>
        </BrowserRouter>
      </AntApp>
    </ConfigProvider>
  )
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeModeProvider>
        <Themed />
      </ThemeModeProvider>
    </QueryClientProvider>
  )
}
