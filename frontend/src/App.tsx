import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { App as AntApp, Card, ConfigProvider } from 'antd'
import enUS from 'antd/locale/en_US'
import faIR from 'antd/locale/fa_IR'
import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { BrowserRouter, Navigate, Outlet, Route, Routes } from 'react-router'
import { ADMIN_BASE, ApiError } from './api/client'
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
import { useRole } from './lib/panel'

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

// Admin-only routes (settings, bot web panel, themes, API, resellers):
// operator/viewer sessions are bounced to the overview instead of
// seeing mutation pages the server would reject anyway.
function AdminRoute() {
  const { isAdmin, roleLoaded } = useRole()
  if (!roleLoaded) return <Card loading />
  return isAdmin ? <Outlet /> : <Navigate to="/overview" replace />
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
              <Route path="servers" element={<Servers />} />
              <Route path="policies" element={<Policies />} />
              <Route path="logs" element={<Logs />} />
              <Route path="guide" element={<Guide />} />
              <Route element={<AdminRoute />}>
                <Route path="resellers" element={<Resellers />} />
                <Route path="sales" element={<BotWebPanel />} />
                <Route path="themes" element={<Themes />} />
                <Route path="api" element={<ApiGateway />} />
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
