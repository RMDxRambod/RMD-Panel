import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { App as AntApp, ConfigProvider } from 'antd'
import enUS from 'antd/locale/en_US'
import faIR from 'antd/locale/fa_IR'
import { useEffect } from 'react'
import { useTranslation } from 'react-i18next'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router'
import { ADMIN_BASE } from './api/client'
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

const queryClient = new QueryClient({ defaultOptions: { queries: { staleTime: 1000, refetchOnWindowFocus: false } } })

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
              <Route path="resellers" element={<Resellers />} />
              <Route path="sales" element={<BotWebPanel />} />
              <Route path="themes" element={<Themes />} />
              <Route path="policies" element={<Policies />} />
              <Route path="logs" element={<Logs />} />
              <Route path="api" element={<ApiGateway />} />
              <Route path="settings" element={<Settings />} />
              <Route path="guide" element={<Guide />} />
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
