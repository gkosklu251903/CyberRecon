import { lazy, Suspense, useEffect } from 'react'
import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { MainLayout } from '@/layouts/MainLayout'
import { AuthLayout } from '@/layouts/AuthLayout'
import { ProtectedRoute, GuestRoute } from '@/routes/ProtectedRoute'
import { LoginPage } from '@/pages/LoginPage'
import { Loader } from '@/components/ui/Loader'
import { applyThemeClass, useThemeStore } from '@/store/themeStore'

const DashboardPage = lazy(() => import('@/pages/DashboardPage').then((m) => ({ default: m.DashboardPage })))
const ScansPage = lazy(() => import('@/pages/ScansPage').then((m) => ({ default: m.ScansPage })))
const ScanDetailPage = lazy(() => import('@/pages/ScanDetailPage').then((m) => ({ default: m.ScanDetailPage })))
const TargetsPage = lazy(() => import('@/pages/TargetsPage').then((m) => ({ default: m.TargetsPage })))
const WorkflowPage = lazy(() => import('@/pages/WorkflowPage').then((m) => ({ default: m.WorkflowPage })))
const ReportsPage = lazy(() => import('@/pages/ReportsPage').then((m) => ({ default: m.ReportsPage })))
const EvidencePage = lazy(() => import('@/pages/EvidencePage').then((m) => ({ default: m.EvidencePage })))
const PluginsPage = lazy(() => import('@/pages/PluginsPage').then((m) => ({ default: m.PluginsPage })))
const ClusterPage = lazy(() => import('@/pages/ClusterPage').then((m) => ({ default: m.ClusterPage })))
const SettingsPage = lazy(() => import('@/pages/SettingsPage').then((m) => ({ default: m.SettingsPage })))
const NotFoundPage = lazy(() => import('@/pages/NotFoundPage').then((m) => ({ default: m.NotFoundPage })))

function App() {
  const theme = useThemeStore((state) => state.theme)

  useEffect(() => {
    applyThemeClass(theme)
  }, [theme])

  return (
    <BrowserRouter>
      <Suspense fallback={<Loader fullPage label="Loading" />}>
        <Routes>
          <Route element={<GuestRoute />}>
            <Route element={<AuthLayout />}>
              <Route path="/login" element={<LoginPage />} />
            </Route>
          </Route>

          <Route element={<ProtectedRoute />}>
            <Route element={<MainLayout />}>
              <Route path="/" element={<DashboardPage />} />
              <Route path="/scans" element={<ScansPage />} />
              <Route path="/scans/:scanId" element={<ScanDetailPage />} />
              <Route path="/targets" element={<TargetsPage />} />
              <Route path="/workflow" element={<WorkflowPage />} />
              <Route path="/reports" element={<ReportsPage />} />
              <Route path="/evidence" element={<EvidencePage />} />
              <Route path="/plugins" element={<PluginsPage />} />
              <Route path="/cluster" element={<ClusterPage />} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route path="*" element={<NotFoundPage />} />
            </Route>
          </Route>
        </Routes>
      </Suspense>
    </BrowserRouter>
  )
}

export default App
