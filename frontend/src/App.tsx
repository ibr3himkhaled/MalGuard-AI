import { lazy, Suspense, type ReactNode } from 'react'
import { Link, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { AppShell } from '@/components/shell/AppShell'
import { buttonVariants } from '@/components/ui/button'
import { useAuth } from '@/lib/auth'
import { cn } from '@/lib/utils'

const Dashboard = lazy(() => import('@/pages/Dashboard'))
const Upload = lazy(() => import('@/pages/Upload'))
const Models = lazy(() => import('@/pages/Models'))
const AnalysisDetail = lazy(() => import('@/pages/AnalysisDetail'))
const ModelExplanationPage = lazy(() => import('@/pages/ModelExplanation'))
const FindingEvidencePage = lazy(() => import('@/pages/FindingEvidence'))
const Reports = lazy(() => import('@/pages/Reports'))
const History = lazy(() => import('@/pages/History'))
const About = lazy(() => import('@/pages/About'))
const ThreatIntel = lazy(() => import('@/pages/ThreatIntel'))
const AttackCoverage = lazy(() => import('@/pages/AttackCoverage'))
const AttributionExplorer = lazy(() => import('@/pages/AttributionExplorer'))
const Login = lazy(() => import('@/pages/Login'))
const Signup = lazy(() => import('@/pages/Signup'))

function RouteFallback() {
  return (
    <div aria-busy="true" className="space-y-3 py-6">
      <div className="h-7 w-56 animate-pulse rounded bg-surface-2" />
      <div className="h-24 animate-pulse rounded-md border border-border bg-card" />
      <div className="h-48 animate-pulse rounded-md border border-border bg-card" />
    </div>
  )
}

function RequireAuth({ children }: { children: ReactNode }) {
  const { user, loading } = useAuth()
  const location = useLocation()
  if (loading) return <RouteFallback />
  if (!user) {
    const next = encodeURIComponent(location.pathname + location.search)
    return <Navigate to={`/login?next=${next}`} replace />
  }
  return <AppShell>{children}</AppShell>
}

function NotFound() {
  return (
    <div className="grid min-h-screen place-items-center px-4">
      <div className="text-center">
        <div className="mg-eyebrow mb-2">404</div>
        <h1 className="text-xl font-semibold">Page not found</h1>
        <p className="mt-2 text-[13px] text-muted-foreground">This route is not part of the console.</p>
        <Link to="/dashboard" className={cn(buttonVariants(), 'mt-4')}>
          Return to overview
        </Link>
      </div>
    </div>
  )
}

export function App() {
  return (
    <Suspense fallback={<RouteFallback />}>
      <Routes>
        <Route path="/" element={<Navigate to="/dashboard" replace />} />
        <Route path="/login" element={<Login />} />
        <Route path="/signup" element={<Signup />} />
        <Route path="/dashboard" element={<RequireAuth><Dashboard /></RequireAuth>} />
        <Route path="/dashboard/upload" element={<RequireAuth><Upload /></RequireAuth>} />
        <Route path="/dashboard/models" element={<RequireAuth><Models /></RequireAuth>} />
        <Route path="/dashboard/reports" element={<RequireAuth><Reports /></RequireAuth>} />
        <Route path="/dashboard/history" element={<RequireAuth><History /></RequireAuth>} />
        <Route path="/dashboard/about" element={<RequireAuth><About /></RequireAuth>} />
        <Route path="/dashboard/threat-intel" element={<RequireAuth><ThreatIntel /></RequireAuth>} />
        <Route path="/dashboard/attack-coverage" element={<RequireAuth><AttackCoverage /></RequireAuth>} />
        <Route path="/dashboard/attribution" element={<RequireAuth><AttributionExplorer /></RequireAuth>} />
        <Route path="/dashboard/analysis/:id" element={<RequireAuth><AnalysisDetail /></RequireAuth>} />
        <Route path="/dashboard/analysis/:id/model-explanation" element={<RequireAuth><ModelExplanationPage /></RequireAuth>} />
        <Route path="/dashboard/analysis/:id/findings/:findingId" element={<RequireAuth><FindingEvidencePage /></RequireAuth>} />
        <Route path="*" element={<NotFound />} />
      </Routes>
    </Suspense>
  )
}
