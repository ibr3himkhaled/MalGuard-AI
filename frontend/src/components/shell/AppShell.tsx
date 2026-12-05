import { useEffect, useState, type ReactNode } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { Link, NavLink, useLocation } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Boxes,
  ChevronDown,
  FileClock,
  FileSearch,
  Globe,
  Info,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Radar,
  ShieldCheck,
  Sun,
  UploadCloud,
  X,
} from 'lucide-react'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { useTheme } from '@/lib/theme'
import { MOTION as motionTokens } from '@/animations/presets'
import { pageVariants } from '@/animations/page-transitions'
import { drawerVariants, scrimVariants } from '@/animations/variants'
import { cn } from '@/lib/utils'

type NavItem = { to: string; label: string; icon: typeof LayoutDashboard; index: string; end?: boolean }

const NAV: NavItem[] = [
  { to: '/dashboard', label: 'Overview', icon: LayoutDashboard, index: '01', end: true },
  { to: '/dashboard/upload', label: 'Upload', icon: UploadCloud, index: '02' },
  { to: '/dashboard/reports', label: 'Reports', icon: FileSearch, index: '03' },
  { to: '/dashboard/history', label: 'History', icon: FileClock, index: '04' },
  { to: '/dashboard/models', label: 'Models', icon: Boxes, index: '05' },
  { to: '/dashboard/about', label: 'About', icon: Info, index: '06' },
  { to: '/dashboard/threat-intel', label: 'Threat Intel', icon: Globe, index: '07' },
  { to: '/dashboard/attack-coverage', label: 'ATT&CK Coverage', icon: ShieldCheck, index: '08' },
  { to: '/dashboard/attribution', label: 'Attribution', icon: Radar, index: '09' },
]

function contextFor(pathname: string): { label: string; index: string } {
  const match = NAV.find((item) => item.to === pathname)
  if (match) return { label: match.label, index: match.index }
  if (pathname.startsWith('/dashboard/analysis/')) return { label: 'Investigation', index: '↳' }
  return { label: 'Console', index: '00' }
}

/** Inline geometric brand mark — vector, no icon font, no external asset. */
function BrandMark({ compact = false }: { compact?: boolean }) {
  return (
    <span className={cn('mg-rail-mark', compact && 'size-7 shrink-0')} aria-hidden="true">
      <svg viewBox="0 0 24 24" className="size-4" fill="none" stroke="currentColor" strokeWidth="1.5">
        <path d="M12 2.5 20 6v6.2c0 5-3.4 8.3-8 9.3-4.6-1-8-4.3-8-9.3V6l8-3.5Z" />
        <path d="M8.5 12.2h7M12 8.7v7" strokeLinecap="square" />
        <circle cx="12" cy="12.2" r="2.1" />
      </svg>
    </span>
  )
}

function RailNav({ collapsed, mobile = false }: { collapsed: boolean; mobile?: boolean }) {
  const { data: bootstrap } = useQuery({ queryKey: ['bootstrap'], queryFn: api.bootstrap, staleTime: 60_000 })

  return (
    <div className="mg-rail">
      <Link to="/dashboard" className={cn('mg-rail-brand', collapsed && !mobile && 'justify-center px-0')} aria-label="MalGuard overview">
        <BrandMark />
        {(!collapsed || mobile) && (
          <span className="mg-rail-word whitespace-nowrap">MAL<span>GUARD</span></span>
        )}
      </Link>

      <div className="min-h-0 flex-1 overflow-y-auto">
        <div className={cn('mg-rail-group', collapsed && !mobile && 'text-center')}>
          {!collapsed || mobile ? 'WORKSPACE' : '•••'}
        </div>
        <nav aria-label="Primary" className="pb-3">
          {NAV.map(({ to, label, icon: Icon, index, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              title={collapsed && !mobile ? label : undefined}
              className={({ isActive }) => cn('mg-navitem', isActive && '!text-ink', collapsed && !mobile && 'justify-center px-0')}
            >
              {({ isActive }) => (
                <>
                  {isActive && (
                    <motion.span layoutId={mobile ? 'nav-active-mobile' : 'nav-active'} className="absolute inset-y-1 left-[-7px] w-[2px] bg-signal" transition={{ duration: motionTokens.micro }} />
                  )}
                  <Icon aria-hidden="true" />
                  {(!collapsed || mobile) && <span className="truncate text-[12px] font-medium">{label}</span>}
                  {(!collapsed || mobile) && <span className="mg-navitem-index">{index}</span>}
                </>
              )}
            </NavLink>
          ))}
        </nav>
      </div>

      {(!collapsed || mobile) && (
        <div className="border-t border-line px-4 py-3">
          <div className="mg-eyebrow mb-2">System</div>
          <div className="flex items-center gap-2 font-mono text-[10px] text-ink-2">
            <span className="mg-live-dot" /> Engine nominal
          </div>
          <div className="mt-1.5 font-mono text-[10px] text-ink-3">
            {bootstrap ? `${bootstrap.declared_format_count} formats · ${bootstrap.extension_count} types` : 'Reading capabilities…'}
          </div>
          <div className="mt-1 font-mono text-[10px] text-ink-3">
            v{bootstrap?.runtime.app_version ?? '—'}
          </div>
        </div>
      )}
    </div>
  )
}

export function AppShell({ children }: { children: ReactNode }) {
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem('mg-rail') === 'collapsed')
  const [mobileOpen, setMobileOpen] = useState(false)
  const { user, isAdmin, signOut } = useAuth()
  const { theme, toggle } = useTheme()
  const location = useLocation()
  const { data: bootstrap } = useQuery({ queryKey: ['bootstrap'], queryFn: api.bootstrap, staleTime: 60_000 })
  const context = contextFor(location.pathname)

  useEffect(() => {
    localStorage.setItem('mg-rail', collapsed ? 'collapsed' : 'expanded')
  }, [collapsed])
  useEffect(() => setMobileOpen(false), [location.pathname])

  return (
    <div className="flex min-h-screen bg-bg">
      <motion.aside
        className="sticky top-0 hidden h-screen shrink-0 border-r border-line lg:block"
        animate={{ width: collapsed ? 56 : 216 }}
        transition={{ duration: motionTokens.layout, ease: [0.2, 0.8, 0.2, 1] }}
      >
        <RailNav collapsed={collapsed} />
      </motion.aside>

      <AnimatePresence>
        {mobileOpen && (
          <div className="fixed inset-0 z-50 lg:hidden">
            <motion.button
              className="absolute inset-0 bg-[var(--scrim)]"
              variants={scrimVariants}
              initial="hidden"
              animate="show"
              exit="exit"
              onClick={() => setMobileOpen(false)}
              aria-label="Close navigation"
            />
            <motion.aside
              className="relative h-full w-[248px] border-r border-line bg-bg-deep"
              variants={drawerVariants}
              initial="hidden"
              animate="show"
              exit="exit"
              aria-label="Mobile navigation"
            >
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                className="absolute right-2 top-3 z-10 grid size-7 place-items-center border border-line text-ink-2 hover:text-ink"
                aria-label="Close navigation"
              >
                <X className="size-3.5" />
              </button>
              <RailNav collapsed={false} mobile />
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      <div className="flex min-w-0 flex-1 flex-col">
        <div className="mg-command hidden lg:flex">
          <span className="text-ink-2">MALGUARD <span className="text-ink-3">/ THREAT INTELLIGENCE WORKSPACE</span></span>
          <span className="mg-command-sep" />
          <span><i className="mg-live-dot" /> Analysis engine <b>operational</b></span>
          <span className="mg-command-sep" />
          <span>Formats <b>{bootstrap?.declared_format_count ?? '—'}</b></span>
          <span>Session <b>{isAdmin ? 'admin' : 'analyst'}</b></span>
          <span className="ml-auto">Local analysis <b>· no external calls</b></span>
        </div>

        <header className="mg-topbar">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              className="mg-btn mg-btn-ghost mg-btn-icon lg:hidden"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="size-4" />
            </button>
            <nav aria-label="Breadcrumb" className="mg-crumb min-w-0">
              <Link to="/dashboard" className="hover:text-ink">Workspace</Link>
              <span className="mg-crumb-sep">/</span>
              <span className="text-signal">{context.index}</span>
              <span className="mg-crumb-sep">/</span>
              <strong className="truncate">{context.label}</strong>
            </nav>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              className="mg-btn mg-btn-ghost mg-btn-icon hidden lg:inline-flex"
              onClick={() => setCollapsed((value) => !value)}
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {collapsed ? <PanelLeftOpen className="size-3.5" /> : <PanelLeftClose className="size-3.5" />}
            </button>
            <button
              type="button"
              className="mg-btn mg-btn-ghost mg-btn-icon"
              onClick={toggle}
              aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            >
              {theme === 'dark' ? <Sun className="size-3.5" /> : <Moon className="size-3.5" />}
            </button>
            <div className="relative group">
              <button type="button" className="flex items-center gap-2 border-l border-line pl-3 py-1" aria-label="Account menu">
                <span className="grid size-6 place-items-center border border-line-strong bg-surface-2 font-mono text-[10px] uppercase text-signal">
                  {user?.username?.slice(0, 2) ?? '??'}
                </span>
                <span className="hidden max-w-28 truncate font-mono text-[10px] text-ink-2 sm:inline">{user?.username ?? 'Account'}</span>
                <ChevronDown className="size-3 text-ink-3" aria-hidden="true" />
              </button>
              <div className="invisible absolute right-0 top-full z-40 w-52 border border-line-strong bg-surface-2 p-2 opacity-0 shadow-xl transition-all duration-150 group-focus-within:visible group-focus-within:opacity-100 group-hover:visible group-hover:opacity-100">
                <div className="border-b border-line px-2 pb-2 font-mono text-[10px] text-ink-3">
                  <div className="truncate text-ink">{user?.username ?? 'Unknown user'}</div>
                  <div>{isAdmin ? 'Administrator' : 'Analyst'} role</div>
                </div>
                <button
                  type="button"
                  onClick={() => void signOut()}
                  className="mt-2 flex w-full items-center gap-2 px-2 py-1.5 text-left text-[11px] text-ink-2 hover:bg-surface-3 hover:text-ink"
                >
                  <LogOut className="size-3.5" aria-hidden="true" /> Sign out
                </button>
              </div>
            </div>
          </div>
        </header>

        <main id="main" className="mg-main min-w-0 flex-1">
          <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:bg-signal focus:px-3 focus:py-2 focus:text-[11px] focus:text-bg-deep">
            Skip to content
          </a>
          <AnimatePresence mode="wait" initial={false}>
            <motion.div
              key={location.pathname}
              variants={pageVariants}
              initial="initial"
              animate="animate"
              exit="exit"
            >
              {children}
            </motion.div>
          </AnimatePresence>
        </main>

        <footer className="flex items-center justify-between gap-3 border-t border-line px-6 py-3 font-mono text-[9px] uppercase tracking-wider text-ink-3">
          <span className="flex items-center gap-2"><Radar className="size-3" aria-hidden="true" /> MalGuard intelligence workstation</span>
          <span>Static analysis · route-specific ML · evidence-bound reporting</span>
        </footer>
      </div>
    </div>
  )
}
