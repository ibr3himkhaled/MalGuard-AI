import { useEffect, useRef, useState, type ReactNode } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { Link, NavLink, useLocation } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Boxes,
  ChevronDown,
  FileClock,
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

type NavItem = { to: string; label: string; icon: typeof LayoutDashboard; end?: boolean }

const NAV: NavItem[] = [
  { to: '/dashboard', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/dashboard/upload', label: 'Upload', icon: UploadCloud },
  { to: '/dashboard/analyses', label: 'Analyses', icon: FileClock },
  { to: '/dashboard/models', label: 'Models', icon: Boxes },
  { to: '/dashboard/threat-intel', label: 'Threat intel', icon: Globe },
  { to: '/dashboard/attack-coverage', label: 'ATT&CK coverage', icon: ShieldCheck },
  { to: '/dashboard/attribution', label: 'Attribution', icon: Radar },
  { to: '/dashboard/about', label: 'About', icon: Info },
]

function contextFor(pathname: string): string {
  const match = NAV.find((item) => (item.end ? item.to === pathname : pathname.startsWith(item.to)))
  if (match) return match.label
  if (pathname.startsWith('/dashboard/analysis/')) return 'Investigation'
  return 'Console'
}

/** Inline geometric brand mark — vector, no icon font, no external asset. */
function BrandMark() {
  return (
    <span className="mg-rail-mark" aria-hidden="true">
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
      <Link
        to="/dashboard"
        className={cn('mg-rail-brand', collapsed && !mobile && 'justify-center px-0')}
        aria-label="MalGuard overview"
      >
        <BrandMark />
        {(!collapsed || mobile) && <span className="mg-rail-word whitespace-nowrap">MAL<span>GUARD</span></span>}
      </Link>

      <div className="min-h-0 flex-1 overflow-y-auto">
        <div className={cn('mg-rail-group', collapsed && !mobile && 'text-center')}>
          {!collapsed || mobile ? 'Workspace' : '···'}
        </div>
        <nav aria-label="Primary" className="pb-3">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              title={collapsed && !mobile ? label : undefined}
              className={({ isActive }) => cn('mg-navitem', isActive && '!text-ink', collapsed && !mobile && 'justify-center px-0')}
            >
              {({ isActive }) => (
                <>
                  <Icon aria-hidden="true" />
                  {(!collapsed || mobile) && <span className="truncate">{label}</span>}
                  {isActive && !collapsed && (
                    <motion.span layoutId={mobile ? 'nav-active-mobile' : 'nav-active'} className="absolute inset-y-2 left-[-9px] w-[2px] rounded bg-signal" transition={{ duration: motionTokens.micro }} />
                  )}
                </>
              )}
            </NavLink>
          ))}
        </nav>
      </div>

      {(!collapsed || mobile) && (
        <div className="border-t border-line px-4 py-3">
          <div className="flex items-center gap-2 text-[12px] text-ink-2">
            <span className="inline-block size-1.5 rounded-full bg-success" aria-hidden="true" /> Engine operational
          </div>
          <div className="mt-1 text-[12px] text-ink-3">
            {bootstrap ? `${bootstrap.declared_format_count} formats · v${bootstrap.runtime.app_version}` : 'Reading capabilities…'}
          </div>
        </div>
      )}
    </div>
  )
}

export function AppShell({ children }: { children: ReactNode }) {
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem('mg-rail') === 'collapsed')
  const [mobileOpen, setMobileOpen] = useState(false)
  const menuButtonRef = useRef<HTMLButtonElement | null>(null)
  const closeButtonRef = useRef<HTMLButtonElement | null>(null)
  const { user, isAdmin, signOut } = useAuth()
  const { theme, toggle } = useTheme()
  const location = useLocation()
  const context = contextFor(location.pathname)

  useEffect(() => {
    localStorage.setItem('mg-rail', collapsed ? 'collapsed' : 'expanded')
  }, [collapsed])
  useEffect(() => setMobileOpen(false), [location.pathname])

  // The drawer is a dialog: Escape closes it, focus moves into it when it
  // opens and back to the menu button when it closes.
  useEffect(() => {
    if (!mobileOpen) return
    const menuButton = menuButtonRef.current
    closeButtonRef.current?.focus()
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.stopPropagation()
        setMobileOpen(false)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => {
      window.removeEventListener('keydown', onKeyDown)
      menuButton?.focus()
    }
  }, [mobileOpen])

  // Widening past the drawer breakpoint leaves nothing to dismiss, so the
  // overlay comes down with it instead of stranding the scrim.
  useEffect(() => {
    const query = window.matchMedia('(min-width: 1024px)')
    const onChange = () => {
      if (query.matches) setMobileOpen(false)
    }
    query.addEventListener('change', onChange)
    return () => query.removeEventListener('change', onChange)
  }, [])

  return (
    <div className="flex min-h-screen bg-bg">
      <motion.aside
        className="sticky top-0 hidden h-screen shrink-0 border-r border-line lg:block mg-no-print"
        animate={{ width: collapsed ? 64 : 232 }}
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
              className="relative h-full w-[260px] border-r border-line bg-bg-deep"
              variants={drawerVariants}
              initial="hidden"
              animate="show"
              exit="exit"
              id="mobile-navigation"
              aria-label="Mobile navigation"
            >
              <button
                type="button"
                ref={closeButtonRef}
                onClick={() => setMobileOpen(false)}
                className="absolute right-3 top-4 z-10 grid size-8 place-items-center rounded border border-line text-ink-2 hover:text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-signal"
                aria-label="Close navigation"
              >
                <X className="size-4" />
              </button>
              <RailNav collapsed={false} mobile />
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="mg-topbar mg-no-print">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              ref={menuButtonRef}
              className="mg-btn mg-btn-ghost mg-btn-icon lg:hidden"
              onClick={() => setMobileOpen((value) => !value)}
              aria-expanded={mobileOpen}
              aria-controls="mobile-navigation"
              aria-label={mobileOpen ? 'Close navigation' : 'Open navigation'}
            >
              <Menu className="size-4" />
            </button>
            <nav aria-label="Breadcrumb" className="mg-crumb min-w-0">
              <Link to="/dashboard" className="hover:text-ink">Workspace</Link>
              <span className="mg-crumb-sep">/</span>
              <strong className="truncate">{context}</strong>
            </nav>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              className="mg-btn mg-btn-ghost mg-btn-icon hidden lg:inline-flex"
              onClick={() => setCollapsed((value) => !value)}
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {collapsed ? <PanelLeftOpen className="size-4" /> : <PanelLeftClose className="size-4" />}
            </button>
            <button
              type="button"
              className="mg-btn mg-btn-ghost mg-btn-icon"
              onClick={toggle}
              aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            >
              {theme === 'dark' ? <Sun className="size-4" /> : <Moon className="size-4" />}
            </button>
            <div className="relative group">
              <button type="button" className="flex items-center gap-2 rounded border-l border-line py-1 pl-3" aria-label="Account menu">
                <span className="grid size-7 place-items-center rounded border border-line-strong bg-surface-2 text-[12px] font-semibold uppercase text-signal">
                  {user?.username?.slice(0, 2) ?? '??'}
                </span>
                <span className="hidden max-w-28 truncate text-[12px] text-ink-2 sm:inline">{user?.username ?? 'Account'}</span>
                <ChevronDown className="size-3.5 text-ink-3" aria-hidden="true" />
              </button>
              <div className="invisible absolute right-0 top-full z-40 w-56 rounded border border-line-strong bg-surface-2 p-2 opacity-0 transition-all duration-150 group-focus-within:visible group-focus-within:opacity-100 group-hover:visible group-hover:opacity-100">
                <div className="border-b border-line px-2 pb-2 text-[12px] text-ink-3">
                  <div className="truncate text-ink">{user?.username ?? 'Unknown user'}</div>
                  <div>{isAdmin ? 'Administrator' : 'Analyst'}</div>
                </div>
                <button
                  type="button"
                  onClick={() => void signOut()}
                  className="mt-2 flex w-full items-center gap-2 rounded px-2 py-2 text-left text-[14px] text-ink-2 hover:bg-surface-3 hover:text-ink"
                >
                  <LogOut className="size-4" aria-hidden="true" /> Sign out
                </button>
              </div>
            </div>
          </div>
        </header>

        <main id="main" className="mg-main min-w-0 flex-1">
          <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-signal focus:px-3 focus:py-2 focus:text-[14px] focus:text-bg-deep">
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

        <footer className="mg-no-print flex items-center justify-between gap-3 border-t border-line px-7 py-4 text-[12px] text-ink-3">
          <span className="flex items-center gap-2"><Radar className="size-3.5" aria-hidden="true" /> MalGuard · local analysis, no external calls</span>
          <span>Static analysis · route-specific ML · evidence-bound reporting</span>
        </footer>
      </div>
    </div>
  )
}
