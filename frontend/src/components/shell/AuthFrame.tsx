import type { ReactNode } from 'react'
import { motion } from 'motion/react'
import { Link } from 'react-router-dom'
import { authPageVariants } from '@/animations/page-transitions'
import { riseItem, staggerGroup } from '@/animations/variants'

/** Distinctive two-column auth screen: editorial brand plate + focused form. */
export function AuthFrame({
  step,
  title,
  lede,
  children,
  footer,
}: {
  step: string
  title: string
  lede?: string
  children: ReactNode
  footer?: ReactNode
}) {
  return (
    <div className="grid min-h-screen grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,520px)]">
      {/* Brand plate */}
      <motion.aside
        className="relative hidden overflow-hidden border-r border-line bg-bg-deep p-12 lg:flex lg:flex-col"
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ duration: 0.4 }}
      >
        <div className="pointer-events-none absolute inset-0 opacity-[0.6]" aria-hidden="true">
          <div className="absolute inset-0 bg-[linear-gradient(var(--grid-line)_1px,transparent_1px),linear-gradient(90deg,var(--grid-line)_1px,transparent_1px)] bg-[size:56px_56px]" />
          <svg className="absolute -right-24 top-1/3 size-[560px] text-signal/10" viewBox="0 0 200 200" fill="none" stroke="currentColor">
            <circle cx="100" cy="100" r="92" strokeWidth="0.5" />
            <circle cx="100" cy="100" r="68" strokeWidth="0.5" />
            <circle cx="100" cy="100" r="44" strokeWidth="0.5" />
            <circle cx="100" cy="100" r="20" strokeWidth="0.5" />
            <path d="M100 8v184M8 100h184M36 36l128 128M164 36 36 164" strokeWidth="0.5" />
            <circle cx="100" cy="100" r="5" fill="currentColor" stroke="none" />
          </svg>
        </div>

        <div className="relative flex items-center gap-3">
          <span className="mg-rail-mark size-8" aria-hidden="true">
            <svg viewBox="0 0 24 24" className="size-4" fill="none" stroke="currentColor" strokeWidth="1.5">
              <path d="M12 2.5 20 6v6.2c0 5-3.4 8.3-8 9.3-4.6-1-8-4.3-8-9.3V6l8-3.5Z" />
              <path d="M8.5 12.2h7M12 8.7v7" strokeLinecap="square" />
              <circle cx="12" cy="12.2" r="2.1" />
            </svg>
          </span>
          <span className="mg-rail-word text-[14px]">MAL<span>GUARD</span></span>
        </div>

        <div className="relative my-auto max-w-lg">
          <motion.div variants={staggerGroup} initial="hidden" animate="show" className="space-y-6">
            <motion.div variants={riseItem} className="mg-eyebrow text-signal">{step} — secure access</motion.div>
            <motion.h2 variants={riseItem} className="text-[clamp(2.6rem,4.6vw,4.4rem)] font-semibold leading-[0.95] tracking-[-0.055em] text-ink">
              Intelligence,<br />contained.
            </motion.h2>
            <motion.p variants={riseItem} className="max-w-sm text-[13px] leading-relaxed text-ink-2">
              Static-analysis malware triage with route-specific machine-learning scoring. Local by design — no external calls, no fabricated findings.
            </motion.p>
            <motion.div variants={riseItem} className="grid grid-cols-3 gap-px border border-line bg-line">
              {[
                ['01', 'Static analysis'],
                ['02', 'Route-specific ML'],
                ['03', 'Evidence-bound'],
              ].map(([n, label]) => (
                <div key={n} className="bg-bg-deep p-3">
                  <div className="mg-num text-[13px] text-signal">{n}</div>
                  <div className="mt-1 text-[10px] leading-tight text-ink-3">{label}</div>
                </div>
              ))}
            </motion.div>
          </motion.div>
        </div>

        <div className="relative flex items-center justify-between border-t border-line pt-4 font-mono text-[9px] uppercase tracking-widest text-ink-3">
          <span>Local analysis workstation</span>
          <span>© {new Date().getFullYear()} MalGuard</span>
        </div>
      </motion.aside>

      {/* Form column */}
      <main className="mg-auth-bg lg:border-l-0">
        <motion.div
          className="w-full max-w-[420px]"
          variants={authPageVariants}
          initial="initial"
          animate="animate"
        >
          <div className="mb-6 flex items-center gap-2 lg:hidden">
            <span className="mg-rail-mark size-7" aria-hidden="true">
              <svg viewBox="0 0 24 24" className="size-3.5" fill="none" stroke="currentColor" strokeWidth="1.5">
                <path d="M12 2.5 20 6v6.2c0 5-3.4 8.3-8 9.3-4.6-1-8-4.3-8-9.3V6l8-3.5Z" />
                <path d="M8.5 12.2h7M12 8.7v7" strokeLinecap="square" />
                <circle cx="12" cy="12.2" r="2.1" />
              </svg>
            </span>
            <span className="mg-rail-word text-[13px]">MAL<span>GUARD</span></span>
          </div>

          <div className="mg-auth-card">
            <div className="mg-auth-accent" />
            <div className="p-7">
              <div className="mg-eyebrow mb-2 text-signal">{step}</div>
              <h1 className="text-[24px] font-semibold tracking-[-0.035em] text-ink">{title}</h1>
              {lede && <p className="mt-2 text-[12px] leading-relaxed text-ink-2">{lede}</p>}
              <div className="mt-6">{children}</div>
            </div>
          </div>

          {footer && <div className="mt-5 text-center text-[11px] text-ink-3">{footer}</div>}
          <div className="mt-8 flex items-center justify-center gap-3 font-mono text-[9px] uppercase tracking-widest text-ink-3">
            <Link to="/login" className="hover:text-ink">Sign in</Link>
            <span className="h-3 w-px bg-line-strong" />
            <span>Encrypted session</span>
          </div>
        </motion.div>
      </main>
    </div>
  )
}
