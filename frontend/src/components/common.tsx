import { useEffect, useRef, useState, type ReactNode } from 'react'
import { AlertTriangle, Check, Copy, RefreshCw, ScanSearch, X } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { disclosureVariants, riseItem } from '@/animations/variants'
import { cn } from '@/lib/utils'
import { Button } from '@/components/ui/button'

export function PageHeader({ eyebrow, title, lede, actions, index }: {
  eyebrow: string
  title: string
  lede?: string
  actions?: ReactNode
  index?: string
}) {
  return (
    <motion.div className="mg-page-head" variants={riseItem}>
      <div className="min-w-0">
        <div className="mg-page-index">{index && !/^[0-9]+$/.test(index) ? `${index} ${eyebrow}` : eyebrow}</div>
        <h1 className="mg-page-title">{title}</h1>
        {lede && <p className="mg-page-lede">{lede}</p>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </motion.div>
  )
}

/**
 * A panel that can fold its body behind its own header. The header keeps the
 * eyebrow, title and note, so a collapsed provenance panel still states what it
 * holds; the trigger is the title itself, inside the heading, so the page keeps
 * its heading outline and the target is a real button.
 */
export function Panel({
  title,
  eyebrow,
  note,
  actions,
  children,
  className,
  flush,
  collapsible = false,
  defaultOpen = true,
}: {
  title: string
  eyebrow?: string
  note?: string
  actions?: ReactNode
  children: ReactNode
  className?: string
  flush?: boolean
  collapsible?: boolean
  defaultOpen?: boolean
}) {
  const [open, setOpen] = useState(defaultOpen)
  const expanded = collapsible ? open : true
  return (
    <motion.section className={cn('mg-panel', className)} variants={riseItem}>
      <div className="mg-panel-head">
        <div className={cn('min-w-0', collapsible && 'flex-1')}>
          {eyebrow && <div className="mg-panel-tag mb-2">{eyebrow}</div>}
          <h2 className="mg-panel-title">
            {collapsible ? (
              <button
                type="button"
                aria-expanded={expanded}
                onClick={() => setOpen((value) => !value)}
                className="mg-panel-toggle"
              >
                <span className="min-w-0">{title}</span>
                <motion.span
                  aria-hidden="true"
                  animate={{ rotate: expanded ? 90 : 0 }}
                  transition={{ duration: 0.18 }}
                  className="mg-panel-chevron"
                >
                  ›
                </motion.span>
              </button>
            ) : (
              title
            )}
          </h2>
          {note && <p className="mg-panel-note">{note}</p>}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </div>
      <AnimatePresence initial={false}>
        {expanded && (
          <motion.div
            key="body"
            variants={disclosureVariants}
            initial="hidden"
            animate="show"
            exit="exit"
            style={{ overflow: 'hidden' }}
          >
            <div className={flush ? 'mg-panel-body-flush' : 'mg-panel-body'}>{children}</div>
          </motion.div>
        )}
      </AnimatePresence>
    </motion.section>
  )
}

type Tone = 'neutral' | 'success' | 'warning' | 'high' | 'critical' | 'info'

const toneClasses: Record<Tone, string> = {
  neutral: 'mg-badge-neutral',
  success: 'mg-badge-success',
  warning: 'mg-badge-warning',
  high: 'mg-badge-high',
  critical: 'mg-badge-critical',
  info: 'mg-badge-info',
}

const toneVar: Record<Tone, string> = {
  neutral: 'var(--text-2)',
  success: 'var(--success)',
  warning: 'var(--warning)',
  high: 'var(--high)',
  critical: 'var(--critical)',
  info: 'var(--accent)',
}

/**
 * Verdict owns hue and nothing else does. Amber is suspicious only; an
 * inconclusive analysis is not a warning, it is an absence of evidence, so it
 * takes the neutral slate.
 */
export function verdictTone(value: string | null | undefined): Tone {
  switch ((value ?? '').toLowerCase()) {
    case 'malicious': return 'critical'
    case 'suspicious': return 'warning'
    case 'benign': return 'success'
    case 'failed': return 'high'
    case 'inconclusive':
    case 'low_risk':
    default: return 'neutral'
  }
}

/** Human wording for an outcome; the API value keeps the machine spelling. */
export function verdictLabel(value: string | null | undefined): string {
  switch ((value ?? '').toLowerCase()) {
    case 'low_risk': return 'Low Risk'
    case 'suspicious': return 'Suspicious'
    default: return (value ?? '').replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase())
  }
}

/**
 * Risk is magnitude, not a verdict: one ramp, five steps, shown as a bar and a
 * number. It never borrows red, so red in this product means malicious only.
 */
export function riskStep(value: string | null | undefined): 1 | 2 | 3 | 4 | 5 {
  switch ((value ?? '').toLowerCase()) {
    case 'critical': return 5
    case 'high': return 4
    case 'medium': return 3
    case 'low': return 2
    case 'minimal': return 1
    default: return 3
  }
}

export function riskTone(value: string | null | undefined): Tone {
  switch ((value ?? '').toLowerCase()) {
    case 'critical': return 'critical'
    case 'high': return 'high'
    case 'medium': return 'warning'
    case 'low': return 'success'
    default: return 'neutral'
  }
}

/** Backward-compatible aliases used throughout existing pages. */
export const toneForVerdict = verdictTone
export const toneForRisk = riskTone
export function toneColor(tone: Tone): string { return toneVar[tone] }

export function StatusBadge({ children, tone = 'neutral' }: { children: ReactNode; tone?: Tone }) {
  return <span className={cn('mg-badge', toneClasses[tone])}>{children}</span>
}

/** Risk badge: the ramp, with the word still there for anyone who cannot see it. */
export function RiskBadge({ level, score }: { level: string | null | undefined; score?: number | null }) {
  const step = riskStep(level)
  return (
    <span className="inline-flex items-center gap-2">
      <span className="mg-badge mg-badge-risk" style={{ ['--risk-tone' as string]: `var(--risk-${step})` }}>
        {verdictLabel(level ?? 'unknown')}
      </span>
      {score != null && <span className="mg-num text-[14px] text-ink-2">{score.toFixed(1)}</span>}
    </span>
  )
}

/** Risk as magnitude: a bar and a number, no hue. */
export function RiskMeter({ level, score }: { level: string | null | undefined; score?: number | null }) {
  const step = riskStep(level)
  return (
    <span className="mg-risk">
      <span className="mg-risk-track" aria-hidden="true">
        {[1, 2, 3, 4, 5].map((tick) => (
          <span
            key={tick}
            className="mg-risk-tick"
            data-on={tick <= step ? 'true' : undefined}
            style={{ ['--risk-tone' as string]: `var(--risk-${step})` }}
          />
        ))}
      </span>
      <span className="mg-num text-[14px] text-ink">{score != null ? score.toFixed(1) : '—'}</span>
      <span className="text-[12px] text-ink-3">{verdictLabel(level ?? 'unknown')}</span>
    </span>
  )
}

export function CopyButton({ value, label = 'Copy value' }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <Button
      variant="ghost"
      size="icon-xs"
      aria-label={label}
      title={label}
      onClick={() => {
        void navigator.clipboard.writeText(value).then(
          () => {
            setCopied(true)
            window.setTimeout(() => setCopied(false), 1200)
          },
          () => setCopied(false),
        )
      }}
    >
      {copied ? <Check className="size-3 text-success" aria-hidden="true" /> : <Copy className="size-3" aria-hidden="true" />}
    </Button>
  )
}

export function EmptyState({ title, body, action }: { title: string; body: string; action?: ReactNode }) {
  return (
    <div className="mg-empty">
      <div className="mg-empty-mark"><ScanSearch className="size-4" aria-hidden="true" /></div>
      <h3 className="text-[16px] font-semibold text-ink">{title}</h3>
      <p className="max-w-md text-[14px] leading-relaxed text-ink-2">{body}</p>
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="mg-error" role="alert">
      <AlertTriangle className="size-4 shrink-0" aria-hidden="true" />
      <span className="min-w-0 flex-1">{message}</span>
      {onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry}>
          <RefreshCw className="size-3" aria-hidden="true" /> Retry
        </Button>
      )}
    </div>
  )
}

export function LoadingBlock({ rows = 4, label = 'Loading data' }: { rows?: number; label?: string }) {
  return (
    <div aria-busy="true" aria-label={label} className="space-y-2 py-2">
      {Array.from({ length: rows }, (_, index) => (
        <div key={index} className="mg-skeleton h-10 w-full" style={{ opacity: 1 - index * 0.12 }} />
      ))}
    </div>
  )
}

export function DefinitionList({ items }: { items: Array<{ label: string; value: ReactNode; mono?: boolean }> }) {
  return (
    <dl className="mg-def">
      {items.map((item) => (
        <div key={item.label} className="min-w-0 contents">
          <dt>{item.label}</dt>
          <dd className={cn(item.mono && 'mg-mono')}>{item.value}</dd>
        </div>
      ))}
    </dl>
  )
}

/** The signature element: outcome, score and basis in one band. */
export function VerdictBand({
  verdict,
  label,
  score,
  scoreLabel,
  basis,
  marker,
  tone,
  children,
}: {
  verdict: string
  label?: string
  score?: string | null
  scoreLabel?: string
  basis?: string | null
  /** Small neutral marker beside the verdict word (e.g. a static-only basis). */
  marker?: string
  tone: Tone
  children?: ReactNode
}) {
  return (
    <section
      className="mg-verdict"
      style={{ ['--verdict-tone' as string]: toneVar[tone] }}
      aria-label={`Verdict: ${verdict}`}
    >
      <div className="flex flex-wrap items-start justify-between gap-6">
        <div className="min-w-0">
          {label && <div className="mg-eyebrow mb-2">{label}</div>}
          <div className="mg-verdict-word">
            {verdict}
            {marker && (
              <span
                className="ml-3 inline-block rounded border border-line px-2 py-0.5 align-middle text-[12px] font-normal tracking-normal text-ink-3"
                title="This build has no model for this file's language. The verdict is decided from the static evidence alone."
              >
                {marker}
              </span>
            )}
          </div>
          {basis && <p className="mt-3 max-w-[52ch] text-[14px] leading-relaxed text-ink-2">{basis}</p>}
        </div>
        {score && (
          <div className="shrink-0 text-right">
            {scoreLabel && <div className="mg-eyebrow mb-1">{scoreLabel}</div>}
            <div className="mg-num text-[32px] font-semibold leading-none text-ink">{score}</div>
          </div>
        )}
      </div>
      {children}
    </section>
  )
}

/** The one dense strip: everything you check before you trust the verdict. */
export function MetaRail({ items }: { items: Array<{ label: string; value: ReactNode; mono?: boolean }> }) {
  return (
    <dl className="mg-metarail">
      {items.map((item) => (
        <div key={item.label}>
          <dt>{item.label}</dt>
          <dd className={cn(item.mono && 'mg-mono')}>{item.value}</dd>
        </div>
      ))}
    </dl>
  )
}

export type TabItem = { id: string; label: string; count?: string | number; state?: string; content: ReactNode }

/**
 * Tabs where every label reports what it holds, so a collapsed tab still tells
 * you something. Every panel stays mounted; print CSS forces them all open.
 */
export function TabWorkspace({ tabs, initial, label = 'Analysis sections' }: { tabs: TabItem[]; initial?: string; label?: string }) {
  const [active, setActive] = useState(initial ?? tabs[0]?.id)
  const barRef = useRef<HTMLDivElement | null>(null)
  const panelRefs = useRef<Record<string, HTMLDivElement | null>>({})
  useEffect(() => {
    if (!tabs.some((tab) => tab.id === active)) setActive(tabs[0]?.id)
  }, [tabs, active])

  // A tab clicked while its strip sits near the bottom edge must bring the
  // panel with it, otherwise the click looks like it did nothing.
  const selectTab = (id: string) => {
    setActive(id)
    requestAnimationFrame(() => {
      const panel = panelRefs.current[id]
      const bar = barRef.current
      if (!panel || !bar) return
      const top = panel.getBoundingClientRect().top
      if (top > window.innerHeight - 96 || top < 0) {
        const reduce = typeof window.matchMedia === 'function'
          && window.matchMedia('(prefers-reduced-motion: reduce)').matches
        bar.scrollIntoView({ block: 'start', behavior: reduce ? 'auto' : 'smooth' })
      }
    })
  }

  return (
    <div>
      <div className="mg-tabbar" role="tablist" aria-label={label} ref={barRef}>
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            id={`tab-${tab.id}`}
            aria-selected={active === tab.id}
            aria-controls={`panel-${tab.id}`}
            data-active={active === tab.id}
            className="mg-tab"
            onClick={() => selectTab(tab.id)}
          >
            {tab.label}
            {tab.count !== undefined && tab.count !== '' && <span className="mg-tab-count">{tab.count}</span>}
            {tab.state && <span className="text-[12px] text-ink-3">{tab.state}</span>}
          </button>
        ))}
      </div>
      {tabs.map((tab) => (
        <div
          key={tab.id}
          role="tabpanel"
          id={`panel-${tab.id}`}
          aria-labelledby={`tab-${tab.id}`}
          className="mg-tabpanel pt-6"
          hidden={active !== tab.id}
          ref={(node) => { panelRefs.current[tab.id] = node }}
        >
          {tab.content}
        </div>
      ))}
    </div>
  )
}

/** Evidence drawer: one record, opened from wherever it is cited. */
export function Drawer({ open, title, eyebrow, onClose, children }: {
  open: boolean
  title: string
  eyebrow?: string
  onClose: () => void
  children: ReactNode
}) {
  useEffect(() => {
    if (!open) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  if (!open) return null
  return (
    <>
      <button type="button" className="mg-scrim mg-no-print" aria-label="Close evidence" onClick={onClose} />
      <aside className="mg-drawer mg-no-print" aria-label={title} role="dialog" aria-modal="true">
        <div className="mg-drawer-head">
          <div className="min-w-0">
            {eyebrow && <div className="mg-eyebrow mb-1">{eyebrow}</div>}
            <h2 className="text-[16px] font-semibold text-ink">{title}</h2>
          </div>
          <button type="button" className="mg-btn mg-btn-ghost mg-btn-icon" onClick={onClose} aria-label="Close evidence">
            <X className="size-4" aria-hidden="true" />
          </button>
        </div>
        <div className="mg-drawer-body">{children}</div>
      </aside>
    </>
  )
}
