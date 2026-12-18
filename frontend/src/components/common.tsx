import { useState, type ReactNode } from 'react'
import { AlertTriangle, Check, Copy, RefreshCw, ScanSearch } from 'lucide-react'
import { AnimatePresence, motion } from 'motion/react'
import { Button } from '@/components/ui/button'
import { disclosureVariants, riseItem } from '@/animations/variants'
import { cn } from '@/lib/utils'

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
        <div className="mg-page-index">{index ? `${index} / ${eyebrow}` : eyebrow}</div>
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
          {eyebrow && <div className="mg-panel-tag mb-1.5">{eyebrow}</div>}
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

export function verdictTone(value: string | null | undefined): Tone {
  switch ((value ?? '').toLowerCase()) {
    case 'malicious': return 'critical'
    case 'suspicious': return 'warning'
    case 'low_risk': return 'neutral'
    case 'benign': return 'success'
    case 'inconclusive': return 'warning'
    case 'failed': return 'high'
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
      <h3 className="text-[13px] font-semibold text-ink">{title}</h3>
      <p className="max-w-md text-[11.5px] leading-relaxed text-ink-2">{body}</p>
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="mg-error" role="alert">
      <AlertTriangle className="size-3.5 shrink-0" aria-hidden="true" />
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
        <div key={index} className="mg-skeleton h-9 w-full" style={{ opacity: 1 - index * 0.12 }} />
      ))}
    </div>
  )
}

export function DefinitionList({ items }: { items: Array<{ label: string; value: ReactNode; mono?: boolean }> }) {
  return (
    <dl className="mg-def grid grid-cols-1 gap-x-4 gap-y-1.5 sm:grid-cols-[118px_minmax(0,1fr)]">
      {items.map((item) => (
        <div key={item.label} className="min-w-0 contents">
          <dt>{item.label}</dt>
          <dd className={cn(item.mono && 'mg-mono')}>{item.value}</dd>
        </div>
      ))}
    </dl>
  )
}
