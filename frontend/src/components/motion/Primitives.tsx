import { useState, type ReactNode } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import { disclosureVariants, panelItem, riseItem, staggerGroup } from '@/animations/variants'
import { cn } from '@/lib/utils'

/** One staggered section of a page. */
export function Stagger({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <motion.div
      className={className}
      variants={staggerGroup}
      initial="hidden"
      animate="show"
    >
      {children}
    </motion.div>
  )
}

export function Reveal({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <motion.div className={className} variants={riseItem}>
      {children}
    </motion.div>
  )
}

export function PanelReveal({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <motion.div className={className} variants={panelItem}>
      {children}
    </motion.div>
  )
}

/** Accessible disclosure with a real height animation and keyboard-operable trigger. */
export function Disclosure({
  title,
  meta,
  children,
  className,
  defaultOpen = false,
}: {
  title: ReactNode
  meta?: ReactNode
  children: ReactNode
  className?: string
  defaultOpen?: boolean
}) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <div className={cn('mg-panel', className)}>
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
        className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors duration-150 hover:bg-surface-2"
      >
        <span className="flex min-w-0 flex-wrap items-baseline gap-2">
          <span className="text-[12px] font-semibold text-ink">{title}</span>
          {meta && <span className="font-mono text-[10px] text-ink-3">{meta}</span>}
        </span>
        <motion.span
          aria-hidden="true"
          animate={{ rotate: open ? 90 : 0 }}
          transition={{ duration: 0.18 }}
          className="font-mono text-[12px] text-ink-3"
        >
          ›
        </motion.span>
      </button>
      <AnimatePresence initial={false}>
        {open && (
          <motion.div
            key="body"
            variants={disclosureVariants}
            initial="hidden"
            animate="show"
            exit="exit"
            style={{ overflow: 'hidden' }}
          >
            <div className="border-t border-line p-4">{children}</div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}
