import type { ReactElement, ReactNode } from 'react'
import { motion } from 'motion/react'
import { EASE } from '@/animations/presets'
import './sign-in.css'

type SignInShellProps = {
  step: string
  title: string
  lede?: string
  badge?: string
  children: ReactNode
  footer?: ReactNode
}

/**
 * The scan stage: the page is the instrument's specimen table. A fine dot
 * grid, three concentric reticles with a tick ring, a crosshair, corner
 * brackets, a sweep that walks the dial, two pinging rings and one scan line.
 * The still frame is drawn to stand on its own: with motion reduced the sweep
 * and the scan line drop out, leaving the symmetric face - grid, glow,
 * reticles, ticks, crosshair, two fixed rings, brackets.
 */
function ScanStage(): ReactElement {
  return (
    <div className="mg-stage" aria-hidden="true">
      <span className="mg-stage-glow" />
      <div className="mg-stage-dial">
        <span className="mg-stage-ring mg-stage-ring-outer" />
        <span className="mg-stage-ring mg-stage-ring-mid" />
        <span className="mg-stage-ring mg-stage-ring-inner" />
        <span className="mg-stage-ticks" />
        <span className="mg-stage-cross" />
        <span className="mg-stage-sweep" />
        <span className="mg-stage-ping" />
        <span className="mg-stage-ping mg-stage-ping-b" />
      </div>
      <span className="mg-stage-scan" />
      <span className="mg-stage-corner mg-stage-corner-tl" />
      <span className="mg-stage-corner mg-stage-corner-tr" />
      <span className="mg-stage-corner mg-stage-corner-bl" />
      <span className="mg-stage-corner mg-stage-corner-br" />
    </div>
  )
}

/**
 * Sign-in is the console's front door: one centred composition, the wordmark
 * over the card, the card over the stage.
 */
export function SignInShell({ step, title, lede, badge, children, footer }: SignInShellProps): ReactElement {
  return (
    <div className="mg-entry">
      <ScanStage />

      <main className="mg-entry-main">
        <div className="mg-entry-brand">
          <span className="mg-rail-mark mg-entry-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
              <path d="M12 2.5 20 6v6.2c0 5-3.4 8.3-8 9.3-4.6-1-8-4.3-8-9.3V6l8-3.5Z" />
              <path d="M8.5 12.2h7M12 8.7v7" strokeLinecap="square" />
              <circle cx="12" cy="12.2" r="2.1" />
            </svg>
          </span>
          <span className="mg-rail-word mg-entry-word">
            MAL<span>GUARD</span>
          </span>
          {badge && <span className="mg-entry-badge">{badge}</span>}
        </div>

        <motion.div
          className="mg-panel mg-entry-card"
          initial={{ opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.32, ease: EASE.enter }}
        >
          <div className="mg-eyebrow mb-2">{step}</div>
          <h1 className="text-[22px] font-semibold leading-tight text-ink">{title}</h1>
          {lede && <p className="mt-2 text-[14px] leading-relaxed text-ink-2">{lede}</p>}
          <div className="mt-6">{children}</div>
          {footer && <div className="mt-6 border-t border-line pt-4 text-[12px] leading-relaxed text-ink-3">{footer}</div>}
        </motion.div>

        <p className="mg-entry-assurance">Local analysis · no external calls</p>
      </main>
    </div>
  )
}
