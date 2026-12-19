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
 * The scene: a dark mesh of the product's accent drifting behind a band of
 * light, grain over it so the gradients never band, and dust rising through
 * it. The card is glass, so the light reads through; nothing in the scene
 * ever crosses the card or the type.
 */
const MOTES = Array.from({ length: 46 }, (_, i) => ({
  left: `${(i * 37 + 9) % 100}%`,
  top: `${(i * 53 + 17) % 100}%`,
  size: [2, 3, 2, 4, 2, 3][i % 6],
  delay: `-${((i * 1.31) % 13).toFixed(2)}s`,
  duration: `${5.5 + (i % 5) * 1.4}s`,
}))

/* A second, softer layer of larger motes for depth. */
const SOFT_MOTES = Array.from({ length: 10 }, (_, i) => ({
  left: `${(i * 41 + 23) % 100}%`,
  top: `${(i * 29 + 11) % 100}%`,
  size: 10 + (i % 4) * 6,
  delay: `-${((i * 2.1) % 16).toFixed(2)}s`,
  duration: `${12 + (i % 4) * 3}s`,
}))

function Field(): ReactElement {
  return (
    <div className="mg-scene" aria-hidden="true">
      <span className="mg-scene-mesh" />
      <span className="mg-scene-sweep" />
      <span className="mg-scene-band" />
      {SOFT_MOTES.map((mote, i) => (
        <span
          key={`soft-${i}`}
          className="mg-mote mg-mote-soft"
          style={{
            left: mote.left,
            top: mote.top,
            width: mote.size,
            height: mote.size,
            animationDelay: mote.delay,
            animationDuration: mote.duration,
          }}
        />
      ))}
      {MOTES.map((mote, i) => (
        <span
          key={i}
          className="mg-mote"
          style={{
            left: mote.left,
            top: mote.top,
            width: mote.size,
            height: mote.size,
            animationDelay: mote.delay,
            animationDuration: mote.duration,
          }}
        />
      ))}
      <span className="mg-scene-vignette" />
      <span className="mg-scene-grain" />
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
      <Field />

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
          initial={{ opacity: 0, y: 18, scale: 0.994 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          transition={{ duration: 0.45, ease: EASE.enter }}
        >
          <div className="mg-eyebrow mg-entry-step mb-3">{step}</div>
          <h1 className="text-[26px] font-semibold leading-[1.15] tracking-[-0.01em] text-ink">{title}</h1>
          {lede && <p className="mt-2 text-[14px] leading-relaxed text-ink-2">{lede}</p>}
          <div className="mt-6">{children}</div>
          {footer && <div className="mt-6 border-t border-line pt-4 text-[12px] leading-relaxed text-ink-3">{footer}</div>}
        </motion.div>

        <p className="mg-entry-assurance">Local analysis · no external calls</p>
      </main>
    </div>
  )
}
