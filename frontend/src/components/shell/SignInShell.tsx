import type { ReactElement, ReactNode } from 'react'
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
 * Sign-in is the console's own surface: one card, one type scale, no second
 * identity. The product's voice starts here, not after the password.
 */
export function SignInShell({ step, title, lede, badge, children, footer }: SignInShellProps): ReactElement {
  return (
    <div className="grid min-h-screen place-items-center bg-bg px-4 py-10">
      <div className="w-full max-w-[420px]">
        <div className="mb-6 flex items-center gap-3">
          <span className="mg-rail-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" className="size-4" fill="none" stroke="currentColor" strokeWidth="1.5">
              <path d="M12 2.5 20 6v6.2c0 5-3.4 8.3-8 9.3-4.6-1-8-4.3-8-9.3V6l8-3.5Z" />
              <path d="M8.5 12.2h7M12 8.7v7" strokeLinecap="square" />
              <circle cx="12" cy="12.2" r="2.1" />
            </svg>
          </span>
          <span className="mg-rail-word">MAL<span>GUARD</span></span>
          {badge && <span className="ml-auto text-[12px] text-ink-3">{badge}</span>}
        </div>

        <div className="mg-panel p-6">
          <div className="mg-eyebrow mb-2">{step}</div>
          <h1 className="text-[22px] font-semibold leading-tight text-ink">{title}</h1>
          {lede && <p className="mt-2 text-[14px] leading-relaxed text-ink-2">{lede}</p>}
          <div className="mt-6">{children}</div>
          {footer && <div className="mt-6 border-t border-line pt-4 text-[12px] leading-relaxed text-ink-3">{footer}</div>}
        </div>

        <p className="mt-4 text-center text-[12px] text-ink-3">Local analysis · no external calls</p>
      </div>
    </div>
  )
}
