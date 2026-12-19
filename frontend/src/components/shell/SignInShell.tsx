import { useEffect, useRef, type ReactElement, type ReactNode } from 'react'
import { motion } from 'motion/react'
import { EASE } from '@/animations/presets'
import { riseItem, staggerGroup } from '@/animations/variants'
import './sign-in.css'

type SignInShellProps = {
  step: string
  title: string
  lede?: string
  badge?: string
  build?: string
  children: ReactNode
  footer?: ReactNode
}

const VERDICT_LEGEND: Array<{ label: string; tone: string }> = [
  { label: 'Malicious', tone: 'critical' },
  { label: 'Suspicious', tone: 'warning' },
  { label: 'Benign', tone: 'success' },
  { label: 'Inconclusive', tone: 'neutral' },
]

type NetNode = {
  x: number
  y: number
  vx: number
  vy: number
  r: number
  depth: number
  phase: number
}

type Pulse = { a: number; b: number; t: number; speed: number }

type Ink = { line: string; node: string; core: string }

const FALLBACK_INK: Ink = { line: '123, 167, 255', node: '160, 194, 255', core: '236, 244, 255' }

/** The environment ink follows the theme through the same CSS variables the layers use. */
function readInk(canvas: HTMLCanvasElement): Ink {
  const style = window.getComputedStyle(canvas)
  const pick = (name: string, fallback: string) => style.getPropertyValue(name).trim() || fallback
  return {
    line: pick('--env-line', FALLBACK_INK.line),
    node: pick('--env-node', FALLBACK_INK.node),
    core: pick('--env-core', FALLBACK_INK.core),
  }
}

/** Slow-drifting threat graph: nodes, proximity links and travelling packets. */
function NetworkCanvas(): ReactElement {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) return

    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    let ink = readInk(canvas)
    let width = 0
    let height = 0
    let nodes: NetNode[] = []
    let pulses: Pulse[] = []
    let raf = 0
    let last = 0
    let spawnClock = 0

    const spawnPulse = () => {
      for (let attempt = 0; attempt < 8; attempt += 1) {
        const a = Math.floor(Math.random() * nodes.length)
        const b = Math.floor(Math.random() * nodes.length)
        if (a === b) continue
        const dx = nodes[b].x - nodes[a].x
        const dy = nodes[b].y - nodes[a].y
        if (dx * dx + dy * dy < 210 * 210) {
          pulses.push({ a, b, t: 0, speed: 0.0045 + Math.random() * 0.0055 })
          return
        }
      }
    }

    const draw = (now: number) => {
      const delta = last ? Math.min(2.2, (now - last) / 16.667) : 1
      last = now
      const time = now / 1000
      ctx.clearRect(0, 0, width, height)

      for (const node of nodes) {
        const speed = 0.35 + node.depth * 0.9
        node.x += node.vx * speed * delta
        node.y += node.vy * speed * delta
        if (node.x < 0 || node.x > width) {
          node.vx *= -1
          node.x = Math.min(width, Math.max(0, node.x))
        }
        if (node.y < 0 || node.y > height) {
          node.vy *= -1
          node.y = Math.min(height, Math.max(0, node.y))
        }
      }

      const link = Math.min(235, Math.max(150, width / 7.5))
      const link2 = link * link
      ctx.lineWidth = 0.7
      for (let i = 0; i < nodes.length; i += 1) {
        const a = nodes[i]
        for (let j = i + 1; j < nodes.length; j += 1) {
          const b = nodes[j]
          const dx = b.x - a.x
          const dy = b.y - a.y
          const distance2 = dx * dx + dy * dy
          if (distance2 > link2) continue
          const depth = Math.min(a.depth, b.depth)
          const shimmer = 0.85 + 0.15 * Math.sin(time * 0.7 + i * 0.9 + j * 0.4)
          const alpha = (1 - Math.sqrt(distance2) / link) * 0.22 * (0.5 + depth * 0.5) * shimmer
          ctx.strokeStyle = `rgba(${ink.line}, ${alpha.toFixed(3)})`
          ctx.beginPath()
          ctx.moveTo(a.x, a.y)
          ctx.lineTo(b.x, b.y)
          ctx.stroke()
        }
      }

      if (!reduce) {
        spawnClock += delta
        if (spawnClock > 15 && pulses.length < 18) {
          spawnClock = 0
          spawnPulse()
        }
      }

      for (let i = pulses.length - 1; i >= 0; i -= 1) {
        const pulse = pulses[i]
        const a = nodes[pulse.a]
        const b = nodes[pulse.b]
        if (!a || !b) {
          pulses.splice(i, 1)
          continue
        }
        pulse.t += pulse.speed * delta
        const dx = b.x - a.x
        const dy = b.y - a.y
        if (pulse.t >= 1 || dx * dx + dy * dy > 230 * 230) {
          pulses.splice(i, 1)
          continue
        }
        const x = a.x + dx * pulse.t
        const y = a.y + dy * pulse.t
        const fade = Math.sin(pulse.t * Math.PI)
        const length = Math.hypot(dx, dy) || 1
        const ux = dx / length
        const uy = dy / length

        for (let trail = 4; trail >= 0; trail -= 1) {
          const offset = trail * 6
          const tx = x - ux * offset
          const ty = y - uy * offset
          if (trail === 0) {
            ctx.fillStyle = `rgba(${ink.line}, ${(0.18 * fade).toFixed(3)})`
            ctx.beginPath()
            ctx.arc(tx, ty, 5.6, 0, Math.PI * 2)
            ctx.fill()
            ctx.fillStyle = `rgba(${ink.node}, ${(0.5 * fade).toFixed(3)})`
            ctx.beginPath()
            ctx.arc(tx, ty, 2.5, 0, Math.PI * 2)
            ctx.fill()
            ctx.fillStyle = `rgba(${ink.core}, ${(0.95 * fade).toFixed(3)})`
            ctx.beginPath()
            ctx.arc(tx, ty, 1.25, 0, Math.PI * 2)
            ctx.fill()
          } else {
            const strength = 1 - trail / 5
            ctx.fillStyle = `rgba(${ink.node}, ${(0.3 * fade * strength).toFixed(3)})`
            ctx.beginPath()
            ctx.arc(tx, ty, 1 + strength * 0.8, 0, Math.PI * 2)
            ctx.fill()
          }
        }
      }

      for (const node of nodes) {
        const twinkle = 0.6 + Math.sin(time * 0.9 + node.phase) * 0.3
        ctx.fillStyle = `rgba(${ink.node}, ${(0.25 + twinkle * 0.35 * node.depth).toFixed(3)})`
        ctx.beginPath()
        ctx.arc(node.x, node.y, node.r, 0, Math.PI * 2)
        ctx.fill()
        if (node.r > 1.7) {
          ctx.strokeStyle = `rgba(${ink.line}, ${(0.14 + twinkle * 0.14).toFixed(3)})`
          ctx.lineWidth = 0.8
          ctx.beginPath()
          ctx.arc(node.x, node.y, node.r + 4.5, 0, Math.PI * 2)
          ctx.stroke()

          const cycle = (time * 0.16 + node.phase) % 1
          if (cycle < 0.4) {
            const progress = cycle / 0.4
            ctx.strokeStyle = `rgba(${ink.line}, ${((1 - progress) * 0.24).toFixed(3)})`
            ctx.beginPath()
            ctx.arc(node.x, node.y, node.r + 3 + progress * 26, 0, Math.PI * 2)
            ctx.stroke()
          }
        }
      }
    }

    const build = () => {
      const rect = canvas.getBoundingClientRect()
      const area = rect.width * rect.height
      // Cap the backing store at ~3.8M pixels: the layer is atmospheric, and a
      // 4K canvas at full density costs far more than it visibly returns.
      const dpr = Math.min(window.devicePixelRatio || 1, Math.sqrt(3_800_000 / Math.max(1, area)), 2)
      width = Math.max(1, rect.width)
      height = Math.max(1, rect.height)
      canvas.width = Math.round(width * dpr)
      canvas.height = Math.round(height * dpr)
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      ink = readInk(canvas)

      const count = Math.max(36, Math.min(120, Math.round(area / 16500)))
      nodes = Array.from({ length: count }, (_, index) => ({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.52,
        vy: (Math.random() - 0.5) * 0.52,
        r: index % 9 === 0 ? 2.2 : 0.8 + Math.random() * 0.9,
        depth: 0.4 + Math.random() * 0.6,
        phase: Math.random() * Math.PI * 2,
      }))
      pulses = []
      last = 0
      if (reduce) draw(performance.now())
    }

    const tick = (now: number) => {
      draw(now)
      if (!reduce) raf = window.requestAnimationFrame(tick)
    }

    const onResize = () => {
      build()
      if (!reduce) {
        window.cancelAnimationFrame(raf)
        last = 0
        raf = window.requestAnimationFrame(tick)
      }
    }

    const onVisibility = () => {
      if (document.hidden) {
        window.cancelAnimationFrame(raf)
        raf = 0
      } else if (!reduce && !raf) {
        last = 0
        raf = window.requestAnimationFrame(tick)
      }
    }

    // The theme lands on the document after first paint; re-read the ink when it does.
    const onTheme = () => {
      ink = readInk(canvas)
      if (reduce) draw(performance.now())
    }
    const themeObserver = new MutationObserver(onTheme)
    themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'class'] })

    build()
    if (!reduce) raf = window.requestAnimationFrame(tick)
    window.addEventListener('resize', onResize)
    document.addEventListener('visibilitychange', onVisibility)

    return () => {
      window.cancelAnimationFrame(raf)
      themeObserver.disconnect()
      window.removeEventListener('resize', onResize)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [])

  return <canvas ref={canvasRef} className="mg-auth-canvas" aria-hidden="true" />
}

/** Full-page animated environment: network field, radar sweep and circuit traces. */
function CyberEnvironment(): ReactElement {
  return (
    <div className="mg-auth-env" aria-hidden="true">
      <NetworkCanvas />
      <div className="mg-auth-grid" />
      <div className="mg-auth-radar">
        <span className="mg-auth-radar-pulse" />
        <span className="mg-auth-radar-pulse" />
        <span className="mg-auth-radar-ticks" />
      </div>
      <svg className="mg-auth-circuits" viewBox="0 0 1440 900" preserveAspectRatio="none" fill="none">
        <g className="mg-circuit-base">
          <path d="M0 168h152l38-38h174" />
          <path d="M0 712h96l54 54h188" />
          <path d="M1440 118h-168l-46 46h-154" />
          <path d="M1440 748h-122l-58-58h-160" />
        </g>
        <g className="mg-circuit-trace">
          <path d="M0 168h152l38-38h174" />
          <path d="M0 712h96l54 54h188" />
          <path d="M1440 118h-168l-46 46h-154" />
          <path d="M1440 748h-122l-58-58h-160" />
        </g>
        <g className="mg-circuit-nodes">
          <circle cx="364" cy="130" r="2.5" />
          <circle cx="338" cy="766" r="2.5" />
          <circle cx="1072" cy="164" r="2.5" />
          <circle cx="1100" cy="690" r="2.5" />
        </g>
      </svg>
      <div className="mg-auth-scan" />
      <div className="mg-auth-vignette" />
      <div className="mg-auth-noise" />
    </div>
  )
}

/**
 * Sign-in is the product's door, not a blank page. His animated environment runs
 * underneath; the identity plate carries the wordmark, what the console does, the
 * verdict scale it is built on and the running build; the form keeps the console's
 * own card, type scale and copy.
 */
export function SignInShell({ step, title, lede, badge, build, children, footer }: SignInShellProps): ReactElement {
  return (
    <div className="mg-entry">
      <CyberEnvironment />

      <aside className="mg-entry-plate">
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

        <motion.div className="mg-entry-plate-body" variants={staggerGroup} initial="hidden" animate="show">
          <motion.div className="mg-entry-intro" variants={riseItem}>
            <p className="mg-eyebrow mg-entry-eyebrow">Local analysis console</p>
            <p className="mg-entry-statement">
              MalGuard examines a file on this machine and records a verdict with the findings behind it.
            </p>
          </motion.div>
          <motion.div className="mg-entry-legend" variants={riseItem}>
            <p className="mg-eyebrow">Verdict</p>
            <ul className="mg-entry-legend-list">
              {VERDICT_LEGEND.map((verdict) => (
                <li key={verdict.label}>
                  <span className="mg-entry-chip" data-tone={verdict.tone} aria-hidden="true" />
                  {verdict.label}
                </li>
              ))}
            </ul>
          </motion.div>
        </motion.div>

        <div className="mg-entry-foot">
          <span className="mg-eyebrow">Build</span>
          <span className="mg-mono">{build ? `v${build}` : '—'}</span>
        </div>
      </aside>

      <main className="mg-entry-form">
        <motion.div
          className="mg-panel mg-entry-card"
          initial={{ opacity: 0, y: 18 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.34, ease: EASE.enter, delay: 0.08 }}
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
