import { test, type Page, type Route } from '@playwright/test'
import { mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import * as fx from './review/fixtures'

// Screenshots and the metrics dump land inside the package by default, so no
// predictable file is ever created in the OS temp dir (CWE-377). REVIEW_OUT
// overrides the destination when the shots are needed somewhere else.
const OUT = process.env.REVIEW_OUT ?? resolve(process.cwd(), 'review-shots')
mkdirSync(OUT, { recursive: true })

const ANALYSIS = 'an_9f3c1d7e42'

async function mockApi(page: Page, signedIn: boolean) {
  await page.route('**/api/v1/**', async (route: Route) => {
    const url = new URL(route.request().url())
    const p = url.pathname
    const ok = (body: unknown) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: { 'set-cookie': 'malguard_csrf=review-token; Path=/' },
        body: JSON.stringify(body),
      })

    if (p === '/api/v1/auth/me') {
      if (signedIn) return ok(fx.authMe)
      return route.fulfill({ status: 401, contentType: 'application/json', body: JSON.stringify({ detail: 'Not authenticated' }) })
    }
    if (p === '/api/v1/auth/csrf') return ok({ csrf_token: 'review-token', cookie_name: 'malguard_csrf' })
    if (p === '/api/v1/auth/login') return ok({ user: fx.authMe.user, csrf_token: 'review-token', session_expires_in: 3600 })
    if (p === '/api/v1/ui/bootstrap') return ok(fx.bootstrap)
    if (p === '/api/v1/ui/dashboard') return ok(fx.dashboard)
    if (p === '/api/v1/analyze') return ok(fx.history)
    if (p === '/api/v1/analyze/upload') return ok({ analysis_id: ANALYSIS, status: 'queued', file_name: 'invoice_2026_11_update.docm', file_type: 'docm', file_size: 184320, sha256: fx.workspace.result.sha256, created_at: '2026-12-19T00:00:00Z', message: 'Analysis queued.' })
    if (p.startsWith('/api/v1/ui/analysis/')) return ok(fx.workspace)
    if (/^\/api\/v1\/analyze\/[^/]+\/findings\/[^/]+\/evidence$/.test(p)) return ok(fx.findingEvidence)
    if (/^\/api\/v1\/analyze\/[^/]+\/attribution$/.test(p)) return ok(fx.attribution)
    if (/^\/api\/v1\/analyze\/[^/]+$/.test(p)) return ok({ analysis_id: ANALYSIS, status: 'completed', error: null, ml_error: null })
    if (p.startsWith('/api/v1/security-intelligence/attck/coverage/export')) return ok(fx.coverageExport)
    if (p.startsWith('/api/v1/security-intelligence/attck/coverage')) return ok(fx.coverage)
    if (p.startsWith('/api/v1/threat-intel/pivot')) return ok(fx.pivot)
    if (p.startsWith('/api/v1/threat-intel/graph')) return ok(fx.graph)
    if (p.startsWith('/api/v1/attribution/families')) return ok(fx.families)
    if (p.startsWith('/api/v1/attribution/campaigns')) return ok(fx.campaigns)
    if (p.startsWith('/api/v1/similarity/')) return ok(fx.similar)
    if (p.startsWith('/api/v1/rescan/')) return ok({ items: [], limit: 10, offset: 0, total: 0 })
    if (p.startsWith('/api/v1/analyses/')) return ok(fx.rescanHistory)
    if (p.startsWith('/api/v1/models/')) return ok({})
    return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ detail: `no fixture for ${p}` }) })
  })
}

const APP_ROUTES: Array<[string, string]> = [
  ['01-dashboard', '/dashboard'],
  ['02-upload', '/dashboard/upload'],
  ['03-analyses', '/dashboard/analyses'],
  ['05-models', '/dashboard/models'],
  ['06-about', '/dashboard/about'],
  ['07-threat-intel', '/dashboard/threat-intel'],
  ['08-attack-coverage', '/dashboard/attack-coverage'],
  ['09-attribution', '/dashboard/attribution'],
  ['10-analysis', `/dashboard/analysis/${ANALYSIS}`],
  ['11-model-explanation', `/dashboard/analysis/${ANALYSIS}/model-explanation`],
  ['12-finding-evidence', `/dashboard/analysis/${ANALYSIS}/findings/f_01`],
]

const ANON_ROUTES: Array<[string, string]> = [
  ['20-login', '/login'],
  ['21-signup', '/signup'],
  ['22-not-found', '/nope'],
]

const ALL_VIEWPORTS = [
  { w: 1366, h: 768 },
  { w: 1440, h: 900 },
]
const ONLY = process.env.REVIEW_VP
const VIEWPORTS = ONLY ? ALL_VIEWPORTS.filter((vp) => `${vp.w}x${vp.h}` === ONLY) : ALL_VIEWPORTS
const ROUTES_ONLY = process.env.REVIEW_ROUTES?.split(',').filter(Boolean)

const metrics: Array<Record<string, unknown>> = []

test('capture every route', async ({ browser }) => {
  for (const signedIn of [true, false]) {
    const routes = (signedIn ? APP_ROUTES : ANON_ROUTES).filter(
      ([name]) => !ROUTES_ONLY || ROUTES_ONLY.some((want) => name.includes(want)),
    )
    for (const theme of ['dark', 'light'] as const) {
      for (const vp of VIEWPORTS) {
        const context = await browser.newContext({ viewport: { width: vp.w, height: vp.h }, reducedMotion: 'reduce' })
        await context.addInitScript((t) => {
          try {
            localStorage.setItem('malguard-theme', t)
          } catch {
            /* ignore */
          }
        }, theme)
        const page = await context.newPage()
        const errors: string[] = []
        page.on('console', (m) => {
          if (m.type() !== 'error') return
          const text = m.text()
          if (text.includes('/api/v1/auth/me')) return
          errors.push(text)
        })
        page.on('pageerror', (e) => errors.push(e.message))
        await mockApi(page, signedIn)

        for (const [name, path] of routes) {
          await page.goto(path, { waitUntil: 'domcontentloaded' })
          await page.waitForTimeout(1200)
          const info = await page.evaluate(`(() => {
            const h1 = document.querySelector('h1')
            return {
              h1: h1 ? h1.textContent.trim() : null,
              docHeight: document.documentElement.scrollHeight,
              overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
              text: document.body.innerText.length,
            }
          })()`)
          const base = `${name}-${vp.w}x${vp.h}-${theme}`
          await page.screenshot({ path: resolve(OUT, `${base}.png`), fullPage: true })
          if (vp.w === 1366 && theme === 'dark') {
            await page.screenshot({ path: resolve(OUT, `${name}-fold.png`), fullPage: false })
          }
          metrics.push({ shot: base, path, theme, vp: `${vp.w}x${vp.h}`, ...(info as object) })
        }
        metrics.push({ errors: { signedIn, theme, vp: `${vp.w}x${vp.h}`, list: errors } })
        await context.close()
      }
    }
  }
  writeFileSync(resolve(OUT, 'metrics.json'), JSON.stringify(metrics, null, 2))
})
