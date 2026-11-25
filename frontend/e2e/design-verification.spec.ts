import { expect, test, type Page } from '@playwright/test'
import { mkdirSync } from 'node:fs'
import { resolve } from 'node:path'

const SHOTS = resolve('../docs/design/screenshots')
const ADMIN = 'browser-admin'
const PASSWORD = 'browser-only-passphrase-not-a-real-secret'

mkdirSync(SHOTS, { recursive: true })

type Viewport = { width: number; height: number }
const V = {
  fhd: { width: 1920, height: 1080 },
  hd: { width: 1600, height: 900 },
  laptop: { width: 1366, height: 768 },
  small: { width: 1024, height: 768 },
  tablet: { width: 768, height: 1024 },
  mobile: { width: 390, height: 844 },
} satisfies Record<string, Viewport>

async function login(page: Page) {
  await page.goto('/login')
  await page.getByLabel(/username/i).fill(ADMIN)
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD)
  await page.getByRole('button', { name: /sign in/i }).click()
  await expect(page).toHaveURL(/\/dashboard/, { timeout: 20_000 })
}

type Snapshot = {
  bg: string
  bodyFont: string
  monoFont: string
  panelBg: string | null
  panelRadius: string | null
  accent: string | null
  overflow: number
  textIssues: boolean
}

async function snapshot(page: Page): Promise<Snapshot> {
  return page.evaluate(`(() => {
    const body = getComputedStyle(document.body)
    const root = getComputedStyle(document.documentElement)
    const panel = document.querySelector('.mg-panel')
    const mono = document.querySelector('.mg-mono, .mg-num, .mg-eyebrow')
    const bodyText = document.body.innerText
    return {
      bg: body.backgroundColor,
      bodyFont: body.fontFamily,
      monoFont: mono ? getComputedStyle(mono).fontFamily : '',
      panelBg: panel ? getComputedStyle(panel).backgroundColor : null,
      panelRadius: panel ? getComputedStyle(panel).borderRadius : null,
      accent: root.getPropertyValue('--accent').trim() || null,
      overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      textIssues: /NaN|undefined|\\[object Object\\]/.test(bodyText),
    }
  })()`) as Promise<Snapshot>
}

const shots: Array<{ name: string; path: string; viewport: Viewport }> = [
  { name: '01-login-desktop', path: '/login', viewport: V.fhd },
  { name: '02-dashboard-1920', path: '/dashboard', viewport: V.fhd },
  { name: '03-dashboard-1600', path: '/dashboard', viewport: V.hd },
  { name: '04-dashboard-1366', path: '/dashboard', viewport: V.laptop },
  { name: '05-upload-1920', path: '/dashboard/upload', viewport: V.fhd },
  { name: '06-analysis-detail-1920', path: '/analysis-placeholder', viewport: V.fhd },
  { name: '07-models-1600', path: '/dashboard/models', viewport: V.hd },
  { name: '08-reports-1366', path: '/dashboard/reports', viewport: V.laptop },
  { name: '09-about-1024', path: '/dashboard/about', viewport: V.small },
  { name: '10-history-768', path: '/dashboard/history', viewport: V.tablet },
  { name: '11-dashboard-mobile', path: '/dashboard', viewport: V.mobile },
  { name: '12-upload-mobile', path: '/dashboard/upload', viewport: V.mobile },
  { name: '13-analysis-detail-mobile', path: '/analysis-placeholder', viewport: V.mobile },
  { name: '14-login-mobile', path: '/login', viewport: V.mobile },
]

test.describe('Visual identity verification', () => {
  test('all pages render the new identity at every required viewport', async ({ page }) => {
    const errors: string[] = []
    const failed: string[] = []
    page.on('console', (message) => {
      if (message.type() !== 'error') return
      const text = `${message.text()} @ ${message.location().url}`
      // Anonymous auth probe on the login screen is expected, not a console fault.
      if (text.includes('/api/v1/auth/me')) return
      errors.push(text)
    })
    page.on('pageerror', (error) => errors.push(error.message))
    page.on('requestfailed', (request) => {
      const reason = request.failure()?.errorText ?? ''
      if (reason === 'net::ERR_ABORTED') return // navigation superseded a pending fetch
      failed.push(`${request.url()} :: ${reason}`)
    })

    await login(page)
    // Resolve a real analysis id from the ledger for the detail screenshots.
    await page.goto('/dashboard')
    await expect(page.locator('a[href^="/dashboard/analysis/"]').first()).toBeVisible({ timeout: 20_000 })
    const detailPath = await page.locator('a[href^="/dashboard/analysis/"]').first().getAttribute('href')

    for (const shot of shots) {
      await page.setViewportSize(shot.viewport)
      const path = shot.path === '/analysis-placeholder' ? detailPath ?? '/dashboard' : shot.path
      await page.goto(path)
      await expect(page.locator('h1').first()).toBeVisible({ timeout: 20_000 })
      await page.waitForTimeout(350) // allow entrance animations to settle

      const metrics = await snapshot(page)
      expect(metrics.overflow, `${shot.name} horizontal overflow`).toBeLessThanOrEqual(1)
      expect(metrics.textIssues, `${shot.name} placeholder text`).toBe(false)

      if (shot.name.includes('login')) {
        expect(metrics.bg, `${shot.name} canvas`).toBeTruthy()
        // The seeded DB has an admin, so sign-up is closed — but the entry point must still exist.
        const signupLink = page.locator('a[href="/signup"]')
        await expect(signupLink, `${shot.name} sign-up link`).toBeVisible()
        await expect(signupLink, `${shot.name} must not promise account creation`).not.toContainText('Create one')
      } else {
        expect(metrics.bodyFont, `${shot.name} font`).toContain('Inter Variable')
        expect(metrics.monoFont, `${shot.name} mono`).toContain('JetBrains Mono Variable')
        expect(metrics.panelBg, `${shot.name} panel`).toBeTruthy()
        expect(metrics.panelRadius, `${shot.name} geometry`).toMatch(/^[0-4]px$/)
        expect(metrics.accent, `${shot.name} accent`).toBe('#7ba7ff')
      }

      await page.screenshot({ path: resolve(SHOTS, `${shot.name}.png`), fullPage: true })
    }

    expect(errors, 'console errors').toEqual([])
    expect(failed, 'failed requests').toEqual([])
  })

  test('light theme and reduced motion are respected', async ({ browser }) => {
    const context = await browser.newContext({
      viewport: V.fhd,
      reducedMotion: 'reduce',
      colorScheme: 'light',
    })
    const page = await context.newPage()
    await login(page)
    await page.goto('/dashboard')
    await expect(page.locator('h1').first()).toBeVisible({ timeout: 20_000 })

    const reduced = await page.evaluate("matchMedia('(prefers-reduced-motion: reduce)').matches")
    expect(reduced).toBe(true)

    await page.getByRole('button', { name: /switch to light theme/i }).click()
    await expect(page.locator('html')).not.toHaveClass(/dark/)

    const metrics = await snapshot(page)
    expect(metrics.bg).toBe('rgb(243, 245, 249)')
    expect(metrics.accent).toBe('#245bd8')
    await page.screenshot({ path: resolve(SHOTS, '15-dashboard-light-reduced-motion.png'), fullPage: true })

    await context.close()
  })
})
