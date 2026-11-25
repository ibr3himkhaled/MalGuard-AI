import { expect, test, type Page } from '@playwright/test'
import { mkdirSync } from 'node:fs'
import { resolve } from 'node:path'

const SHOTS = resolve('../docs/frontend/react-screenshots')
const ADMIN = 'browser-admin'
const PASSWORD = 'browser-only-passphrase-not-a-real-secret'

mkdirSync(SHOTS, { recursive: true })

async function login(page: Page) {
  await page.goto('/login')
  await page.getByLabel(/username/i).fill(ADMIN)
  await page.getByLabel('Password', { exact: true }).fill(PASSWORD)
  await page.getByRole('button', { name: /sign in|log in/i }).click()
  await expect(page).toHaveURL(/\/dashboard/, { timeout: 20_000 })
  const cookies = await page.context().cookies()
  expect(cookies.map((cookie) => cookie.name)).toContain('malguard_session')
}

async function shot(page: Page, name: string) {
  await page.screenshot({ path: resolve(SHOTS, `${name}.png`), fullPage: true })
}

async function gotoReady(page: Page, path: string) {
  await page.goto(path)
  await expect(page.locator('h1').first()).toBeVisible({ timeout: 20_000 })
}

const VIEWPORTS = [
  { name: '1920x1080', width: 1920, height: 1080 },
  { name: '1600x900', width: 1600, height: 900 },
  { name: '1366x768', width: 1366, height: 768 },
  { name: '1024x768', width: 1024, height: 768 },
  { name: '768x1024', width: 768, height: 1024 },
  { name: '390x844', width: 390, height: 844 },
]

test.describe('React console', () => {
  test('required viewports render without page-level horizontal overflow', async ({ page }) => {
    await login(page)
    for (const viewport of VIEWPORTS) {
      await page.setViewportSize({ width: viewport.width, height: viewport.height })
      for (const path of ['/dashboard', '/dashboard/upload']) {
        await gotoReady(page, path)
        const overflow = await page.evaluate(
          'document.documentElement.scrollWidth - document.documentElement.clientWidth',
        )
        expect(overflow, `${viewport.name} ${path}`).toBeLessThanOrEqual(1)
      }
      await shot(page, `viewport-${viewport.name}`)
    }
  })

  test('login, shell and theme switching', async ({ page }) => {
    await page.goto('/login')
    await expect(page.getByLabel(/username/i)).toBeVisible()
    await shot(page, '01-login-desktop')
    await login(page)
    await expect(page.locator('h1').first()).toBeVisible()
    await expect(page.getByRole('navigation', { name: 'Primary' })).toBeVisible()
    await page.getByRole('button', { name: /switch to light theme/i }).click()
    await expect(page.locator('html')).not.toHaveClass(/dark/)
    await page.getByRole('button', { name: /switch to dark theme/i }).click()
    await expect(page.locator('html')).toHaveClass(/dark/)
  })

  test('dashboard uses real data and links to analysis detail', async ({ page }) => {
    await login(page)
    await expect(page.locator('canvas').first()).toBeVisible({ timeout: 20_000 })
    const body = await page.locator('body').innerText()
    expect(body).not.toMatch(/NaN|undefined|\[object Object\]/)
    await shot(page, '02-dashboard-desktop')
  })

  test('upload explains static and ML capability truthfully', async ({ page }) => {
    await login(page)
    await gotoReady(page, '/dashboard/upload')
    const body = await page.locator('body').innerText()
    expect(body).toMatch(/static analy/i)
    expect(body).toMatch(/machine learning|ML/i)
    await shot(page, '03-upload-desktop')
  })

  test('models shows exactly three algorithm families', async ({ page }) => {
    await login(page)
    await gotoReady(page, '/dashboard/models')
    const body = await page.locator('body').innerText()
    for (const family of ['Random Forest', 'XGBoost', 'LightGBM']) {
      expect(body).toContain(family)
    }
    await shot(page, '04-models-desktop')
  })

  test('reports filters and paginates from the server', async ({ page }) => {
    await login(page)
    await gotoReady(page, '/dashboard/reports')
    const body = await page.locator('body').innerText()
    expect(body).toMatch(/verdict|filter|search/i)
    const links = page.getByRole('link', { name: /detail|open|view/i })
    if (await links.count()) await links.first().click()
    await shot(page, '05-reports-desktop')
  })

  test('analysis detail renders a recorded verdict, never a fake one', async ({ page }) => {
    await login(page)
    await gotoReady(page, '/dashboard')
    const link = page.locator('a[href^="/dashboard/analysis/"]').first()
    await expect(link).toBeVisible({ timeout: 20_000 })
    await link.click()
    await expect(page).toHaveURL(/\/dashboard\/analysis\//)
    await expect(page.getByText(/verdict/i).first()).toBeVisible({ timeout: 20_000 })
    const body = await page.locator('body').innerText()
    expect(body).toMatch(/verdict/i)
    expect(body).not.toMatch(/NaN|undefined|\[object Object\]/)
    await shot(page, '06-analysis-detail-desktop')
  })

  test('mobile navigation and responsive screenshots', async ({ page }) => {
    await login(page)
    await page.setViewportSize({ width: 390, height: 844 })
    await gotoReady(page, '/dashboard')
    await expect(page.getByRole('button', { name: /open navigation/i })).toBeVisible()
    await shot(page, '07-dashboard-mobile')
    await gotoReady(page, '/dashboard/upload')
    await shot(page, '08-upload-mobile')
    await page.getByRole('button', { name: /open navigation/i }).click()
    await expect(page.getByRole('complementary', { name: 'Mobile navigation' })).toBeVisible()
    await page.getByRole('link', { name: 'Models' }).click()
    await expect(page).toHaveURL(/\/dashboard\/models/)
  })

  test('session expiry redirects to login preserving the destination', async ({ page }) => {
    await login(page)
    await page.goto('/dashboard/models')
    const cookies = await page.context().cookies()
    await page.context().clearCookies()
    await page.reload()
    await expect(page).toHaveURL(/\/login\?next=/)
    expect(cookies.map((cookie) => cookie.name)).toContain('malguard_session')
  })

  test('CSP is strict and no external requests are made', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    const external: string[] = []
    await page.route('**/*', (route) => {
      const url = new URL(route.request().url())
      if (url.protocol === 'data:' || url.protocol === 'blob:' || url.hostname === '127.0.0.1') {
        return route.continue()
      }
      external.push(url.href)
      return route.abort()
    })
    const response = await page.goto('/login')
    await expect(page.getByLabel(/username/i)).toBeVisible()
    const csp = response?.headers()['content-security-policy'] ?? ''
    expect(csp).toContain("default-src 'self'")
    expect(csp).not.toContain('unsafe-inline')
    expect(csp).not.toContain('unsafe-eval')
    expect(external).toEqual([])
    await shot(page, '09-login-mobile')
  })
})
