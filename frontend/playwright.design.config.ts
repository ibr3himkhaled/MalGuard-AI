import { defineConfig, devices } from '@playwright/test'

/** Design verification runs against an already-running disposable dev server. */
export default defineConfig({
  testDir: './e2e',
  testMatch: 'design-verification.spec.ts',
  timeout: 120_000,
  expect: { timeout: 20_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [['list']],
  use: {
    baseURL: 'http://127.0.0.1:8000',
    channel: 'chrome',
    ...devices['Desktop Chrome'],
  },
})
