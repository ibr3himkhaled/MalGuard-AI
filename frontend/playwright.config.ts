import { defineConfig, devices } from '@playwright/test'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const dataDir = join(tmpdir(), 'malguard-react-e2e')
const port = 8813

export default defineConfig({
  testDir: './e2e',
  timeout: 60_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [['list'], ['json', { outputFile: '../docs/frontend/REACT_E2E_RESULT.json' }]],
  outputDir: '../.playwright-output',
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    channel: 'chrome',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    ...devices['Desktop Chrome'],
  },
  webServer: {
    command: '..\\.venv\\Scripts\\python.exe ..\\scripts\\serve_react_test.py',
    cwd: '.',
    url: `http://127.0.0.1:${port}/api/v1/health/live`,
    reuseExistingServer: false,
    timeout: 300_000,
    env: {
      MALGUARD_DATA_DIR: dataDir,
      MALGUARD_TEST_PORT: String(port),
    },
  },
})
