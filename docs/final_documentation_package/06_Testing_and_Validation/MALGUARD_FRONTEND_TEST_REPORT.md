# MalGuard Frontend Test Report

Date: 2026-11-21
Scope: React console transformation, verification evidence only. No backend analysis behaviour was changed.

## 1. Skills and tooling used

Skills invoked before implementation: `brainstorming`, `ui-ux-pro-max`, `dispatching-parallel-agents`, `subagent-driven-development`, `writing-plans`, `planning-with-files`, `test-driven-development`, `verification-before-completion`, `audit-context-building`. `ponytail` (level `full`) kept the diff minimal; `using-superpowers` guidance was already loaded.

Verified toolchain: Node v26.5.0, npm 11.17.0, React 19.3.1, TypeScript 6.0.3, Vite 8.3.8, Tailwind 4.3.5, Vitest 5.1.1, Playwright 1.65.1 (real Chrome via `channel: 'chrome'`). Full pinned stack in `frontend/package.json` and `MALGUARD_FRONTEND_ARCHITECTURE_REPORT.md`.

## 2. Static verification

All commands were run from `frontend/`:

| Command | Result |
|---|---|
| `npm run typecheck` | pass (0 errors) |
| `npm run lint` | pass (0 errors, 0 warnings) |
| `npm test` | 2 files, **7 passed** (`utils.test.ts`, `api.test.ts`) |
| `npm run build` | pass, 2996 modules, ~9.6 s |

Build output (largest chunks): `echarts` 551.93 kB / 187.14 kB gzip (Dashboard-only lazy chunk), `react` 258.02 kB / 81.88 kB gzip, `schemas` 117.59 kB / 35.95 kB gzip, `index` 88.58 kB / 28.78 kB gzip, CSS 64.82 kB / 11.23 kB gzip. Fonts are Latin-only IBM Plex subsets, self-hosted from `@fontsource`. Vite emits a >500 kB chunk warning for the lazy ECharts chunk; it is not loaded on other routes.

## 3. Backend verification

`python -m pytest tests/integration/security/test_authorization.py tests/integration/security/test_authentication.py tests/integration/security/test_rate_limit_and_config.py tests/integration/test_frontend_ui_api.py -q`

**201 passed in 67.92 s.** This includes the new `test_build_assets_are_publicly_served` regression test.

A full-repository `pytest tests -q` was attempted earlier and timed out at ~70% after 30 minutes with environment-dependent failures; it is **inconclusive**, not a pass. The focused suites above cover every route and policy touched by this change. Known unrelated backend issues in the full suite include androguard API drift, a worker timeout in `test_win32_model_routing.py`, and model-availability/inconclusive-verdict expectations.

## 4. Real-browser verification

Command: `cd frontend && npx playwright test`
Harness: `frontend/playwright.config.ts`, `frontend/e2e/console.spec.ts`, `scripts/serve_react_test.py`.
Server: disposable SQLite DB and credential stores under `%TEMP%/malguard-react-e2e`, migrations + browser fixture seeding, uvicorn on `127.0.0.1:8813`. Production DB paths are guarded against.

Final result: **10 passed, 0 failed** (`docs/frontend/REACT_E2E_RESULT.json`: `expected: 10, unexpected: 0, skipped: 0, errors: 0`).

| # | Workflow | Result |
|---|---|---|
| 1 | Six required viewports, no page-level horizontal overflow | pass |
| 2 | Login, shell, theme switch dark→light→dark | pass |
| 3 | Dashboard renders real seeded data; canvas chart visible | pass |
| 4 | Upload explains static analysis and ML capability truthfully | pass |
| 5 | Models shows exactly Random Forest, XGBoost, LightGBM | pass |
| 6 | Reports renders filtered/paginated server data | pass |
| 7 | Analysis detail renders a recorded verdict | pass |
| 8 | Mobile navigation drawer and responsive screenshots | pass |
| 9 | Session expiry redirects to `/login?next=` preserving destination | pass |
| 10 | Strict CSP, no external requests | pass |

Bugs found and fixed during browser verification (each reproduced from a Playwright trace or error context):

1. Built assets returned 404 — `/assets` had no prefix rule in `access_control.py`; deny-by-default blocked every hashed JS/CSS file, so React never mounted. Added a public `/assets` prefix rule (same treatment as `/static`) plus a regression test.
2. Login self-redirect — the 401 identity probe dispatched a session-loss event, producing `/login?next=/login`; login then bounced back to itself. The event is now suppressed for `/api/v1/auth/me`, and `Login.tsx` rejects `/login`/`/signup` as `next`.
3. Strict-mode selector collision in the test (`getByLabel(/password/i)` also matched "Show password"); corrected to an exact label.
4. Test-only login throttling from nine sign-ins: `MALGUARD_LOGIN_RATE_LIMIT_PER_MINUTE=1000` in the disposable harness only.
5. Test timing: direct `goto()` reads before lazy React render; added `gotoReady()` waiting for `h1` and an explicit verdict-panel wait.
6. Mobile drawer role assertion corrected from `navigation` to `complementary`.

None of these fixes weakened production security or changed analysis behaviour.

## 5. Responsive coverage

Viewport sweep in test 1: **1920×1080, 1600×900, 1366×768, 1024×768, 768×1024, 390×844**. For each, Overview and Upload are loaded and `document.documentElement.scrollWidth - clientWidth <= 1` is asserted, so tables may scroll inside their panels but the page itself does not overflow horizontally.

## 6. Security verification

- Browser test 10 asserts the live response header contains `default-src 'self'` and contains neither `unsafe-inline` nor `unsafe-eval`; all requests are intercepted and any non-same-origin/non-data URL fails the test. Result: zero external requests.
- CSRF: the client bootstraps `/api/v1/auth/csrf` when the readable cookie is absent and sends `X-CSRF-Token` on every state-changing request. Login/logout were exercised in real Chrome.
- Authorization remains server-side; the new UI projections reuse existing `authorize_analysis`, per-principal history scoping and deny-by-default policy. Unauthorized and expired-session behaviour is covered in tests 1/9 and the 201 backend tests.
- No inline styles, no `dangerouslySetInnerHTML`, no CDN or external assets, no secrets in the bundle. ECharts tooltips use canvas `richText` to stay compatible with the strict CSP.

## 7. Accessibility verification

Covered by implementation and exercised in-browser: skip link, `aria-current` on active nav, labelled icon buttons, `role="alert"` errors, `role="status"`/`aria-live` upload progress, keyboard-operable dropzone, focus-visible outlines and `prefers-reduced-motion`. Automated axe/Lighthouse auditing was **not** run; contrast ratios were measured statically and recorded in `docs/design/MALGUARD_VISUAL_IDENTITY.md`.

## 8. Screenshots

Captured to `docs/frontend/react-screenshots/` (all PNG, verified non-blank by pixel/colour count):

- `01-login-desktop.png`, `09-login-mobile.png`
- `02-dashboard-desktop.png`, `07-dashboard-mobile.png`
- `03-upload-desktop.png`, `08-upload-mobile.png`
- `04-models-desktop.png`, `05-reports-desktop.png`, `06-analysis-detail-desktop.png`
- `viewport-{1920x1080,1600x900,1366x768,1024x768,768x1024,390x844}.png`

Before/after comparison: legacy Jinja screenshots remain in `docs/frontend/screenshots/` (e.g. `upload_completed.png`, `history_filtered.png`, `failed.png`). They were produced by the earlier browser scripts and are retained as the "before" set; the React PNGs are the "after" set.

This agent cannot view PNG pixels directly, so design review is limited to automated dimension/colour sanity checks and the in-browser DOM assertions above; a human visual pass on the PNGs is still advisable.

## 9. Limitations

- The full-repository pytest run is inconclusive (timeout at ~70%), as noted above.
- No axe/Lighthouse automated accessibility score was produced.
- Reports sorting is intentionally absent because the backend history API exposes no sort parameter.
- The ECharts lazy chunk remains >500 kB; acceptable because it loads only on Overview.
- `MALGUARD_FRONTEND_LEGACY=1` still selects the old Jinja frontend; the new frontend has not been switched on as the sole permanent frontend by this change.

## 10. Files touched by verification fixes

- `malguard/security/access_control.py` — public `/assets` prefix rule; removed the stale exact `/assets` POLICY entry.
- `tests/integration/security/test_authorization.py`, `tests/integration/security/test_authentication.py` — stale Jinja/policy assertions retargeted to the bootstrap API and SPA shell.
- `tests/integration/test_frontend_ui_api.py` — asset-serving regression test.
- `frontend/src/lib/api.ts`, `frontend/src/pages/Login.tsx` — login redirect-loop fix.
- `frontend/e2e/console.spec.ts`, `frontend/playwright.config.ts`, `scripts/serve_react_test.py` — browser harness fixes and viewport sweep.

No commits, staging, resets, reverts or destructive Git operations were performed; unrelated uncommitted work remains untouched.
