# MalGuard — Complete Visual Redesign Report

**Date:** 2026-11-21
**Scope:** Frontend-only React SPA redesign. No backend analysis, model, dataset, threshold or security-service behaviour changed.
**Outcome:** Complete visual identity replacement, Motion-based interaction system, verified in a real browser at all six required viewports.

---

## 1. What changed

The rejected navy/cyan dashboard was replaced with a new **"Intelligence Workstation"** identity. This was not a palette swap: the shell, page composition, typography, component geometry and motion behaviour were all rebuilt.

### Foundations
- `frontend/src/index.css` — replaced with a graphite/ion design system. Ink (`#0b0e14`) and paper (`#f3f5f9`) themes are distinct, not inversions. Compatibility aliases keep untouched Tailwind tokens working.
- Self-hosted `@fontsource-variable/inter@5.3.0` + `@fontsource-variable/jetbrains-mono@5.3.0`. Zero CDN requests.
- Strict CSP preserved (`default-src 'self'`, nonce-bound scripts/styles, no `unsafe-inline`/`unsafe-eval`). Added a self-contained `data:` SVG favicon to eliminate the `/favicon.ico` 404 without a new route.

### Motion
- `motion@14.14.0` pinned, imported only from `motion/react`.
- `src/animations/` — central `MOTION` timings (160–320ms), variants, page transitions, `MotionProvider` with `MotionConfig reducedMotion="user"`.
- `src/components/motion/Primitives.tsx` — `Stagger`, `Reveal`, `PanelReveal`, animated accessible `Disclosure`.
- Transform/opacity/height only; no GSAP. CSS `prefers-reduced-motion` block and chart animation preference mirror the provider.

### Shell & shared surfaces
- `AppShell.tsx` — animated rail nav (216px ↔ 56px), command/status strip driven by real bootstrap values, breadcrumb, theme toggle, account menu, mobile drawer, `AnimatePresence` page transitions.
- `AuthFrame.tsx` — new two-column editorial sign-in/sign-up frame with a technical brand plate.
- `common.tsx`, `ui/button.tsx` — rebuilt on `mg-*` primitives so all pages inherit the identity.

### Pages
Dashboard, Analysis Detail, Upload, Models, Reports/History, About, Login and Signup all use the new system. Dashboard and Analysis Detail set the quality bar: asymmetric instrument cluster with real backend stats; verdict hero, confidence gauge, fingerprint block and collapsible evidence workspace.

---

## 2. Refinement cycle (inspection → fix → re-verify)

Real browser screenshots and computed-style probes were inspected. Three concrete defects were found and fixed:

1. **Missing validation metrics rendered as `undefined`.** Models showed `undefined · undefined` because the backend omits absent metric keys and the old filter only excluded `null`. Fixed at the root in `Models.tsx` (`metricOrDash` / `routeMetrics` now filter non-finite values to `—`).
2. **Console 404 for `/favicon.ico`.** Replaced with an inline self-hosted SVG favicon in `index.html`.
3. **Dashboard rendered 100 ledger rows while labelling them "10 most recent."** The backend `/api/v1/ui/dashboard` returns up to 100 (`_visible_history` default `page_size=100`) but `recent_scope` promises 10. Backend was deliberately left untouched; the frontend ledger is now bounded to the 10 it advertises, with "Full history →" for the remainder. Full-page dashboard height fell from **6001px → 2041px**.

After the fixes: rebuild, `typecheck`, `lint`, design verification and the full E2E suite were re-run and passed.

---

## 3. Verification evidence

### Frontend
| Check | Command | Result |
|---|---|---|
| TypeScript | `npm run typecheck` | pass |
| ESLint | `npm run lint` | pass |
| Unit/component | `npm test` | 2 files, 7 tests passed |
| Production build | `npm run build` | ✓ built; hashed assets + 2 self-hosted woff2 fonts |
| E2E workflows | `npx playwright test e2e/console.spec.ts` | 10/10 passed (CSP, auth, flows, all viewports) |
| Design verification | `npx playwright test --config playwright.design.config.ts` | 2/2 passed |

Design verification asserts, per page and viewport: no horizontal overflow, no `NaN`/`undefined`/`[object Object]` text, Inter Variable body font, JetBrains Mono Variable metadata font, flat 0–2px panel geometry, ion accent token, zero page errors, zero non-ignored failed requests. A second test asserts the paper theme (`#f3f5f9` / `#245bd8`) and `prefers-reduced-motion: reduce` are honoured.

### Backend regression (no backend files changed)
- `tests/integration/security` — **287 passed, 1 skipped**, 6 failures.
- The 6 failures (`test_content_integrity.py`, `test_security_headers.py`) assert on server-rendered Jinja HTML; the React SPA now serves an empty root div. Re-run with the documented `MALGUARD_FRONTEND_LEGACY=1` rollback: **50 passed**.
- Frontend/UI + dashboard/history integration set — 65 passed, 33 Jinja-HTML failures. Re-run with legacy rollback: **96 passed**, with only the 2 tests that assert the SPA build is served failing (expected under rollback).

Conclusion: every backend/Jinja assertion passes when the legacy frontend is selected; the failures are SPA-vs-Jinja test-harness mismatches that predate this visual work, not behaviour regressions.

### Visual palette audit
Downsampled screenshot pixels were compared to the rejected and new palettes:
- Dashboard / Analysis Detail / Models contain **zero** rejected hex values (`#0a0f1a`, `#111827`, `#06b6d4`, `#38b6c8`); dominant colours are `#11161f`, `#0b0e14`, `#07090d`.
- Login brand plate retains `#111827` in its radial graphic layer only; primary canvas is `#0b0e14` with the action button `#e9eff8`.

---

## 4. Screenshots

Real Chrome captures in `docs/design/screenshots/`:

| File | Viewport |
|---|---|
| `01-login-desktop.png` | 1920×1080 |
| `02-dashboard-1920.png`, `03-dashboard-1600.png`, `04-dashboard-1366.png` | 1920/1600/1366 |
| `05-upload-1920.png`, `06-analysis-detail-1920.png` | 1920×1080 |
| `07-models-1600.png` | 1600×900 |
| `08-reports-1366.png` | 1366×768 |
| `09-about-1024.png` | 1024×768 |
| `10-history-768.png` | 768×1024 |
| `11-dashboard-mobile.png`, `12-upload-mobile.png`, `13-analysis-detail-mobile.png`, `14-login-mobile.png` | 390×844 |
| `15-dashboard-light-reduced-motion.png` | 1920×1080, paper theme + reduced motion |

Captures used the disposable seeded fixture server (`scripts/serve_react_test.py`, port 8000, temp DB) — never `data/malguard.db`.

---

## 5. Constraints preserved

- FastAPI integration, session/CSRF/auth untouched; client never trusts auth state.
- No fabricated metrics, verdicts, findings or model selections; missing values render `—` / explicit not-recorded states.
- Exactly three model families; Logistic Regression remains a truthful `report_only` detail.
- Reports sorting intentionally absent (backend history API has no sort parameter).
- ECharts lazy chunk stays out of the initial bundle; CSP-safe overrides and `renderMode: 'richText'` retained.
- Jinja UI retained as `MALGUARD_FRONTEND_LEGACY=1` rollback.
- Git: 0 staged files; no commit, stage, reset, revert, stash, clean or discard performed. All 428 pre-existing dirty paths preserved.

---

## 6. Known limitations

- The Models and About pages are long full-page documents (6090px / 3755px) by design; no virtualisation was added.
- The design verification spec ignores the anonymous `/api/v1/auth/me` 401 probe on the login screen and `net::ERR_ABORTED` from superseded navigations; these are expected, not faults.
- The backend `recent_scope` wording ("10 most recent") still disagrees with its own 100-row payload; corrected at the display layer only, in keeping with the frontend-only mandate.
