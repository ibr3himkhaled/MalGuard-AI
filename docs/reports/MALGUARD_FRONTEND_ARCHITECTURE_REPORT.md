# MalGuard Frontend Architecture Report

Date: 2026-11-21
Scope: React console transformation of the existing MalGuard FastAPI application.

## 1. Skills discovered and used

Mandatory Superpowers process skills were invoked before any code was written: `brainstorming`, `ui-ux-pro-max`, `dispatching-parallel-agents`, `subagent-driven-development`, `writing-plans`, `planning-with-files`, `test-driven-development`, `verification-before-completion`, and `audit-context-building`. `ponytail` was active for the whole session at level `full` to keep the change minimal. `use-superpowers` guidance was already injected into the session.

`ui-ux-pro-max` searches supplied the `data-dense-dashboard` style reference, the B2B navy/steel palette, the IBM Plex Sans + IBM Plex Mono pairing, dense-table UX guidance and ECharts chart guidance. Its output is recorded in `docs/design/MALGUARD_VISUAL_IDENTITY.md`.

Five independent implementation subagents were dispatched on `opencode/nemotron-3.5-super-vl-free`; three hit the provider's free-usage limit after writing their files, and the two missing pages were completed with the specified fallback `nvidia/nvidia/nemotron-3.5-super-vl-120b-a12b`. No two agents owned the same file.

## 2. Verified stack

Versions were checked against the npm registry and pinned in `frontend/package.json` with a generated `frontend/package-lock.json`.

| Package | Version | Note |
|---|---|---|
| React / React DOM | 19.3.1 | |
| TypeScript | 6.0.3 | TS 7.0.2 rejected: `typescript-eslint@8.73.0` peer requires `<6.1.0` |
| Vite / plugin-react | 8.3.8 / 6.3.0 | Node `^20.19 \|\| >=22.12`; local Node v26.5.0 |
| Tailwind CSS / Vite plugin | 4.3.5 | |
| shadcn CLI / Base UI | 4.23.0 / 1.9.0 | Base UI chosen over Radix by shadcn's current Vite path |
| React Router | 7.18.6 | single router |
| TanStack Query / Table | 5.108.2 / 9.3.1 | |
| ECharts | 6.1.0 | single chart library, canvas renderer |
| Lucide React | 1.77.0 | |
| React Hook Form / Zod / resolvers | 7.92.0 / 4.6.7 / 7.0.8 | auth forms |
| Vitest / RTL / jest-dom / jsdom | 5.1.1 / 16.3.3 / 8.0.0 / 31.0.1 | |
| Playwright | 1.65.1 | real Chrome via `channel: 'chrome'` |
| ESLint / typescript-eslint / hooks | 10.15.0 / 8.73.0 / 7.1.1 | |
| Fontsource IBM Plex Sans / Mono | 5.3.0 | Latin subsets only, self-hosted |

The initial scaffold installed shadcn's Nova preset, which brought Geist, the `cn` package, `tw-animate-css` and the shadcn runtime dependency. Those were removed; the project uses one `cn` implementation in `frontend/src/lib/utils.ts` and the approved IBM Plex fonts.

## 3. Layout

```
frontend/
  package.json, package-lock.json, tsconfig*.json, vite.config.ts,
  vitest.config.ts, playwright.config.ts, eslint.config.js, index.html
  e2e/console.spec.ts
  src/
    main.tsx, App.tsx, index.css, vite-env.d.ts
    lib/{api,auth,theme,types,utils}.ts(x)
    components/common.tsx, components/charts/{EChart,DashboardCharts}.tsx
    components/shell/AppShell.tsx
    components/analysis/{IdentityPanel,VerdictRiskPanel,MlStatusPanel,
      ExplanationPanel,NotRecorded}.tsx
    components/ui/*        # shadcn/Base UI primitives, locally customized
    pages/{Dashboard,Upload,Models,AnalysisDetail,Reports,History,About,
      Login,Signup}.tsx
  dist/                    # production build, same-origin assets
```

`malguard/frontend/spa.py` mounts `frontend/dist/assets` at `/assets` and registers the nine console paths. `malguard/api/server.py` registers these routes before the Jinja router; `MALGUARD_FRONTEND_LEGACY=1` skips them entirely, leaving the original templates as the rollback path. No Jinja template, static JS file, model, dataset, threshold or analysis engine was deleted or modified.

## 4. Backend integration

Three read-only JSON projections were added in `malguard/api/routes/ui.py`. They are presentation-only adapters over existing production functions:

- `GET /api/v1/ui/bootstrap` — `build_capabilities()`, `signup_state()`, `ModelRegistry`, `metric_display`, runtime versions. Public because it contains no user data.
- `GET /api/v1/ui/dashboard` — `_visible_history(request)`, `analysis_store.history_counts/history_page`, scoped by the caller's principal. Admin and analyst see different populations exactly as on the Jinja dashboard.
- `GET /api/v1/ui/analysis/{analysis_id}` — `analysis_store.get`, `authorize_analysis`, `build_analysis_response`, `_render_safe_response`, `_explanation_state`, `capability_view`, returning stored evidence only.

Everything else uses the existing API: `/api/v1/auth/*`, `/api/v1/analyze/*`, and `/api/v1/reports/*`. New access-control rules were added for the three projection paths and for `/assets`; no existing rule was loosened. No endpoint was added that can mutate analysis state.

Candidate identity remains `name@version`; the three family counts come from `build_capabilities()["algorithms"]`. Logistic Regression is shown only as a report-only selection under "other algorithms"/route detail. `DisplayMetric` objects are rendered with their scope and evidence class, with `—` and an explicit "not recorded" when the value is null.

## 5. Design system and components

`docs/design/MALGUARD_VISUAL_IDENTITY.md` defines colour, contrast-measured text pairs, typography, spacing, grid, radius, elevation, motion and rejected patterns. Both dark (default) and light themes are implemented as CSS variables; the user's choice is persisted in `localStorage`.

Shared pieces: `PageHeader`, `Panel`, `StatusBadge`, `CopyButton`, `DefinitionList`, `EmptyState`, `ErrorState`, `LoadingBlock`, the shell with collapsible sidebar/breadcrumb/user menu, and a thin ECharts wrapper. Pages are lazy-loaded; chart code is isolated in its own chunk.

## 6. Security

- CSP is unchanged: `default-src 'self'`, nonce-based `script-src`/`style-src`, `font-src 'self'`, `connect-src 'self'`, no `unsafe-inline`, no `unsafe-eval`.
- No external assets, no CDN, no `dangerouslySetInnerHTML`, no inline style attributes in application code.
- ECharts writes inline geometry; a scoped stylesheet rule in `src/index.css` supplies the same geometry so the policy does not need to be weakened. Chart tooltips use ECharts' canvas `richText` renderer.
- The typed client sends `X-CSRF-Token` from the readable `malguard_csrf` cookie on every state-changing request and bootstraps the cookie through `/api/v1/auth/csrf` when absent. Credentials stay `same-origin`; there is no bearer token or client-side authorisation decision.
- The `next` redirect on login/signup accepts only paths starting with `/` and not `//`.
- Uploads go through the existing multipart endpoints with server-side validation; the client size check is advisory only.

## 7. Accessibility and responsiveness

Skip link, `aria-current` on active navigation, labelled icon buttons, `role="alert"` errors, `role="status"`/`aria-live` upload progress, focus-visible outlines, keyboard-operable dropzone, and `prefers-reduced-motion` handling. Tables scroll inside their panels rather than causing page-level horizontal overflow. Verified viewports are recorded in `MALGUARD_FRONTEND_TEST_REPORT.md`.

## 8. Known limitations

- The backend history API has no sort parameter, so Reports/History deliberately provide no sort control rather than a decorative one.
- ECharts is a 552 kB lazy-loaded chunk (187 kB gzip) used only by the Dashboard; it is not present on other routes.
- The two fallback-model page implementations were reviewed and type-checked, but their visual output was verified only through the browser screenshots listed in the test report.
- The legacy Jinja frontend remains present by design until the new console is accepted; it is not deleted in this change.
