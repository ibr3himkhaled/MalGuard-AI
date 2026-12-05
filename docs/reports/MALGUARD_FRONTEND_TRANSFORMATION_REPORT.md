# MalGuard Frontend Transformation Report

Date: 2026-11-21
Status: implementation complete; verification evidence in `MALGUARD_FRONTEND_TEST_REPORT.md`.

## Objective and outcome

Replace the previous Jinja/Tailwind frontend with a premium, data-dense React console while preserving every analysis engine, model, dataset, threshold, route behaviour and security control. The new console is served by the same FastAPI application from same-origin assets. The old templates remain registered and can be restored with `MALGUARD_FRONTEND_LEGACY=1`.

No commits, staging, resets, reverts, cleans or destructive Git operations were performed. No dataset, model, weight or report file was deleted or regenerated.

## What changed

### New frontend
- Pinned React 19 + TypeScript + Vite 8 + Tailwind 4 project under `frontend/`, with a generated lockfile and no CDN dependencies.
- shadcn 4 / Base UI primitives, customized to the SOC palette; one router, one query cache, one chart library.
- Dark/light design tokens, self-hosted IBM Plex Sans and Mono (Latin subsets), compact tables, sticky headers, scoped elevation, no glow or glass effects.
- Persistent collapsible sidebar, breadcrumbs, theme toggle, account menu with real sign-out, responsive mobile navigation.
- Nine pages: Overview, Upload, Models, Analysis Detail, Reports, History, About, Login, Signup. All data comes from the running backend.

### Backend adapter (no behaviour change)
- `malguard/api/routes/ui.py`: three read-only projections that reuse `build_capabilities()`, `analysis_store`, `build_analysis_response()`, history helpers and `metric_display`.
- `malguard/security/access_control.py`: rules for the three projections and `/assets`; no existing rule relaxed.
- `malguard/api/server.py`: mounts the built SPA before the Jinja router when `frontend/dist/index.html` exists.
- `malguard/frontend/spa.py`: New module implementing this registration and its legacy flag.

### Design source
`docs/design/MALGUARD_VISUAL_IDENTITY.md` is the approved design artifact. It records measured WCAG contrast ratios for every adopted text/surface pair and the list of rejected aesthetics.

## Truthfulness decisions

- Model cards show exactly three families — Random Forest, XGBoost and LightGBM — with route counts taken from the capability registry. Logistic Regression appears only in "other algorithms"/route detail as a report-only selected candidate.
- Candidate identity is `name@version`, never list position or display label.
- Upload separates static-analysis support from ML availability, per-format enforcement mode and server notes. ML scoring is claimed only for `ml_state === 'selected'`.
- Analysis Detail renders evidence sections only when the backend recorded them; absent integrations show explicit "not recorded", explanation state distinguishes local/global/unavailable, and missing values show `—`.
- Dashboard scope notes say which population is counted; confidence shows its sample size; trend counts are bounded by the API's page limit rather than presented as a complete population.
- About renders `DisplayMetric` value, evidence class, scope and note together, or `—` with "not recorded" when unprovenanced.
- Reports/History filter, paginate and count on the server. No sort control exists because the backend has none.

## Security decisions

CSP was audited and left unchanged — no `unsafe-inline`, no `unsafe-eval`, no new origins. ECharts inline geometry is neutralized with scoped CSS instead. All requests use `credentials: 'same-origin'`; state-changing requests attach the CSRF cookie via `X-CSRF-Token`, bootstrapping it first when missing. No secrets or API keys are compiled into the bundle. No user-controlled HTML is rendered. Authorization stays server-side, including per-analysis ownership checks reused by the new projection.

## Files modified (new work only)

- Added: `frontend/` project (source, tests, config, lockfile, built `dist/`).
- Added: `malguard/api/routes/ui.py`, `malguard/frontend/{__init__,spa}.py`.
- Modified: `malguard/api/server.py`, `malguard/security/access_control.py`.
- Added: `tests/integration/test_frontend_ui_api.py`, `scripts/serve_react_test.py`.
- Added: `docs/design/MALGUARD_VISUAL_IDENTITY.md` and the three new frontend reports.

Existing Jinja templates, static JS, Python engines, model registry data, datasets and weights were not changed by this transformation.
