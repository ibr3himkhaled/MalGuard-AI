# MalGuard Frontend UI/UX Audit & Redesign Report

**Date:** 2026-11-21
**Scope:** All nine production Jinja2 templates under `malguard/dashboard/templates/`, the shared CSS/JS assets, and the backend presentation contract that feeds them.
**Constraint honoured throughout:** no model, dataset, threshold, weight, schema, or Security-Intelligence backend changes; no git commit, staging, reset, revert, discard, or clean; all pre-existing uncommitted work preserved.

---

## 1. Executive summary

The frontend had two classes of defect: it showed things the backend does not support (global "active model", ML for formats with no selected candidate, fabricated confidence `0`, pooled accuracy), and its shared layer was unsafe or inaccessible (inline `onclick`/`style=""`, duplicated auth JavaScript, non-semantic dropzone, unscoped table headers, no text equivalents for charts). A third, structural defect sat behind the Models page: candidate selection by list position (`loop.index0 == 0`) rather than by the authoritative `candidate_id`.

This mission replaced that with one server-rendered source of truth (`presentation.build_capabilities()`), a build-free component stylesheet, a shared macro library, accessible markup, and honest per-route/per-engine states. The Logistic Regression discrepancy was verified rather than papered over: it is genuinely selected and genuinely invoked for `rar`/`tar`/`gzip`, but `report_only`, and is now shown as `other_algorithms` — never as a fourth family card.

Browser verification was available and was run for real (Playwright + headless Chrome). It found a **live login-breaking JavaScript defect** in the extracted auth module, which was fixed and re-verified. Final state: offline browser walkthrough PASS, workflow walkthrough 50/52 (the two failures are backend verdict outcomes, not rendering), frontend-focused suites 187/187, class gate `MISSING: 0`.

---

## 2. Audit findings (with evidence)

### 2.1 CSS token coverage
- Baseline at HEAD: **11 missing class tokens** already present in the working tree, plus **13 more** introduced by an earlier Models rewrite — CI was red before this mission.
- Root cause: `app.css` is compiled Tailwind; `malguard.src.css` and `app.css` must never be hand-edited; Tailwind cannot be rebuilt offline (no `package.json`, no `node_modules`, no npm cache — 24 missing tokens could not be generated).
- Resolution: added build-free `malguard/dashboard/static/css/malguard.components.css` and extended `scripts/check_frontend_classes.py` to validate **both** sheets. Final: **272 tokens referenced, 272 defined, `MISSING: 0`**.

### 2.2 Single source of truth
- `malguard/dashboard/presentation.py::build_capabilities()` composes the existing `ModelRegistry`, `ModelSelectionManager`, compatibility matrix, and capability registry; it invents nothing. It is cached at module level (~140 ms/footer render avoided).
- `UPLOAD_TYPE_GROUPS`, `PLANNED_UPLOADS`, `PLANNED_DOCUMENT_EXTENSIONS`, and `_types_in_order` moved there and are re-exported from `routes.py`; handlers pass `capabilities` to upload, models, about, and the shared footer.
- No new API endpoint; everything is server-rendered.

### 2.3 Positional selection defect
- The old Models template marked a candidate selected with `loop.index0 == 0`. Evidence from review: for `rar`, `tar`, and `gzip`, the actually selected/report-only candidates sit at list positions **2, 2 and 3** — positional selection was provably wrong.
- Now every selection compares `candidate["candidate_id"] == entry["selected_candidate_id"]`, where `candidate_id = "{name}@{version}"`. No selection by display name or position remains.

### 2.4 Broken capability key
- Earlier code read a non-existent `entry.selection` key. The contract is now uniformly `entry["selected_candidate_id"]` plus the candidate object looked up by that id.

### 2.5 Global-model footer claim
- `base.html` used to advertise one global active model. It now renders factual footer data from `footer_stats()`/capabilities; `about.html` leads with the **service version**, not a singular model.

### 2.6 Duplicated auth JavaScript
- `login.html` and `signup.html` each carried a full copy of CSRF handling, error taxonomy, redirects, and signup validation.
- Extracted verbatim to `static/js/auth.js` (`window.MalGuardAuth.init({ mode })`), self-initialising from `data-auth-mode` on `<body>`. **Zero inline JS** on either page; all IDs preserved.
- **Live defect found by browser verification:** the extraction changed `setBusy()` to call `elements.forEach(...)` while callers pass an object `{submit, username, password[, confirm]}`. In real Chrome this threw `elements.forEach is not a function`, so clicking "Sign in" did nothing and login never reached the dashboard. Fixed to `Object.keys(elements).forEach(...)`; re-verified end-to-end (`/login` → `/dashboard`, session cookie set). The 429 message was also restored to the baseline wording.
- Stale tests that pinned inline JS were updated to pin the external module instead; the auto-login call site is still asserted (now in `auth.js`).

### 2.7 Non-semantic dropzone and CSP-unsafe inline handlers
- Dropzone is keyboard-operable with visible focus; `onclick=` and `style=""` are gone from all production templates; remaining inline `<script>`/`<style>` blocks carry `nonce="{{ csp_nonce(request) }}"`; `malguard.components.css` is linked where needed.
- Feature-importance bars use `mg-contrib-*`/`mg-imp-*` nonce'd width rules (verified present in rendered pages by the browser script).

### 2.8 Copy with orphaned context variables
- Templates referenced removed/undefined variables (`closed_title`, `closed_explanation`, old global-model fields). Those references are gone; all rendered fields trace to a producer.

### 2.9 Honesty gaps
- Dashboard: five separately labelled tiles (Files analysed / Malicious / Benign / Inconclusive / Failed), confidence only when `avg_confidence is not None` (with `confidence_sample`), `—`/unavailable otherwise, "Not scored" instead of `0/100`, empty state with zero-length chart payloads. Both charts have `role="img"`, `aria-label`, and a **visible** text table carrying the same figures.
- Upload: static-analysis availability and ML state are separate columns; only `ml_state == "selected"` shows a model; RTF/ODF claims removed; real size limit shown.
- Models: three family cards only (Random Forest / XGBoost / LightGBM); `other_algorithms` discloses LR/archive report-only scoring; no "Activate" control; no pooled metrics.
- Analysis detail: severity via `severity_chip()` with text; all nine `EngineStatus` values map to distinct text labels; no engine section renders unless that engine returned a verdict; successful vs no-ML vs failed states are textually distinct and never show a score that does not exist.
- Reports/about: server-side GET filters and honest empty states; about shows per-route architecture, per-format matrix, MISP state from capabilities, and `—` plus a withheld reason when `accuracy.displayable`/`auc.displayable` is false.

---

## 3. Design-system decisions and deviations

Generated from `ui-ux-pro-max` (Enterprise Gateway + Minimalism & Swiss Style, density 8 / motion 2). Adopted palette: brand blue `#1E40AF`/`#3B82F6`, amber `#D97706`, destructive `#DC2626`, surface `#F8FAFC`/`#FFFFFF`, muted `#475569`. Severity is never colour-only.

Documented deviations from raw skill output:
1. **Glassmorphism/hero pattern rejected** — the product is a dense security console; gradients/glass are disallowed by the brief.
2. **Google-Fonts typography rejected** — offline/FE-14 policy; the project self-hosts Inter, and monospace uses the system stack.
3. **Scroll-reveal animation rejected** — motion dial 2/10 and reduced-motion support.

---

## 4. Skills used (and not used)

Actually inspected and applied: `ui-ux-pro-max`, `brainstorming`, `audit-context-building`, `planning-with-files`, `dispatching-parallel-agents`, `test-driven-development`, `verification-before-completion`, `writing-plans`, `ponytail`.

**Not installed** (and therefore not used): `frontend-design`, `design-system` (as a skill), accessibility-specific skills, and dedicated HTML/CSS/JS skills. Substitutes: `ui-ux-pro-max` stack/domain searches (`html-tailwind`, `ux`) for stack and a11y guidance; the design system was authored via its design-system generator; repo conventions and live browser testing covered the rest.

---

## 5. Before / after per page

| Template | Before | After |
|---|---|---|
| `base.html` | Unnamed nav blocks, global-model footer, `role="menu"` risk | Skip link, named landmarks, disclosure pattern, factual footer; no `role="menu"` |
| `index.html` | Bare numbers, `0%` confidence, sr-only-only chart data, hardcoded chart labels | Five labelled tiles, honest confidence, two charts with visible tables, JSON-only labels, empty state |
| `upload.html` | ML implied for formats without models; non-keyboard dropzone; fake size limit | Separate static/ML columns, keyboard dropzone, real limit, preserved `MG.csrfFetch`/`MG.trackAnalysis` |
| `models.html` | Positional selection, fourth "family", pooled metrics, Activate button | `candidate_id` matching, three families, report-only disclosure, no activation control |
| `analysis_detail.html` | Purple palette, collapsed engine states, some fabricated sections, colour-only severity | Token palette, nine distinct engine labels, honest guards, text severity, scoped tables, nonce'd bars |
| `reports.html` | Divergent empty states, unscoped headers | Server-side GET filters, both honest empty states, scoped headers, ARIA pagination |
| `about.html` | One "active model" headline, hardcoded capability list | Service version, three families, per-route table, per-format matrix, MISP state, gated metrics |
| `login.html` / `signup.html` | Duplicated inline JS, unlabelled hints | One shared external module, labels + `aria-describedby`, `role="alert"` banner, zero inline JS |

---

## 6. Accessibility and frontend security

- Skip link, named `<nav>` landmarks, `aria-current`, disclosure via `aria-expanded` (no incomplete `role="menu"` pattern).
- Every `<input>` labelled; hints linked with `aria-describedby`; banners `role="alert"`; filter summary `role="status" aria-live="polite"`.
- Every `<th>` has `scope`; every chart table has a `<caption class="sr-only">`; every `<details>` has a `<summary>`.
- CSP: nonce-only inline blocks; no `unsafe-inline`, no `onclick`, no `style=""`, no unnonce'd inline scripts. `test_frontend_script_order.py`, `test_frontend_a11y.py`, and `test_security_headers.py` stayed green.
- XSS surface: no `innerHTML` sinks added; user-controlled text is auto-escaped by Jinja2; the progress panel remains DOM-API-only (`test_upload_progress_panel_has_no_html_injection_sink`). Internal paths remain in server-side diagnostics. CSRF still enforced on all POSTs; authorization remains server-side (no client-only gate).

---

## 7. Test results (fresh, this session)

| Gate | Result |
|---|---|
| Focused frontend suites (12 files: class coverage, presentation, a11y, dashboard, history, script order, upload, security headers + the 3 new page suites) | **187 passed** |
| Final confirmation run after all edits (18 files, adding auth/security + the affected analysis and end-to-end cases) | **234 passed, 4 failed** — all four are the known backend model-availability / stale-copy cases below; the baseline template used the identical `result.verdict == 'inconclusive'` condition and never contained `"withheld"`, so none is a template regression |
| Full unit suite | **4,096 passed, 152 skipped, 1 xfailed, 4 failed** at measured run; the 2 frontend copy assertions were then fixed and individually re-verified green (full 28-minute suite not re-run) |
| Remaining unit failures (unrelated to frontend) | `test_fabricated_vector_characterization.py` (androguard `APK.get_files_list` API drift in the installed version); `test_win32_model_routing.py` (analysis stuck in `processing` past a 60 s worker timeout) |
| Full integration suite (measured under concurrent load) | 1,141 passed, 45 skipped, 44 failed; the stale assertions caused by intentional UI changes (signup wiring/marker, inline-script pinning, dashboard labels) were corrected in `test_signup_browser_confirmation.py`, `security/test_authentication.py`, and `test_honest_verdicts.py`, then individually re-verified green. The remainder are backend model-availability / worker-timeout / pre-existing issues (e.g. inconclusive APK verdicts where a model is expected, androguard drift, a `"withheld"` string absent from both the baseline and current template) |
| `scripts/check_frontend_classes.py` | 272/272, `MISSING: 0`, exit 0 |
| `scripts/check_risk_level_classes.py` | exit 0; all four `risk-*` levels styled |
| `scripts/verify_browser_offline.py` | **PASS** — 6 pages rendered, 0 external requests, both charts bound + painted, no non-200 pages |
| `scripts/verify_browser_workflows.py` | **50/52** — two failures are the uploaded clean file receiving an `inconclusive` verdict from the backend, not a rendering defect |
| Git | 417 uncommitted paths; `git diff --cached --stat` empty (0 staged files); nothing staged or committed; HEAD `8d39877` on `main` |

Note: `data/malguard.db` exists in the git-ignored `data/` directory with a pre-existing 2026-11-20 21:42 timestamp. It was not created or modified by this mission — all browser verification used disposable directories under the system temp folder.

---

## 8. What was NOT checked

- No pixel-level visual design review by a human; browser scripts assert DOM state, ARIA, chart painting, and workflow behaviour, not aesthetic judgment.
- The two backend-caused browser workflow failures and the remaining unit/integration failures listed above were investigated enough to attribute them, but not fixed — they are outside this frontend mission.
- Tailwind was not rebuilt (offline); only the two existing compiled/component sheets are used.

---

## 9. Final git state

No commits, no staging, no resets, no discard/clean. The working tree still contains all pre-existing uncommitted backend work alongside this mission's additions. `.superpowers/sdd/` remains git-ignored and holds the per-task briefs, baselines, diff packages, and reports.
