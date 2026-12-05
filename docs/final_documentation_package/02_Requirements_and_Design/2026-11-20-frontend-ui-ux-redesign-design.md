# MalGuard Frontend Architecture, UI/UX Audit & Professional Redesign — Design

**Date:** 2026-11-20
**Status:** Proposed for approval (brainstorming hard gate — no implementation until approved)
**Scope:** Frontend/presentation layer only. No model retraining, no threshold/weight/schema changes, no Security Intelligence backend redesign, no commits.

---

## 1. Intent and why

MalGuard's frontend currently tells the analyst several different stories about the same product. The Models page implied that a candidate at position 0 in a list was "selected"; the footer advertised one global "Model vX" with a test-set accuracy figure; the Upload page carried format claims (RTF, ODF, APK/ELF/MSI/Office coverage) that no longer match the production registry; and each page re-derived capability data on its own. The result is a UI that is attractive in places and unreliable in exactly the places a security analyst needs to trust.

The goal is a **single, honest, professional interface**: every capability claim on screen is derived from the same backend registries the inference pipeline uses, and every state is visually unambiguous (algorithm family ≠ candidate ≠ version ≠ selected ≠ enforcement).

## 2. Goals / non-goals / anti-goals

**Goals**
- One source of truth for formats, routes, model selection, enforcement, version, and roles, served from backend registries.
- Redesign of all 9 production templates on one design system (Minimalism/Swiss, dense, security-console tone).
- Models page that distinguishes algorithm family / candidate / version / route / enforcement exactly.
- Upload page that separates *format supported* from *ML route available* and shows honest per-format model state.
- Accessibility (semantics, focus, ARIA, non-color-only risk encoding) and responsive behaviour verified by tests.
- Two deliverable reports with real evidence.

**Non-goals**
- No framework migration (React/Vue), no SPA rewrite, no new runtime dependencies.
- No changes to ML behaviour, model activation, thresholds, weights, feature schemas, or the Security Intelligence backend.
- No new REST APIs unless a page genuinely needs one that does not exist.

**Anti-goals**
- Cosmetic-only "make it prettier" work that leaves wrong logic in place.
- Duplicating backend state into JavaScript arrays.
- Introducing styles that silently fail to load (the exact failure mode the current CSS pipeline can cause).

## 3. Constraints discovered (from the live code, not assumptions)

1. **Stack:** FastAPI + Jinja2 + Tailwind 3.4.17 (**compiled**) + vanilla JS + vendored Chart.js 4.4.1.
2. **No CSS rebuild is possible in this environment:** no `node_modules`, no `package.json`, no cached `tailwindcss@3.4.17`; `npx` would need network. Therefore *any new Tailwind utility class in a template renders unstyled*.
3. **CI guard:** `scripts/check_frontend_classes.py` fails when a template references a class absent from `app.css`. It currently reports **24 missing tokens** (introduced by the previous Models rewrite) → CI is already red.
4. **CSP:** `script-src 'self' 'nonce-…'`, `style-src 'self' 'nonce-…'`, no `unsafe-inline`; inline `style=""` attributes are refused. Same-origin stylesheet links are allowed.
5. **Offline assets (FE-14):** Inter is self-hosted; external fonts/CDNs are prohibited → the skill's Google-Fonts typography recommendation is not usable.
6. **Auth:** session cookie or API token; `Principal` carries `username`, `role`, `auth_method`; admin-only actions are enforced server-side (frontend hiding is not authorization).
7. **Backend truth already exists:** `ModelSelectionManager` (per-route selection + evidence + enforcement), `MODEL_COMPATIBILITY`, `capability_registry`, `common/constants.py` extension lists, `metric_display`/`capability_view` evidence helpers, `analysis_store`/`history.query` real statistics, `api/presentation.build_analysis_response`.
8. **Repo state:** 386 uncommitted paths from earlier missions; `data/malguard.db` production file was previously deleted; the app runs on `data/malguard_disposable.db`. Nothing may be committed, reset, or reverted.

## 4. Approaches considered

### 4.1 CSS strategy (the decisive constraint)

| Option | Trade-off | Verdict |
|---|---|---|
| **A. Build-free component stylesheet** — new `malguard/dashboard/static/css/malguard.components.css` (plain CSS, no Tailwind), linked from `base.html`; `check_frontend_classes.py` extended to validate templates against *both* stylesheets | Works offline, no build step, no drift with future Tailwind rebuilds, CI still enforces "every class exists"; one new file + one small checker change | **Chosen** |
| B. Hand-append rules to compiled `app.css` | Violates the repo's explicit "do not edit app.css directly" rule; next rebuild silently drops the rules | Rejected |
| C. Restrict all markup to the 271 classes that already exist | Keeps CI untouched but blocks the design system (no `focus:ring-*`, no responsive grid utilities, no new semantic components); pushes styling into duplicated markup | Rejected |
| D. Rebuild Tailwind | Impossible offline (no compiler, no cache, network installs out of scope) | Rejected |

### 4.2 Single source of truth

| Option | Trade-off | Verdict |
|---|---|---|
| **A. New `malguard/dashboard/presentation.py`** composing the existing registries into one `capabilities` context (formats, routes+selection, algorithms, security-intel, version, role), consumed by upload/models/about/dashboard | Reuses the authoritative implementations (no second registry), server-rendered (works without JS), one place to change | **Chosen** |
| B. Per-template view models assembled inside `dashboard/routes.py` | Same authority, but logic scattered across handlers; duplication grows | Rejected |
| C. Frontend fetches a new JSON API and renders client-side | Duplicates backend state in JS, adds latency/auth complexity, breaks no-JS and CSP ergonomics | Rejected |

### 4.3 Models page structure

| Option | Trade-off | Verdict |
|---|---|---|
| **A. Server-rendered sections A–E** from the manager's real `SelectionRecord`; per-route comparison inside `<details>` (native, keyboard-accessible, no JS); status via shared macros | Honest selection state, accessible, zero extra JS, works offline | **Chosen** |
| B. Client-side table rendering from `/api/v1/models/selection` | Re-implements selection state in JS; first-paint emptiness; duplicate logic | Rejected |
| C. Reuse the old card grid | Confusing (versions as algorithms, pooled metrics) — the exact defect being fixed | Rejected |

### 4.4 Visual direction (from the `ui-ux-pro-max` skill)

Generator output for "cybersecurity dashboard" resolved to **Minimalism & Swiss Style**, density 8/10, variance 3/10, motion 2/10, palette primary `#1E40AF` / secondary `#3B82F6` / accent `#D97706` / destructive `#DC2626` / bg `#F8FAFC` / border `#DBEAFE`.

**Documented deviations from the skill's raw output:**
1. *Glassmorphism + Hero/CTA pattern* (first generic query) — rejected: the mission forbids glassmorphism/gradients and this is a data console, not a landing page. The refined query's Swiss/minimal result is used instead.
2. *Fira Sans/Fira Code via Google Fonts* — rejected: FE-14 requires offline self-hosted assets; the project self-hosts Inter (variable 100–900). Monospace for hashes/IDs uses the system monospace stack.
3. *Scroll-reveal animation* — rejected: motion 2/10 + `prefers-reduced-motion` requirement; security consoles should not animate on scroll.

**Adopted design-system rules:** grid-based layout, single accent, no gradients/glassmorphism, hairline borders over heavy shadows, 150–250 ms hover only, severity never encoded by color alone (always label + icon + text), dense tabular data, tabular numerals for metrics, visible focus ring on every interactive element, `role="alert"`/`aria-live` for async errors, progress indicator for multi-step work, and a non-visual (text/table) equivalent for every chart.

The system is persisted at `design-system/malguard/MASTER.md` (skill `--persist`), with deviations recorded in the report.

## 5. What will be built

### 5.1 New/changed backend surface (minimal, backward-compatible)

- **New** `malguard/dashboard/presentation.py`
  - `build_capabilities()` → dict with:
    - `formats`: `[{id, label, category, extensions, static_analysis, ml_route, ml_state, ml_candidate, ml_algorithm, ml_version, evidence_class, enforcement_mode}]`, where `ml_state ∈ {selected, eligible, candidate, historical, retired, insufficient_evidence, incompatible, unavailable}`.
    - `routes`: per-route selection rows built from `ModelSelectionManager.evaluate_candidates(route)` — `route, file_type, selected_candidate, version, algorithm, evidence_class, enforcement_mode, selection_reason, selection_policy_version, candidates[]`.
    - `algorithms`: exactly three families with `compatible_candidate_count`, `validated_route_count`, `selected_route_count`.
    - `app`: `{version}`; `security_intelligence`: capability/status summary.
  - Sources: `malguard/common/constants.py` (extensions), `malguard/ml/compatibility.py` (route↔format support), `malguard/core/capability_registry.py` (per-format capability), `malguard/ml/model_selection.py` (selection/enforcement/evidence), `malguard/ml/metric_display.py` (evidence display).
  - **No new registry, no new persistence, no model mutation.**
- **Changed** `malguard/dashboard/routes.py`: `index`, `upload`, `models`, `about` handlers pass the composed `capabilities` context; `footer_stats()` stops advertising a single global model/accuracy and instead reports route count + supported-format count + version.
- **Changed** `scripts/check_frontend_classes.py`: validate against `app.css` **and** `malguard.components.css`.
- **New** `malguard/dashboard/static/css/malguard.components.css`: the build-free design-system layer (tokens, cards, status pills, severity, focus rings, tables, expanders, upload dropzone, chart fallback, responsive rules).
- **New** shared Jinja partial(s) for repeated components (status badge, severity chip, empty state, page header) — one place, used by several pages.

### 5.2 Templates (9 production files)

| Template | Change |
|---|---|
| `base.html` | Header/nav/footer redesign; responsive nav; role + version chips; **remove global model/accuracy claim**; skip-to-content link; focus-visible styles; footer shows "3 algorithm families · N format routes · M supported formats". |
| `index.html` | Dashboard: real stat cards from backend stats, risk-distribution chart with text/table fallback, recent scans table with responsive behaviour, empty/loading/error states, remove hardcoded chart labels where data exists. |
| `upload.html` | Remove RTF/ODF and outdated APK/ELF/MSI/Office claims; capabilities table generated from `capabilities.formats` (format supported vs ML route state as separate columns); replace the non-semantic `<div id="dropZone">` click target with a keyboard-operable control (`role="button"` + `tabindex` + key handling, or a `<button>` wrapping the input); delete the dead `modeOptions`/`modeHelpText` JS branches; keep the existing `role="status"` progress region, `role="alert"` notices, focus-on-error, and the SLOW/UNREACHABLE/FAILED recovery paths. |
| `models.html` | Section A three family cards; Section B per-route table using **actual `SelectionRecord`**; Section C per-route comparison inside native `<details>/<summary>` (replaces the inline-`onclick` div + delegated-listener double-toggle); Section D version history; Section E status legend. **Delete the three `loop.index0 == 0` selection statements** (l269/l270/l278) and the broken `entry.selection.*` reads (l289, l323-328) in favour of the flat `selected_candidate`/`version`/`algorithm`/`evidence_class` keys the route actually supplies; add `scope="col"` to table headers; drop the un-nonced `extra_scripts` block. |
| `analysis_detail.html` | Structured sections (file info/hashes, static analysis, ML classification + model explanation, YARA, IOC, capa, MITRE, threat intel, evidence correlation, risk, forensics) distinguishing *not executed / no findings / unsupported / unavailable / error*; no fabricated sections. |
| `reports.html` | Consistent report cards/table, accurate statuses, filters retained, large-set handling, empty/error states, download preserved. |
| `about.html` | Remove single-`active_model` framing; describe three algorithm families and the real per-format route architecture; version + capability summary from backend. |
| `login.html` / `signup.html` | Consistent auth layout, labelled fields, inline validation, error `role="alert"`, no capability claims. |
| `upload_page.html` (root) | **Not a production page** — confirmed test snapshot (hardcoded user/model/nonce/size; zero repo references) → leave untouched. |
| experiment HTML files | Untouched (not production frontend). |

### 5.3 JS

- `app.js` (shared): keep the existing `window.MalGuard` API intact (CSRF, polling, resume). Add only what the redesigned pages need (e.g. upload drag/drop + size validation helpers), keeping the Node-harness-tested behaviour stable.

## 6. Testing (test-first for each behaviour change)

New/updated pytest coverage:
- Template integrity: every production template compiles and renders (Jinja + route render).
- Contract tests: upload capability table matches `capabilities.formats`; no retired format (RTF/ODF) appears anywhere in rendered output; models page shows the actual selected candidate per route (compared against `ModelSelectionManager`), never a positional pick; enforcement mode matches the record.
- CSS coverage: `check_frontend_classes.py` passes with **zero missing tokens** (fixes the current 24).
- a11y assertions: labelled form controls, `scope` on table headers, `aria-expanded`/`role` on expanders, `role="alert"` for errors, severity never color-only.
- Existing suites must stay green: `test_dashboard_rendering.py`, `test_history_rendering.py`, `test_frontend_script_order.py`, `test_security_headers.py`, `test_content_integrity.py`, `test_upload_progress.py`, `test_compatibility_matrix.py`, plus the full unit suite.

Browser testing: `scripts/verify_browser_offline.py` and `scripts/verify_browser_workflows.py` exist (Playwright + real Chrome). I will attempt them; if Playwright/Chrome are unavailable I will report that explicitly and rely on automated template/contract tests + source review — **no fabricated screenshots or claims of visual verification**.

## 7. Deliverables

- `docs/reports/MALGUARD_FRONTEND_UI_UX_AUDIT_AND_REDESIGN_REPORT.md` (15 required sections, with the skill-usage evidence table).
- `docs/reports/MALGUARD_FRONTEND_PAGE_INVENTORY.md` (per-page responsibilities, data sources, shared dependencies).
- `design-system/malguard/MASTER.md` (already generated by the skill) + deviations section.

## 8. Open items resolved by me (builder's calls, correctable by you)

1. **Build-free component stylesheet** over editing compiled `app.css` — forced by the offline constraint; documented above.
2. **Server-rendered** capabilities context over a new JSON API — keeps one authority and works without JS.
3. **`upload_page.html` and the two experiment HTML files are left untouched** (treated as non-production).
4. **No model-activation buttons** anywhere in the UI: the manager's override endpoint exists, but the mission forbids enabling manual activation without backend authorization/validation, so the Models page is read-only with admin override left to the API.

## 9. Execution order (after approval)

1. Phase A — CSS foundation: `malguard.components.css` + checker extension + make CI class check green (24 missing → 0).
2. Phase B — `presentation.py` + route context wiring (single source of truth), with tests first.
3. Phase C — `base.html` shared layout + shared macros/partials.
4. Phase D — page-by-page: upload → models → index → analysis_detail → reports → about → login/signup (one page at a time, test after each).
5. Phase E — integration: full unit suite + integration suites + class checker + CSP/JS-order tests; browser scripts if available.
6. Phase F — the two reports with real evidence; final diff review; nothing committed.
