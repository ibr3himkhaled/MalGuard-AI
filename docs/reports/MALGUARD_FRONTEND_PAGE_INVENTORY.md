# MalGuard Frontend Page Inventory

**Date:** 2026-11-21
**Source of truth:** live files in `malguard/dashboard/templates/` and `malguard/dashboard/routes.py`. `upload_page.html` at the repo root and `experiments/**/index.html` are **not** production pages (evidence in §11).

---

## 1. `base.html`

- **Path:** `malguard/dashboard/templates/base.html`
- **Parent:** none (root layout)
- **Blocks:** `title`, `head_extra`, `content`, `scripts`
- **Purpose:** shared authenticated shell — skip link, named navigation, header/footer, theme config, Chart.js + app JS, CSP nonce helper.
- **Backend route:** every authenticated dashboard route (`malguard/dashboard/routes.py`).
- **Context keys consumed:** `footer_stats()`, `request`, `csp_nonce(request)`, `current_user`/principal from the security middleware.
- **Shared components:** `malguard.components.css`, `app.css`, `/static/js/app.js`, vendored Chart.js.
- **JS/CSS dependencies:** Chart.js 4.4.1 (vendored, `defer`), `app.js`.
- **Interactions:** skip link to `#main-content`; nav links; disclosure menu with `aria-expanded`; logout handler in `app.js`.
- **Auth:** required (unauthenticated visitors are redirected to `/login?next=...`).
- **Outdated information before redesign:** advertised one global "active model" in the footer; used `role="menu"` without a full keyboard menu pattern; unnamed nav blocks.

---

## 2. `index.html` (Dashboard)

- **Path:** `malguard/dashboard/templates/index.html`
- **Parent:** `base.html`
- **Blocks:** `title`, `content`, `scripts`
- **Purpose:** activity and risk summary for the analysis history visible to the current principal.
- **Backend route:** `dashboard_index` — `malguard/dashboard/routes.py:~430`.
- **Context keys consumed:** `stats` (`total`, `malicious`, `benign`, `inconclusive`, `failed`), `avg_confidence`, `confidence_sample`, `recent`, `detection_data` (`labels`, `total`, `malware`), `threat_data` (`low`, `medium`, `high`, `critical`), `risk_scope_note`, `recent_scope`, `csp_nonce(request)`.
- **Producers:** `build_dashboard_stats()`/history queries in `routes.py`; `csp_nonce` in `csp_nonce(request)`.
- **Shared components:** `page_header`, `empty_state`, `status_pill`, `severity_chip` from `_macros.html`.
- **JS/CSS dependencies:** Chart.js (two canvases), nonce'd inline chart bootstrap; `risk-{{ r.risk_level }}` from `app.css`.
- **Interactions:** chart hover; links to upload and to analysis detail rows.
- **Auth:** required.
- **Outdated information before redesign:** one unlabelled combined "Inconclusive / Failed" style, `0` shown when no ML confidence existed, no text equivalent for either chart, hardcoded chart label array, `0/100` for unscored rows.

---

## 3. `upload.html`

- **Path:** `malguard/dashboard/templates/upload.html`
- **Parent:** `base.html`
- **Blocks:** `title`, `content`, `scripts`
- **Purpose:** format capability matrix and multi-file upload with progress.
- **Backend route:** `upload_page` — `malguard/dashboard/routes.py` (passes `build_capabilities()`).
- **Context keys consumed:** `capabilities["formats"]` (`id`, `label`, `category`, `extensions`, `static_analysis`, `ml_state`, `ml_candidate`, `ml_algorithm`, `ml_version`, `evidence_class`, `enforcement_mode`, `note`), `max_upload_mb`, `csp_nonce(request)`.
- **Producer:** `presentation.build_capabilities()`; size limit from settings.
- **Shared components:** `status_pill`, `page_header` from `_macros.html`.
- **JS/CSS dependencies:** `/static/js/app.js` (`MG.csrfFetch`, `MG.trackAnalysis`) preserved; nonce'd inline upload script.
- **Interactions:** drag-and-drop and keyboard file selection; progress panel; analyse button.
- **Auth:** required.
- **Outdated information before redesign:** implied ML scoring for formats with no selected candidate, carried RTF/ODF claims, a decorative size limit, and a non-keyboard dropzone.

---

## 4. `models.html`

- **Path:** `malguard/dashboard/templates/models.html`
- **Parent:** `base.html`
- **Blocks:** `title`, `content`
- **Purpose:** honest, per-route model selection and version/evidence disclosure.
- **Backend route:** `models_page` — `malguard/dashboard/routes.py`.
- **Context keys consumed:** `capabilities["algorithms"]` (three families), `capabilities["routes"]` (`selected_candidate_id`, `candidates`, `enforcement_mode`, `selection_status`, `evidence_class`, `selection_reason`, `selected_at`, …), `capabilities["other_algorithms"]`, `route_matrix`, `csp_nonce(request)`.
- **Producer:** `presentation.build_capabilities()` composed from `ModelRegistry` + `SelectionManager`.
- **Shared components:** `status_pill`, `evidence_badge`, `metric_cell`, `empty_state`, `page_header`.
- **JS/CSS dependencies:** native `<details>`; no custom JS.
- **Interactions:** expand/collapse candidate details.
- **Auth:** required.
- **Outdated information before redesign:** selected candidate chosen by `loop.index0 == 0`; read a broken `entry.selection` key; presented Logistic Regression as a fourth family; showed pooled metrics and an "Activate" control.

---

## 5. `analysis_detail.html`

- **Path:** `malguard/dashboard/templates/analysis_detail.html`
- **Parent:** `base.html`
- **Blocks:** `title`, `content`, `scripts`
- **Purpose:** one analysis — file identity, ML result, explanation, global importance, risk breakdown, metadata, evidence/diagnostics, Security Intelligence.
- **Backend route:** `analysis_detail` — `malguard/dashboard/routes.py:~690`.
- **Context keys consumed:** `result` (`build_analysis_response` shape), `security_intelligence`, `top_features`, `local`, `explanation_state`, `ml_capability`, `capability_label`, `capability`, `pe_subtype_label`, `ml_declined`, `ml_declined_message`, `not_validated_message`, `csp_nonce(request)`.
- **Producers:** `analysis_detail` handler + `capability_view`/`unsupported_ml_message` in `malguard/ml/capability_view.py`.
- **Shared components:** `severity_chip`, `status_pill`, `evidence_badge`, `metric_cell`, `empty_state`, `page_header`, `alert`.
- **JS/CSS dependencies:** nonce'd inline feature-importance chart script; `mg-contrib-*`/`mg-imp-*` nonce'd width rules.
- **Interactions:** expandable evidence; chart bars; links back to reports.
- **Auth:** required; results are confidential and scoped to the owner/role server-side.
- **Outdated information before redesign:** purple palette, collapsed engine-status colours, sections for engines that had not run, colour-only severity, a score shown where ML never ran.

---

## 6. `reports.html` (also served at `/dashboard/history`)

- **Path:** `malguard/dashboard/templates/reports.html`
- **Parent:** `base.html`
- **Blocks:** `title`, `content`
- **Purpose:** filterable, paginated analysis history with PDF links.
- **Backend route:** `reports_page` — `malguard/dashboard/routes.py` (`page` HistoryPage, `query` HistoryQuery, `analyses`, `file_type_options`).
- **Context keys consumed:** `query` (`search`, `verdict`, `file_type`, `date_from`, `date_to`), verdict counts, `analyses`, `page` (number, pages, has_prev/has_next), `file_type_options`, `csp_nonce(request)`.
- **Shared components:** `status_pill`, `severity_chip`, `empty_state`, `page_header`, `alert`.
- **JS/CSS dependencies:** none (all filtering is server-side GET).
- **Interactions:** GET filter form; PDF download; pagination with `aria-current`/`aria-disabled`.
- **Auth:** required; rows scoped to principal.
- **Outdated information before redesign:** two divergent empty states with no clear-filters link, unscoped headers, verdict/risk shown by colour alone.

---

## 7. `about.html`

- **Path:** `malguard/dashboard/templates/about.html`
- **Parent:** `base.html`
- **Blocks:** `title`, `content`
- **Purpose:** service version, algorithm families, route architecture, format matrix, MISP state, runtime disclosure, gated performance figures.
- **Backend route:** `about_page` — `malguard/dashboard/routes.py`.
- **Context keys consumed:** `capabilities` — `formats`, `routes`, `algorithms`, `other_algorithms`, `app`, `security_intelligence`; `runtime`, `active_model`, `accuracy`, `auc`, `feature_count`, `format_count`, `extension_count`.
- **Producer:** `presentation.build_capabilities()`; accuracy/auc objects carry `displayable` and `reason_hidden`.
- **Shared components:** `status_pill`, `evidence_badge`, `empty_state`, `page_header`.
- **JS/CSS dependencies:** native `<details>`; no custom JS.
- **Interactions:** expandable route/candidate details.
- **Auth:** required.
- **Outdated information before redesign:** singular "active model" headline and a hardcoded capability list; model names shown for formats with no selection; pooled accuracy/auc; `closed_title`/`closed_explanation` references (those belong to `signup.html`).

---

## 8. `login.html`

- **Path:** `malguard/dashboard/templates/login.html`
- **Parent:** none (standalone — must render unauthenticated)
- **Blocks:** none
- **Purpose:** sign-in form and first-run signup link.
- **Backend route:** `login_page` — `malguard/dashboard/routes.py`.
- **Context keys consumed:** `setup_open`, `request`, `csp_nonce(request)`.
- **Shared components:** `mg-card`, `mg-btn-primary` from `malguard.components.css`.
- **JS/CSS dependencies:** `/static/css/app.css`, `/static/css/malguard.components.css`, `<script src="/static/js/auth.js" defer>`; `data-auth-mode="login"` on `<body>`.
- **Interactions:** submit → `/api/v1/auth/login`; `/api/v1/auth/me` auto-redirect; `next` redirect constrained to same-site paths.
- **Auth:** public; redirects authenticated principals to `/dashboard`.
- **Outdated information before redesign:** a full inline copy of the auth JS, a duplicated CSRF reader, unlabelled banner, and divergent error strings.

---

## 9. `signup.html`

- **Path:** `malguard/dashboard/templates/signup.html`
- **Parent:** none (standalone)
- **Blocks:** none
- **Purpose:** first-run administrator creation, with an explicit closed state.
- **Backend route:** `signup_page` — `malguard/dashboard/routes.py`.
- **Context keys consumed:** `setup_open`, `closed_title`, `closed_explanation`, `request`, `csp_nonce(request)`.
- **Shared components:** same as `login.html`.
- **JS/CSS dependencies:** same external `auth.js`, `data-auth-mode="signup"` only in the open state.
- **Interactions:** 12-character/not-all-digits validation, confirmation match, `/api/v1/auth/setup` then automatic sign-in via `signInThen`; closed state has no password fields.
- **Auth:** public only while setup is open; closed once any user exists or setup is disabled.
- **Outdated information before redesign:** second copy of the auth JS; duplicate `readCsrf`; no `aria-describedby` on the password hint; inline `fetch()` calls pinned by tests.

---

## 10. `_macros.html`

- **Path:** `malguard/dashboard/templates/_macros.html`
- **Parent:** none (imported by all pages)
- **Purpose:** shared presentation primitives with one canonical mapping.
- **Macros:** `severity_chip(level, text)`, `status_pill(state, label=None)`, `evidence_badge(evidence_class)`, `metric_cell(value, evidence_class=None)`, `empty_state(title, message)`, `page_header(...)`, `alert(...)`.
- **Auth:** n/a (template fragment).
- **Note:** `status_pill` emits `mg-pill-{{ state }}`; CSS defines the candidate/selection states but not the Security-Intelligence engine states (`completed_with_findings`, etc.). Those pills therefore use the base pill styling and carry distinct **text** labels — meaning is never colour-only. Adding per-engine CSS would require editing the component sheet and was out of scope for the page tasks.

---

## 11. Non-production HTML (not routed, not redesigned)

| File | Evidence it is not production |
|---|---|
| `upload_page.html` (repo root) | Standalone test snapshot; no route renders it — routes use `templates.upload` with `malguard/dashboard/templates/upload.html`. Grep of `routes.py` and templates finds no reference to `upload_page.html`. |
| `experiments/**/index.html` (two files) | Research artifacts under `experiments/`; no FastAPI route, no `templates.TemplateResponse`, and no production template includes them. |

Neither category was modified.

---

## 12. Cross-cutting context producer

`malguard/dashboard/presentation.py::build_capabilities()` is the single producer of the `capabilities` dict consumed by `upload.html`, `models.html`, and `about.html`, and of footer facts in `base.html`. It composes existing registries and the compatibility matrix; it does not hardcode per-template lists, does not create a new API, and is cached at module level. `routes.py` re-exports `UPLOAD_TYPE_GROUPS`, `PLANNED_UPLOADS`, `PLANNED_DOCUMENT_EXTENSIONS`, and `_types_in_order` from it for backward compatibility.
