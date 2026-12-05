# MalGuard Application Coverage

**Package:** MalGuard Application Screenshots  
**Capture date:** 2026-11-22  
**Application:** FastAPI service serving the built React console and API at `http://127.0.0.1:8010`  
**Primary viewport:** 1920x1080  
**Screenshots:** 88 PNG files in 11 categories  
**Evidence rule:** every image is a screenshot of the running application. No mockups, generated images, or fabricated results were used.

## 1. Capture Environment

- The screenshots were captured with headless Google Chrome through Playwright (`channel: chrome`).
- The server used a disposable copy of the preserved MalGuard demo fixture database. The original demo data was not modified.
- The fixture contains 427 stored analyses: 191 malicious, 192 benign, 28 inconclusive, and 16 failed. The reports page and dashboard therefore show 427 analyses.
- The local administrator account `browser-admin` was used. Its passphrase is intentionally omitted from this package.
- The safe repository fixture `demo_win64_native.exe` was uploaded through the GUI to document the upload pipeline. The application returned a malicious verdict for that controlled sample. The unsupported-file test used a harmless `.txt` file.
- The two analyses created by those controlled uploads were removed by restoring the demo database snapshot before the final dashboard and report captures. The upload screenshots remain genuine evidence of the upload flow; later screenshots consistently show the original 427-analysis fixture.
- The disposable server and its data directory were removed after packaging. No source code, production database, or preserved demo view was changed for the screenshots.

## 2. Route Coverage

| Route | Coverage | Captures | Notes |
| --- | --- | --- | --- |
| `/` | Redirect only | — | Client route redirects to `/dashboard`; it has no distinct screen. |
| `/login` | Complete | AUTH-01 to AUTH-05, RESP-09, RESP-10 | Default, validation errors, rejected credentials, reduced-motion fallback, mobile and tablet. |
| `/signup` | Partial | AUTH-04 | First-run setup is closed, so only the "Setup is already complete" state is reachable without changing setup data. |
| `/dashboard` | Complete | DASH-01, DASH-02, SET-01, SET-02, SET-03, RESP-01, RESP-02, RESP-03 | Counts, verdict and risk distributions, trend chart and table, recent analyses, light theme, account menu, collapsed sidebar, tablet, mobile, mobile drawer. |
| `/dashboard/upload` | Complete | UPL-01 to UPL-07, RESP-04, RESP-11 | Format coverage, dropzone, selection, processing, completion, automatic ML decision, unsupported rejection, mobile and tablet. |
| `/dashboard/analysis/:id` | Complete for implemented verdicts | RES-*, VER-*, OTH-01, SEC-03, RESP-07, RESP-12 | Malicious, benign, inconclusive, failed, report-only and enforced ML, verified SHAP, unavailable evidence, not-found error. |
| `/dashboard/models` | Complete | ML-01 to ML-17, RESP-05, RESP-06 | Overview, selection distribution and quality, 18-route table, PE and DOCM comparisons, 54-route verification table, advanced details, legacy models, tablet and mobile. |
| `/dashboard/reports` | Complete for the page; report persistence unavailable | REP-01 to REP-06, RESP-08, RESP-13 | Filters, verdict tallies, records, pagination, empty state, mobile and tablet. No persisted report records exist. |
| `/dashboard/history` | Complete | REP-07 | Same server-side records table presented as the complete history. |
| `/dashboard/about` | Complete | OTH-02 to OTH-04, SEC-01, SEC-02 | Runtime, algorithm families, route architecture, format capabilities, performance evidence, security intelligence. |
| `*` (unknown client route) | Complete | OTH-05 | Client-side 404 captured through in-app navigation. A direct HTTP request to an unregistered path returns the API's plain `Not Found` response, because the server only serves the SPA shell for known routes. |

## 3. Page and Feature Matrix

### Application shell

| Feature | Status | Evidence |
| --- | --- | --- |
| Workspace navigation | Captured | Visible in every application screenshot; mobile drawer in RESP-03. |
| Breadcrumb and runtime status bar | Captured | Visible in desktop captures. |
| Theme toggle (dark/light) | Captured | SET-01; the control is visible in the header on every desktop page. |
| Account menu, role, sign-out | Captured | SET-02. |
| Collapsible sidebar | Captured | SET-03. |
| Mobile navigation drawer | Captured | RESP-03. |
| User management or preference page | Not implemented | No route or navigation item exists. |

### Dashboard

| Feature | Status | Evidence |
| --- | --- | --- |
| Total analysis count and verdict distribution | Captured | DASH-01, RESP-01, RESP-02. |
| 10-day analysis trend chart | Captured | DASH-01. |
| Risk distribution chart | Captured | DASH-01. |
| Daily counts table | Captured | DASH-02. |
| Risk-level table | Captured | DASH-02. |
| Recent analyses with verdict, risk, confidence, and view links | Captured | DASH-02. |
| Light theme | Captured | SET-01. |

### File upload

| Feature | Status | Evidence |
| --- | --- | --- |
| Supported formats and static/ML coverage | Captured | UPL-01, RESP-04, RESP-11. |
| Drag-and-drop / browse dropzone | Captured | UPL-02. |
| File selected state | Captured | UPL-03. |
| Transient processing/queued state | Captured | UPL-04. |
| Completed state with analysis link | Captured | UPL-05. |
| Automatic route and algorithm decision panel | Captured | UPL-06. |
| Unsupported-file rejection and retry | Captured | UPL-07. |
| Upload failure caused by a backend error | Not reproducible with a safe fixture | The GUI has failure handling, but no safe fixture produced a server-side analysis failure in this run. |

### Analysis results

| Panel or feature | Status | Evidence |
| --- | --- | --- |
| Verdict hero (verdict, risk, score, confidence, fingerprint, timestamp) | Captured | RES-*, VER-01, VER-05, VER-08, VER-11. |
| Verdict and risk breakdown | Captured | RES-* top segments. |
| File identity, hashes, size, status, timestamp | Captured | RES-* segments. |
| ML status (candidate, capability, enforcement, confidence) | Captured | VER-02, VER-07, VER-09, RES-*. |
| Static findings and contributing risk factors | Captured | RES-* top segments. |
| Top features / feature importance | Captured | RES-* top segments. |
| Model explainability: verified SHAP | Captured | VER-06A, VER-06B, RES-PDF/02, RES-DOCX/02. |
| Model explainability: local state with zero contributions | Captured | VER-03. |
| Model explainability: unavailable | Captured | VER-10. |
| Evidence record: security intelligence, decision trace, feature diagnostics, consistency report | Captured | VER-04; all are "not recorded" for every inspected fixture. |
| Analysis-not-found error | Captured | OTH-01. |

## 4. Verdict State Coverage

| State | Captured | Analysis used | Verdict card | ML status | Explanation | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Malicious | Yes | `85be6fe3-148e-46cb-b5cf-197d26aed985` (PE) | High risk, score 51.7, 99.8% confidence | Scored `win64_candidate v0.3.0`, full enforcement | Local state, zero contributions, verified false | All four integrations not recorded |
| Benign (PE) | Yes | `230deedf-c840-4c49-803b-b21595457612` | Medium risk, score 28.5, 0.0% confidence | Scored, full enforcement | Local state | All four integrations not recorded |
| Benign (PDF, report-only) | Yes | `cbc44c71-95af-4a71-98f9-558d2cb91eb4` | Low risk, score 19.7, 34.8% confidence | Scored `pdf_xgboost_unified_candidate v1.0.0`, report-only | Verified SHAP, 15 listed contributions, 139 omitted | All four integrations not recorded |
| Benign (OOXML, report-only) | Yes | `8eafd6fb-0664-4ffc-ae68-3d3c2e9e50a6` | Low risk, score 20.0, 0.1% confidence | Scored `docx_candidate v0.1.0`, report-only | Verified SHAP, 4 omitted | All four integrations not recorded |
| Inconclusive | Yes | `seed-0014-2bf6e861` | No score, inconclusive risk, no model | Declined, no candidate, not-validated warning | Unavailable: no ML result | All four integrations not recorded |
| Failed | Yes | `seed-0024-39b53496` | Failed, no score, inconclusive risk, no model | Declined, no candidate, not-validated warning | Unavailable: no ML result | All four integrations not recorded |
| Suspicious | Not implemented | — | — | — | — | The current schema and UI expose malicious, benign, inconclusive, and failed only. No suspicious records exist. |
| Partial / incomplete | Not persisted | — | — | — | — | Analysis status persists only as completed or failed. The transient upload "processing/queued" state is captured in UPL-04. |
| ML error (`ml_error`) | Not reproducible | — | — | — | — | No stored `ml_error` fixture and no safe way to force one without altering data or code. |

## 5. Machine Learning Coverage

| Area | Captured | Evidence |
| --- | --- | --- |
| ML overview counts | Yes: 18/18 production routes, 54/54 route x family combinations, 18/18 automatic selections | ML-01 |
| Selection distribution | Yes: Random Forest 4, XGBoost 6, LightGBM 8 | ML-01 |
| Selection quality | Yes: 12 passed gates, 2 validated, 1 provisional/degraded, 5 insufficient evidence, 1 with recorded problems | ML-01 |
| Automatic workflow explanation | Yes | ML-01 |
| Route/algorithm coverage | Yes: 18 production routes with selected candidate, selection status, and explanation | ML-02, ML-07 |
| Random Forest / XGBoost / LightGBM comparison | Yes for PE and DOCM, including metric, artifact, load, schema, inference, verification, dataset, split, comparison, and gate fields | ML-08 to ML-11 |
| Selected candidate information | Yes: candidate ID, version, algorithm, selection reason, policy, failed gates, timestamp, artifact and schema hashes, dataset/split fingerprints | ML-08 to ML-11, ML-15, ML-16 |
| Model status and verification | Yes: 54-row verification table with artifact, load, schema, inference, verification, and failure columns | ML-04, ML-12 to ML-14 |
| Enforced and report-only states | Yes: PE/Win64 full enforcement; PDF, OOXML, legacy-office, ELF, MSI, and archive routes report-only | ML-02, ML-07, VER-02, VER-07 |
| Provisional/degraded selection | Yes: DOCM shows "Degraded (provisional)" and a report-only provisional candidate | ML-10, ML-11, ML-15 |
| Insufficient comparable evidence | Yes: PE route shows "Insufficient evaluation evidence" with full enforcement | ML-02, ML-08, ML-09 |
| Expandable advanced details | Yes: DOCM expanded, including provenance and diagnostics | ML-15, ML-16 |
| Model-specific charts | None exist on the Models page | The page uses metric cards and tables; the only charts in the application are the dashboard trend and risk charts. |
| ML error/diagnostic failure state | Not reproducible | No `ml_error` fixture; verification failures are not present in this fixture (all 54 rows verified). |

Model-specific observations:

- The PE route selects XGBoost `win32_candidate v0.3.0` as a provisional operational choice. The comparison page states that the evidence is insufficient to establish a genuine performance winner, and that the scoped model must declare `supported_pe_subtypes`.
- The DOCM route is explicitly degraded. No candidate passed the quality gates; the selected LightGBM candidate is the best available executable provisional candidate and is report-only. The comparison exposes the failing validation false-positive-rate gate (1.0 against 0.20).
- The PDF and DOCX analyses use report-only models: the score is recorded and explained but does not change the verdict or risk score.
- The PE malicious analysis reports a local explanation state with method `none`, zero contribution, verified `false`, and zero omitted features. This is a genuine model explainability state, not a missing panel.

## 6. Security Intelligence Coverage

| Item | Status | Evidence |
| --- | --- | --- |
| Standalone security-intelligence page | Does not exist | No route or navigation item. The About page contains the only status surface. |
| MISP configured flag | Captured: No | SEC-01, SEC-02, OTH-04 |
| MISP enabled flag | Captured: No | SEC-01, SEC-02, OTH-04 |
| Live MISP query / enrichment | Not available | MISP is not configured; the page states that reachability is reported without live queries. |
| Per-analysis security-intelligence record | Captured as unavailable | SEC-03; the evidence record says "Security intelligence not recorded" for every inspected analysis. |
| Decision trace, feature diagnostics, consistency report | Captured as unavailable | VER-04. |

## 7. Reports Coverage

| Item | Status | Evidence |
| --- | --- | --- |
| Server-side search, verdict, file-type, and date filters | Captured | REP-01, REP-03 |
| Verdict tallies | Captured: 191 malicious, 192 benign, 28 inconclusive, 16 failed | REP-01, REP-03 |
| Analysis records with verdict, risk, timestamp, view and PDF actions | Captured | REP-02, REP-04 |
| Pagination | Captured: page 1 and page 2 of 18 | REP-02, REP-06 |
| Empty filtered result and clear-filters action | Captured | REP-05 |
| History variant | Captured | REP-07 |
| Persisted report history | Not available | The `report_records` table is empty; the site has no report-history page. |
| Download PDF summary / per-analysis PDF | Action present, not exercised | The buttons are visible in REP-01 and REP-02; no report files were generated or captured. |

## 8. Settings and Configuration Coverage

The GUI has no standalone Settings route. The implemented configuration surface is:

- theme toggle in the header (SET-01);
- account menu with username, role, and sign-out (SET-02);
- collapsible sidebar persisted in local storage (SET-03).

Server and model configuration is environment/API-level and has no GUI form in this build. No user-management, password-change, notification, or integration-configuration page exists.

## 9. Authentication Coverage

| State | Status | Evidence |
| --- | --- | --- |
| Sign-in form, animated background | Captured | AUTH-01 |
| Empty-submit validation errors | Captured | AUTH-02 |
| Invalid credentials rejection | Captured | AUTH-03 |
| Sign-up status after setup is complete | Captured | AUTH-04 |
| Reduced-motion static background | Captured | AUTH-05 |
| First-run sign-up form | Not reproducible | Setup is already complete; reaching the form would require changing setup state. |
| Sign-out action | Visible, not exercised | SET-02 shows the control. |

## 10. Responsive Coverage

| Width | Pages | Evidence | Notes |
| --- | --- | --- | --- |
| 820x1180 (tablet portrait) | Login, dashboard, upload, analysis | RESP-01, RESP-04, RESP-07, RESP-09 to RESP-12 | Header menu replaces the rail; wide tables scroll horizontally or wrap. |
| 1366x1024 (tablet landscape) | Models, reports | RESP-05, RESP-13 | Chosen for the two data-table-heavy pages so route and record rows remain readable. |
| 390x844 (mobile) | Login, dashboard, upload, models, analysis, reports | RESP-02 to RESP-09 | Filters and cards stack; wide tables are horizontally scrollable and are captured at their default left position. |

## 11. Interactive Elements Exercised

- Sign-in validation and rejected credentials.
- Theme toggle (dark to light and back).
- Account menu hover.
- Sidebar collapse and expand.
- Mobile navigation drawer open and close.
- File selection, upload, polling, completion, and unsupported-file retry.
- Report verdict filter, free-text no-match search, and pagination.
- Model Compare action for PE and DOCM.
- Advanced model details disclosure for DOCM.
- In-app navigation to an unknown route for the 404 page.

Not exercised or not captured:

- Copy-to-clipboard feedback: the copy controls are visible, but the 1.2-second checkmark state was not captured.
- Report PDF download: the actions are visible, but the generated PDF content was not captured.
- Sign-out: the menu item is visible, but the session was kept for the rest of the capture run.
- Light theme on pages other than the dashboard: the theme is global, but only the dashboard was captured in light mode.

## 12. Missing, Unavailable, or Unreproducible Items

1. **Suspicious verdict** — not implemented in the current schema or UI; no records exist.
2. **Persisted partial/incomplete analysis** — analysis status persists only as `completed` or `failed`. The upload processing state is transient and is captured in UPL-04.
3. **`ml_error` state** — no stored fixture; forcing one would require altering data or code.
4. **Standalone security-intelligence page** — does not exist. MISP is not configured or enabled, and no live enrichment is available.
5. **Persisted report records** — the `report_records` table is empty; there is no report-history view.
6. **Standalone settings page** — does not exist; only theme, account, and sidebar controls are implemented in the GUI.
7. **First-run sign-up** — setup is already complete, so the account-creation form is not reachable.
8. **Upload backend-failure state** — no safe fixture produced a server-side analysis failure.
9. **Model verification failure state** — all 54 route x family verification rows in this fixture pass; no failure row is available.
10. **Copy feedback and PDF report content** — implemented actions, but not captured as states.
11. **Deep-link 404** — a direct HTTP request to an unknown path returns the API's plain `Not Found`; the client-side 404 is only reachable through in-app navigation. This is a server routing limitation, not missing UI.

## 13. Observed UI Defects and Limitations

These were observed during capture and left unmodified, as required. They are documented here so the report does not treat them as capture errors.

1. **Reports table header labels are concatenated.** The current build renders the header labels as `FILE NAMEHASHVERDICTRISK SCOREACTIONS` and the header does not align with the body columns. Body rows remain readable. This appears in REP-01 to REP-04, REP-06, REP-07, and RESP-13.
2. **The reports table compresses at narrow tablet widths.** At 820px the rows become visually jumbled; the tablet reports capture therefore uses 1366x1024. Wide tables are horizontally scrollable at mobile widths.
3. **Declined ML records still show an enforcement sentence.** Inconclusive and failed analyses show `ML status: DECLINED` and no executed candidate, but the enforcement field still reads `Enforced — model signal contributes to the risk score`. Captured as-is in VER-09.
4. **Unsupported upload leaves a queued panel visible.** After the `.txt` rejection, the page shows the error and Retry action but also retains a `QUEUED / Uploading file…` panel. Captured as-is in UPL-07.
5. **Historical fixture records contain model-like static factors.** The inconclusive and failed fixtures include a `Model prediction (malicious)` static finding and a score basis mentioning a model signal, despite no executed model. These are stored fixture values, not fabricated UI.
6. **Mobile and narrow-table clipping.** Wide tables do not reflow into cards at mobile widths; they scroll horizontally. The mobile captures show the default left position, and the desktop captures document the full columns.

## 14. Integrity and Cleanup

- All 88 PNG files were opened and verified as valid PNGs.
- Every file has a unique relative path and a unique filename within its category.
- SHA-256 hashes, dimensions, byte sizes, routes, viewports, capture timestamps, scenarios, verdicts, and evidence classifications are recorded in `SCREENSHOT_MANIFEST.json`.
- The ZIP archive contains the 88 screenshots, `SCREENSHOT_INDEX.md`, `SCREENSHOT_MANIFEST.json`, and this coverage document.
- The disposable capture server and data directory were stopped and removed after packaging. The preserved demo fixture and the production data were not modified.
