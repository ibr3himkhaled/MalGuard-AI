# MalGuard — Principal Developer Review

**Review date:** 2026-11-30  
**Reviewed artifact:** `MalGuard_TM471B_PartB_VISUALS_FINAL_v3-adffc634 (1).docx` (six chapters, Appendix A, 29 embedded media items)  
**Code baseline:** HEAD `ef20c298102756f73c20345b42113bfcf8977ba5`, working tree with 628 pre-existing changed entries  
**Method:** Full report read, then claim-by-claim source verification across frontend, API/auth, execution, analyzers, ML/risk, SI/forensics, DB, tests and deployment. No application files changed, no tests run, no Git state touched.

---

## 1. Executive Assessment

MalGuard is a substantial, internally coherent final-year project. It is much better than its documentation ecosystem and somewhat less complete than its headline report implies. The report itself is unusually honest: it explicitly refuses to claim sandbox guarantees, population-level false-positive rates, calibrated probabilities, or detection quality from passing tests. That honesty is real and should be preserved.

The engineering core is genuinely good: content-first file identification with explicit rejection reasons, a framed out-of-process worker protocol, versioned feature contracts, a model-selection policy that excludes test metrics and enforces a false-positive gate, and a deliberate distinction between *trained*, *selected*, *report-only* and *enforcing* model states. The project also implements far more than the report emphasises: durable SI evidence tables, ownership-scoped similarity and clustering, bounded static deobfuscation, rescan/retention machinery, forensic cases, attribution review, and a 150-route API surface.

The gap is between the documented contract and the running code. Five gaps matter most, in this order:

1. **Arbitrary file write and delete on three authenticated endpoints.** `malguard/api/routes/security_intelligence.py:219-220,272-273,575-576` join a raw multipart `file.filename` to a temp directory, then `unlink()` it in a `finally` block (`:239-242,292-297,604-609`). A crafted `../../` filename can write outside the temp directory and then delete that file as the service user. A sanitizer exists (`security/upload_sanitizer.py:28-40`) and is used on the main upload path but bypassed here. This is a confirmed high-severity vulnerability, not a design limitation.
2. **Privilege boundaries are wrong in two places.** Any authenticated analyst can globally change the active YARA ruleset (`security/access_control.py:563-583`; `forensics/yara_rules.py:375-404,408-433`), and feedback endpoints snapshot an analysis without an ownership check (`api/routes/analyst_feedback.py:75-117,151-208`). API token scopes are stored but never enforced.
3. **About 37 registered routes have no policy rule and are silently 404.** Rescan, attribution, ATT&CK coverage and retention cleanup are registered but unreachable (`security/middleware.py:78-85`); this is fail-closed, not an exposure, but it means documented features do not work over HTTP.
4. **The parsing boundary leaks.** The report says bounded workers do the parsing outside the API process. In reality the API process re-reads and re-parses untrusted OOXML, MSI, archive and PPTX content, runs YARA/IOC/capa in-process, and launches `apktool` as a Java subprocess with only a timeout. The README's blunt warning that "the parsers are in-process in this build" is closer to the truth than the report's diagram.
5. **Report-only ML leaks into an analyst-facing verdict and verification is stale.** `malguard/security_intelligence/risk_engine.py:231-234` says the model was not enforced, but `:276-277` still returns `suspicious` for any `ml_result.prediction == 1`. Migration tests hard-code `d5a1e7c3b9f2` as head while the chain ends at `p12r3s4c5a6n7h8u9n0t`, and a cross-user case test admits it never creates a second user.

**Verdict:** Accept as an experimental, analyst-assisted triage platform and as a strong final-year engineering submission. Do **not** treat it as production-grade detection, a sandbox, or a validated classifier. Fix the P0 items below before any pilot — the filename traversal first, because it is exploitable by any authenticated user today.

---

## 2. Current Project Maturity

| Dimension | Maturity | Evidence |
|---|---|---|
| Breadth of formats and workflows | High | PE/ELF/Mach-O/APK/PDF/OOXML/legacy Office/MSI/archive/script families; 150 API routes; rescan, cases, watchlists, alerts, feedback, attribution, similarity |
| Static analysis depth | Medium | Real parsers and budgets, but 6 of 10 declared structural validators are missing (`malguard/execution/worker.py:173-185` vs `malguard/validation/`) |
| ML lifecycle | Medium-high for a research project | 54-cell comparison, gated selection, fail-closed schema binding, selection history; no calibration, drift or final-configuration end-to-end ablation |
| ML deployment honesty | High | 13 report-only cells, 4 enforcing, DOCM deliberately unselected despite 0.9796 accuracy because validation FPR = 1.0 |
| Frontend | Medium-high | 12 React route components, backend-derived model matrix, accessible chart/table fallback; several broken or thin workflows |
| Security boundary | Low | Strong central deny-by-default authz and CSRF design, but a confirmed arbitrary-file write/delete path, wrong YARA privilege level, decorative token scopes and no OS sandbox |
| HTTP feature reachability | Medium | ~37 registered routes have no policy rule and return 404, including rescan, attribution and ATT&CK coverage |
| Data durability | Medium | Core analysis data and SI evidence durable in SQLite; custody ledger synthesised at export, retained samples never reaped |
| Documentation governance | Low | Superseded in-repo DOCX, conflicting limit tables, stale floorplan paths, contradictory readiness language |
| Operational readiness | Pre-release | `README.md:7-10` says "pre-release. Not production-hardened"; report §4.3.5 says GitHub Actions and Docker were not verified |

The project is best described as **feature-rich for a research prototype, not operationally complete for a service**. The three pytest profiles (4,250 / 528 / 14 passed) show that runnable tests pass; they do not measure detection quality, and the report says so.

---

## 3. Strongest Engineering Decisions

1. **Content-first detection with honest failure modes.** `malguard/core/file_type_detector.py:137-180,182-234,236-391` prefers magic bytes and structural confirmation over extensions, rejects invalid claims before persistence, and produces explicit 422 reasons. This is the right trust boundary for a file-analysis service.
2. **Framed worker protocol.** Separate `python -m malguard.execution.worker` process, stdout detached to stderr, 32 MB frame cap, analysis-id echo validation and tree kill (`execution/worker.py:34-65`; `execution/contracts.py:25-26,70-94`; `execution/pool.py:494-549`). This is a serious attempt at containment, not a token subprocess.
3. **Selection policy that cannot be fooled by accuracy alone.** `malguard/ml/model_selection.py:47-56,255-287,528-584` excludes test metrics from selection, applies a 0.50 recall floor and 0.20 FPR ceiling, and ranks eligibility before performance. DOCM's 0.9796 accuracy with FPR 1.0 and MCC 0 is correctly rejected.
4. **Explicit deployment states and abstention.** Trained / loadable / inference-verified / selected / report-only / enforcing are kept distinct; an unsupported route yields no prediction rather than a fabricated score (`execution/executor.py:2121-2157`; `risk/engine.py:61-80`).
5. **Fail-closed schema binding.** Exact ordered feature names with a narrowly scoped compatibility exception for the 469-feature .NET hybrid (`ml/inference.py:373-414,418-487`; `risk/engine.py:339-396`).
6. **Explanation integrity.** SHAP contributions are shown only when verified for the served model; otherwise the UI says no explanation is available (`ml/explainability/local_explanation.py:60-90,300-318`).
7. **Central deny-by-default authorisation.** `malguard/security/access_control.py:3-17` and `security/middleware.py:78-85,111-129` reject unlisted paths/methods before a handler runs; the floorplan scanner's "unprotected endpoint" findings are static false positives. Denials return 404 rather than confirming that an ID exists.
8. **Real session/CSRF engineering.** Synchroniser-token CSRF with constant-time comparison and HMAC-signed pre-session token (`security/middleware.py:137-163,295-314`; `security/csrf.py:45-49,71-90`), fail-closed bearer handling that never falls back to a cookie (`middleware.py:221-244`), signed opaque session IDs with idle/absolute expiry and rotation (`security/session_store.py:103-134,142-204`), and hashed, TTL-capped admin-minted API tokens (`security/api_tokens.py:54-55,78-112`). Validated CORS settings reject wildcard-with-credentials (`config/settings.py:365-385`).
9. **Durable, ownership-scoped intelligence.** SI evidence is stored transactionally with a migration (`db/models/security_intelligence.py:1-21,55-88`); similarity, clustering, cases, alerts, feedback and rescan stores are ownership-scoped.
10. **Migration safety tooling.** Single DB target resolver with production refusal (`config/database.py:303-313`), verified migration command with backup (`db/migrate_verified.py:9-21,223-268`), and constraints/uniqueness in the models.
11. **The report's own epistemic discipline.** It separates static evidence, ML output, report-only scores, enforcing incumbents and deployment policy, and refuses to add pytest profile counts or infer FPR from malware-only cohorts.

---

## 4. Architectural Weaknesses

### 4.1 The worker boundary is porous

The report states at §4.1 that "bounded worker processes do the parsing outside the API process." Source verification shows a mixed reality:

| Path | Actual location | Evidence |
|---|---|---|
| Core format validation | Worker | `execution/worker.py:173-244` |
| OOXML package inspection and PPTX sniff | API process reads `storage_path` | `execution/executor.py:1574-1582`, `:2036-2055` |
| MSI and archive feature extraction | API process re-reads file | `execution/executor.py:1765-1789`, `:1904-1937` |
| YARA / IOC / capa enrichment | API process on `storage_path` | `execution/executor.py:706-716`; `security_intelligence/pipeline.py:156-220` |
| APK inference | `java -jar apktool.jar d <upload>` via `subprocess.run` with a 300 s timeout, no RSS cap, outside the pool | `execution/executor.py:1196-1201`; `experiments/apk_lamda_parity/extractors/apktool_lamda_extractor.py:175-211` |

The RSS ceiling is also soft: it is checked only while the worker stdout/stderr relay is silent for 250 ms (`execution/pool.py:438-490,588-595`), so a fast allocation spike or frame flood can outrun it. `_acquire` holds the condition lock through a blocking `_spawn` of up to 60 s (`pool.py:313-360`), stalling `release`, `stats` and `shutdown`. Shutdown waits for `in_flight` at the pool but `drain_database` can run while relay threads are still writing results (`api/server.py:96-105`; `execution/executor.py:574-580,888`).

### 4.2 Declared capability and implemented capability diverge

`_FORMAT_VALIDATORS` names ten validators (`worker.py:173-185`) but `malguard/validation/` contains only PE, PDF, APK and Mach-O. ELF, MSI, OOXML, legacy Office, script and archive inputs silently receive `not_checked` with reason "no structural validator" (`worker.py:232-240`). Archive detection uses magic bytes (`executor.py:1856-1879`) while archive feature extraction selects its handler by extension (`analyzers/archive/features.py:174-187`), so a mislabelled RAR can be scored by the ZIP reader.

### 4.3 Two frontends, two route registries

React is the default presentation layer, but Jinja templates remain a live fallback. `frontend/src/App.tsx:64-73` registers `/dashboard/threat-intel`, `/dashboard/attack-coverage` and `/dashboard/attribution`, while `malguard/frontend/spa.py:18-32` does not register those server paths — refresh and shared deep links can 404. Reports and History are near-duplicate screens (`History.tsx:1-7`); backend capabilities such as analyst feedback, cases, rescan job creation and schedules are absent from the React console despite existing API clients.

### 4.4 Configuration and dependency drift

- PostgreSQL is described as an option in the report and in `config/settings.py:298-301`, and `psycopg2-binary` is pinned in `pyproject.toml:15`, but runtime rejects non-SQLite URLs (`config/database.py:238-239`).
- `SECURITY_LIMITATIONS.md:178-185` quotes 10,000 archive entries / 100× ratio; actual settings are 1,000 / 20× (`config/settings.py:121-123,139-141`).
- `Dockerfile:191-194` claims detailed `/health` discloses paths and model names; `malguard/api/routes/health.py:69-73,87-98,129-138` explicitly does not.
- The Windows lockfile is installed by `Dockerfile:79` despite docs saying it is unused in the container; it is hash-less, so deterministic Linux builds are weaker than claimed.
- `README.md` says MIT via `pyproject.toml:6` and `Dockerfile:105-110` but also flags a "Proprietary" statement at `:182-185`.
- Floorplan artifacts have already drifted (57 vs 58 nodes, stale timestamps, nonexistent paths), so they should never be treated as authority.

### 4.5 Transient versus durable evidence

The report's "SI overlay is transient" is now only partly true: `security_intelligence_runs.payload` and normalized `security_intelligence_evidence` rows are written in the analysis transaction with savepoints, and the old 256-entry overlay is a fallback for other observability fields (`db/models/security_intelligence.py:1-33,55-120`; `api/analysis_store.py:303-335,1053-1125,1290-1307`). A test covers survival past overlay eviction (`tests/unit/test_forensics/test_evidence_persistence.py:147-165`).

The custody ledger is weaker than "transient": it does not exist as a historical record. The exported ledger is constructed at export time with synthetic `case_created`, `analysis_linked` and `evidence_exported` events (`forensics/evidence_package.py:274-306`; `security_intelligence/provenance.py:74-153`); there is no custody table in `malguard/db/**`. It verifies the hash chain of a document just generated, not a chain of custody. Persist real events at real actions, or stop implying chain-of-custody.

### 4.6 Policy coverage and privilege boundaries

The central policy table is a good design with incomplete coverage. Static enumeration against `match_rule()` found roughly **37 registered routes with no policy rule**, including all rescan routes (`api/routes/rescan.py:47-157`), attribution (`api/routes/attribution.py:60,105,128,153`), ATT&CK coverage (`api/routes/security_intelligence.py:693,706,727,750,780,809`) and `/dashboard/yara`. Middleware rejects them with 404 (`security/middleware.py:78-85`). There are also duplicate bare `app.routes.append()` registrations at `api/server.py:209-211,222-243`. A route-inventory test exists to catch exactly this (`tests/integration/security/test_authorization.py:25-34`; `security/route_inventory.py:72-73`) but could not be executed here because `sqlalchemy` is absent from the review environment.

Privilege assignment is inconsistent: model switching is admin-only (`security/access_control.py:292-320`) while YARA activation/deactivation/rollback is only `authenticated` (`:563-583`), and the store checks visibility rather than admin role (`forensics/yara_rules.py:375-404,408-433,511-530`). Token scopes are stored and copied into `Principal` but never checked (`security/api_tokens.py:84-99`; `middleware.py:236-244`). Retention expiry has a `cleanup_expired()` implementation (`forensics/retention.py:186-212`) whose only caller is itself unreachable (`api/routes/rescan.py:153-157`).

---

## 5. Cybersecurity and Detection Assessment

**Threat model.** Static-only analysis is a sound choice for a local triage tool: no uploaded macro, script or binary is executed by design. The report at §5.4 correctly rejects the idea that static design removes execution risk — a vulnerable parser can still compromise the application process.

**Highest severity — act before any deployment:** three authenticated security-intelligence upload endpoints (`/yara/scan`, `/ioc/extract`, `/capa/scan`) join raw `file.filename` to a temp directory and then delete it in `finally`, giving any authenticated user an arbitrary file write/delete primitive as the service user (`api/routes/security_intelligence.py:219-220,239-242,272-273,292-297,575-576,604-609`). In the same privilege class, any authenticated analyst can globally change the active YARA ruleset (§4.6). These are confirmed vulnerabilities, not potential risks.

**Other confirmed security-relevant defects:**

1. **Report-only verdict leak (contract violation).** `malguard/security_intelligence/risk_engine.py:231-234` says the model was not enforced, then `:276-277` returns `suspicious` on a report-only `prediction == 1`. The main analysis verdict in `execution/executor.py:857` is separate, so this is an SI/API-facing inconsistency rather than a global enforcement flip — but analysts consume the SI surface too.
2. **Untrusted parsing in the API process** (see §4.1). A crafted OOXML/MSI/archive can exhaust memory or wedge a relay thread outside the supervised worker's limits.
3. **APK third-party parser outside supervision.** `apktool` is a complex Java decoder running on arbitrary uploaded input with only a timeout.
4. **Self-attested capability states.** `malguard/ml/capability.py:769-777,810-812` promotes sidecar-listed subtypes, datasets and evaluated subtypes to `VALIDATED` purely on list presence; no independent evidence digest is required. The UI renders this as validated (`capability_view.py:75-79,135-142,268-286`).
5. **Stale migration assertions** and an untested cross-user case-authorisation path (see §8).
6. **Watchlists miss the most matchable indicators.** Matching loops over evidence `indicator_type` / `indicator_value`; YARA evidence stores `matched_rule` without indicator fields, and the uploaded file's own SHA-256 is never injected as a matchable row, even though `yara_rule_id` and `sha256` are declared watchlist types (`execution/executor.py:731-764`; `security_intelligence/yara/engine.py:99-117`; `db/models/watchlist_alert.py:28-37`).
7. **Risk coverage can under-report.** `engine_results` is built only from evidence-bearing engines, so no-finding and failed engines can vanish from the coverage denominator; an IOC engine-key mismatch (`"ioc"` vs `"ioc_extractor"`) loses IOC status (`security_intelligence/pipeline.py:199-215,266-279`; `risk_engine.py:135-145,315-335`).
8. **YARA workbench gaps.** Rollback is a no-op and documented as such; `max_rules` is unused; YARA-X overwrites compiled namespaces and ignores `max_matches`; DB rule metadata still flows through the in-memory manager; ad-hoc `/yara/scan` uses default rules rather than the workbench (`forensics/yara_rules.py:435-454`; `security_intelligence/yara/scanner.py:30-38,67-90,169-184`; `security_intelligence/yara/engine.py:399-433,466-489`).
9. **Custody ledger is generated at export**, not appended over time (§4.5) — a forensic-integrity claim without a historical record.
10. **Feedback endpoints omit ownership checks.** `api/routes/analyst_feedback.py:75-117,151-208` and `dashboard/routes.py:765-826` fetch an analysis by ID and snapshot verdict/risk/model/file type for the submitter without `authorize_analysis`, unlike cases and analysis detail (`cases.py:169-175`; `analyze.py:358-363`). Any authenticated caller can probe analysis IDs.
11. **Token scopes are decorative** — stored and copied to `Principal` but never checked (`security/api_tokens.py:84-99`; `middleware.py:236-244`), so a read-scoped token can reach admin endpoints because policy only checks role.
12. **Rate limiting is per-process** (`security/rate_limit.py:1-12`); with N uvicorn workers the effective ceiling is roughly N × limit, which matters for the 5/min login bucket (`config/settings.py:170`). Audit events are also sparse: structured `AuditEvent` writes exist essentially only for rescan (`forensics/rescan_store.py:161-166`).

**Detection evidence — what it does and does not support:**

| Evidence | Value | What it does **not** establish |
|---|---|---|
| Frozen .NET C2 candidate, external malware cohort | 300/384 = 78.1% (95% CI 73.7–82.2%) | FPR, precision, production population performance; Tier A only n=3; new hashes are not independent upstream provenance |
| AMD64 slices | MalwareBazaar 35/52 (CI 52.9–79.7%), curated 3/5 | The report's inconsistent pooled n=57 summary is correctly not reused |
| PowerPoint campaign | 39/47 malicious detected; 0/17 benign FPs, upper bound ≈18.4% | Zero FPR or <1% claim; cohort is campaign-skewed |
| Benign macro support | 3 DOCM, 20 XLSM benign rows | Deployment FPR for macro formats |
| DOCM selection | FPR 1.0, MCC 0, accuracy 0.9796 | Any claim that accuracy implies usefulness |
| Archive / MSI | Report-only; source label confounded with distributor | Transferable malware characteristics |

Selection uses validation metrics only (`model_selection.py:255-287`), which is correct discipline, but split control is class-stratified rather than universally grouped by family/source/time (`ml/splits.py:57-109,155-233`; `route_datasets.py:90-112,185,197`). PR-AUC is computed by the trainer (`training/unified_route_trainer.py:217-240`) but not by the evaluation CLI (`evaluation.py:134-244`). A controlled PE ablation exists (`ml/training/ablation.py:1,273,482-537`), so "no ablation" must be read narrowly as no *final serving-configuration end-to-end* ablation — the report itself uses that narrow wording.

Security-intelligence integrations are real — YARA scanning, bounded IOC extraction, capa for PE/ELF, evidence-based ATT&CK mapping, strict STIX 2.1 export — but have no labelled-corpus detection benchmark, and live MISP is not configured. The Job Object worker prototype (`security_intelligence/workers/manager.py:184-299,403-600`) is not wired into the request path. Rate limiting is application-level and should be assumed single-process unless deployment proves otherwise.

---

## 6. Frontend and Analyst Experience Review

**Stack and structure.** React/TypeScript/Vite with TanStack Query and ECharts, same-origin fetches with `credentials: 'same-origin'` (`frontend/src/main.tsx:3-15`; `frontend/src/lib/api.ts:63-69`); FastAPI serves the SPA shell (`api/server.py:184-187`; `frontend/spa.py:35-56`). Twelve route components exist but only nine appear in the nav (`App.tsx:8-19,64-73`; `AppShell.tsx:34-44`). Authorisation is server-side; the UI gates only login state and uses `isAdmin` for labels (`ui.py:95-99,190-204`; `models.py:222-224,365,408,554`). That is the correct division.

**What is good.** The Models page derives counts from backend data rather than hardcoding them (`Models.tsx:139-150`), shows gates, limitations and per-route comparison (`Models.tsx:152-345,349-450`), and renders null metrics as "—" instead of zero (`About.tsx:34-68,287-301`). Dashboard charts have tabular fallbacks and scope labels (`DashboardCharts.tsx:182-219,240-278`). Attribution review preserves machine snapshots and supports accept/reject/correct (`AnalysisDetail.tsx:246-266`). Static findings are displayed separately from ML explanations.

**Confirmed UX defects and gaps:**

| Issue | Impact | Evidence |
|---|---|---|
| Reports table uses invalid `<TableHead><tr><th>` nesting | Concatenated column headings, exactly as the report's Figure 5-1 shows | `Reports.tsx:235-244`; `components/ui/table.tsx:62-73` |
| Three newer deep links are not registered server-side | Refresh/shared links to Threat Intel, Attack Coverage, Attribution can 404 | `App.tsx:70-72` vs `frontend/spa.py:18-32` |
| Enforcement label ignores `ml_declined` and route mode | A declined model can still be shown next to an Enforcement line, matching Figure 5-2's inconsistency | `MlStatusPanel.tsx:22-24,59-60`; `lib/mlDashboard.ts:110-118` |
| Related samples pass an analysis id as `sample_sha256` | "No similar samples" may be an artefact of the wrong key | `AnalysisDetail.tsx:334`; `api.ts:199-215`; `api/routes/similarity.py:39-69` |
| Threat Intel: keystroke-fired queries, no-op Pivot, `pointerEvents: 'none'` on a clickable SVG, 50-result cap, no URL sync | Expensive, partially dead, non-shareable exploration | `ThreatIntel.tsx:197-305` |
| No feedback, case or rescan-job UI in React | Analysts cannot label model output or run retro-hunts from the primary console; the Jinja feedback path also lacks an ownership check (§5 item 10) | `analyst_feedback.py:66-72,75-117`; `dashboard/routes.py:765-843`; `api.ts:284-333` |
| Several registered screens have no reachable API | Attribution, ATT&CK coverage and rescan controls can be 404 under the policy table (§4.6) | `security/middleware.py:78-85`; `security/access_control.py:780` |
| Upload shows metadata and a link out, not the verdict; 700 ms × 180 poll then "Still running" | Analysts must keep a tab open and navigate separately | `Upload.tsx:27-28,204-260,489-556` |
| Reports/History duplication and no sort parameter | Two nav destinations with no distinct job | `History.tsx:1-7`; `lib/types.ts:355-363`; `history/query.py:75-84` |

SI parity is partial rather than absent: analysis detail renders a security-intelligence section (`AnalysisDetail.tsx:402-466`) and an ATT&CK coverage page exists (`AttackCoverage.tsx:110-133`). The report's caution about unverified React SI parity is therefore directionally right but slightly stale.

The report already discloses the two most visible defects (Figures 5-1 and 5-2) and the missing sort. That is commendable, but the source shows the root causes are small and fixable — which makes leaving them in the shipped console less defensible.

---

## 7. Security and Reliability Findings

Confirmed defects are distinguished from risks/design limitations below. No secret values are reproduced.

| # | Status | Finding | Consequence |
|---|---|---|---|
| S1 | **Confirmed — High** | Raw `file.filename` joined to temp dir and deleted in `finally` on three authenticated SI endpoints (`api/routes/security_intelligence.py:219-220,272-273,575-576`) | Arbitrary file write/delete as the service user |
| S2 | **Confirmed — High** | YARA ruleset activation/deactivation is analyst-accessible globally (`security/access_control.py:563-583`; `forensics/yara_rules.py:375-404,408-433`) | Lower-privileged user changes detection policy for everyone |
| S3 | Confirmed | ~37 registered routes lack policy rules and return 404 (`security/middleware.py:78-85`) | Documented rescan/attribution/ATT&CK features unreachable |
| S4 | Confirmed | Feedback endpoints omit analysis ownership checks (`api/routes/analyst_feedback.py:75-117,151-208`) | Cross-user analysis metadata disclosure |
| 1 | Confirmed | Report-only ML drives an SI `suspicious` verdict (`security_intelligence/risk_engine.py:231-234,276-277`) | Contract violation on an analyst-facing surface |
| 2 | Confirmed | Untrusted re-parsing and SI scanning in the API process (`executor.py:706-716,1578-1582,1765-1789,1904-1937,2036-2055`) | Parser compromise reaches the service process, not just a worker |
| 3 | Confirmed | APK `apktool` Java subprocess outside supervised pool (`executor.py:1196-1201`) | Third-party parser on arbitrary input with timeout only |
| 4 | Confirmed | 6 of 10 declared structural validators missing (`worker.py:173-185` vs `validation/`) | `not_checked` conflates "unimplemented" with "unparseable" |
| 5 | Confirmed | Migration tests pinned to obsolete head `d5a1e7c3b9f2` while chain ends at `p12r3s4c5a6n7h8u9n0t` | Core suite may fail on current snapshot; newest populated-upgrade paths untested |
| 6 | Confirmed | Case cross-user denial test admits no second principal (`tests/unit/test_api/test_cases.py:146-155`) | False confidence in authorisation regression coverage |
| 7 | Confirmed | `CaseAnalysisLink.analysis_id` has no FK (`db/models/case.py:110-135`) | Dangling links possible via direct DB writes or analysis deletion |
| 8 | Confirmed | React deep links missing from SPA route registry; Reports markup and similarity key wrong | Broken navigation and misleading "no similar samples" results |
| 9 | Risk (application-level) | Soft RSS checked only during frame silence; lock held through `_spawn`; shutdown races result writes (`pool.py:313-360,438-490,588-595`; `server.py:96-105`) | Host OOM, stalled supervision calls, lost analysis records |
| 10 | Risk (design) | No OS/network/filesystem sandbox; Job Object prototype unwired (`security_intelligence/workers/manager.py:184-299`) | A parser exploit is not contained by the application boundary |
| 11 | Confirmed | Custody ledger is constructed at export with synthetic events; no custody table (`forensics/evidence_package.py:274-306`) | Hash chain validates a new document, not historical custody |
| 12 | Confirmed | Watchlists do not match submitted SHA-256 or YARA `matched_rule` (`executor.py:731-764`; `db/models/watchlist_alert.py:28-37`) | Known-indicator monitoring misses its most obvious inputs |
| 13 | Confirmed | Risk coverage ignores no-finding/failed engines and IOC engine key mismatches (`pipeline.py:266-279`; `risk_engine.py:315-335`) | Coverage percentages and IOC status can mislead analysts |
| 14 | Confirmed | YARA workbench rollback no-op, `max_rules` unused, YARA-X namespace overwrite, ad-hoc scan ignores DB rules (`forensics/yara_rules.py:435-454`) | Workbench controls overstate what they do |
| 15 | Risk (recovery) | IOC index rebuilt only after save from the normalized projection; no startup repair path (`analysis_store.py:326-334`; `forensics/ioc_index.py:129-136`) | Durable payload can exist while pivot/graph stay empty |
| 16 | Risk (config) | Contradictory limits, PostgreSQL support, health disclosure and licence statements | Operators cannot derive safe defaults from docs alone |
| 17 | Risk (operational) | Retention default-off; significant rescan changes do not alert; integration tests stub the real rescan executor (`forensics/retention.py:90-91`; `rescan_store.py:423-475`) | Retro-hunt value conditional and weakly tested |
| 18 | Potential | Rate limiting is in-process and keyed through middleware; no evidence of distributed deployment | Multi-replica deployments would have per-instance budgets |
| 19 | Potential | Model artefacts lack a global load-time hash check in older paths; newer selection paths add narrower checks | Artefact-swap assurance is partial, not uniform |

Good controls worth preserving: central deny-by-default policy and 404-on-unknown routing, synchroniser-token CSRF with constant-time comparison and fail-closed bearer handling, validated CORS, signed rotating sessions with expiry, hashed admin-minted tokens, ownership denials that do not confirm IDs, content sniffing before persistence, archive entry/size/ratio budgets with honest truncation, path-traversal containment in extraction and quarantine helpers (`common/utils/file_utils.py:12-16,66-93`; `security/quarantine.py:44-61`), and no evidence fabrication when a stage fails. On the SI side: best-effort enrichment never fails core analysis (`executor.py:701-720`), no invented ATT&CK mappings or fake YARA matches or ML-score-only malware STIX objects (`pipeline.py:544-581`; `stix/stix.py:1-24`), consistent ownership scoping, idempotent IOC reindexing and alert uniqueness, exact IOC matching with no substring hits (`ioc_index.py:137-153`), manifest hash verification on export with no malware binaries in packages (`evidence_package.py:308-337`), and rescans that never overwrite original analyses (`rescan_store.py:445-455`).

---

## 8. Testing and Validation Gaps

The report's three-profile framing is correct and should not be collapsed into a single total:

| Profile | Passed | Skipped | Other | Time |
|---|---:|---:|---|---:|
| Core CI (marker-filtered) | 4,250 | 440 | 630 deselected, 1 xfailed | 1,643.44 s |
| Model artifact | 528 | 281 | not reported | 431.47 s |
| External corpus | 14 | 92 | not reported | 71.92 s |
| Frontend (Vitest) | 20 tests / 5 files | — | build, typecheck, lint passed | — |

**What the evidence supports:** the tests that could run in each configured environment passed, with zero failures and zero errors; the frontend builds and type-checks.

**What it does not support:** detection quality, calibration, drift, adversarial robustness, or the behaviour of skipped tests. The report says this explicitly, which is a strength.

**Additional gaps found in source:**

1. No full endpoint inventory tied to the final checkout with per-endpoint results; the report discloses this (`§4.3.6`).
2. No machine-readable CI run summary tying 4,250/528/14 and coverage percentages to this snapshot; historical figures conflict (80%/77% in `pyproject.toml:134-139` vs 82%/82.22% in `docs/quality/CI_AND_TESTING.md:274`).
3. Stale migration head assertions and a cross-user case test that never creates a second user (§7 items 5-6).
4. CI runs only the core profile (`.github/workflows/ci.yml:201-205`); Playwright is manual; GitHub Actions and Docker were not verified by the report.
5. No execution of the shipped end-to-end benchmark protocol on frozen labelled manifests (`docs/evaluation/BENCHMARK_READINESS.md:7-9`).
6. A legacy campaign recorded 2,061 passed with 15 failures; it is correctly labelled historical, not hidden.
7. The report's "no final ablation" is narrowly correct — a PE ablation study exists — but a reader could easily over-read it; documentation should state both facts in one sentence.
8. A route-inventory test designed to catch the ~37 policy gaps exists (`tests/integration/security/test_authorization.py:25-34`; `security/route_inventory.py:72-73`) but was not verifiable in this review environment because `sqlalchemy` is absent; it should be a named CI gate.
9. Native dashboard forms post a hidden `csrf_token` field while middleware accepts only the header (`dashboard/templates/analysis_detail.html:825-826`; `security/middleware.py:295-314`), so those flows fail closed; CORS allow-methods omit `PATCH`/`PUT` although PATCH routes exist (`api/server.py:137`).

---

## 9. Essential Improvements (P0)

| ID | Current problem | Proposed solution | Expected benefit | Complexity | Dependencies | Risk |
|---|---|---|---|---|---|---|
| P0-A | Arbitrary file write/delete via raw multipart filenames on three SI endpoints | Call `sanitize_upload()` or use server-generated names in `security_intelligence.py:219-220,272-273,575-576`; assert `resolve().is_relative_to(tempdir)` before write | Removes a confirmed authenticated file-primitive vulnerability | Low | None | Low — test malformed filenames and absolute paths |
| P0-B | Any analyst can globally change active YARA ruleset | Make activation/deactivation/rollback admin-only in `security/access_control.py:563-583` and enforce `is_admin` in store/routes | Restores least privilege for detection policy | Low | None | Low — may require an admin for rule experiments |
| P0-C | ~37 registered routes silently 404; duplicate bare route registrations | Add explicit policy rules or delete dead registrations; remove duplicate `app.routes.append()`; add route-inventory test to CI | Documented rescan/attribution/ATT&CK features become usable | Medium | Access-level decisions per route | Medium — newly reachable routes need review |
| P0-D | Feedback endpoints omit analysis ownership check | Add `authorize_analysis()` before `_snapshot_analysis_context` in both handlers | Closes cross-user metadata disclosure | Low | None | Low |
| P0-1 | Report-only prediction sets SI verdict to `suspicious` | Gate the ML-to-verdict branch in `security_intelligence/risk_engine.py:276` on `not report_only`; add a regression test | Restores the documented contract and the report's ethical commitment | Low | None | Low — only affects SI verdict wording for shadow models |
| P0-2 | Untrusted parsing and SI scanning in the API process; `apktool` outside the pool | Move the re-parses enumerated in §4.1 into the worker and return features over the framed protocol; put APK inference under supervision with an RSS cap | Parser faults and memory exhaustion stay behind the intended boundary | High | Worker contract extension; APK service adaptation | Medium — may change latency and feature plumbing |
| P0-3 | Migration tests pinned to a non-head revision; populated-upgrade paths untested | Derive head from `ScriptDirectory.get_current_head()` in migration tests; add upgrade/downgrade cases through `p12r3s4c5a6n7h8u9n0t` | Green suite actually describes the current tree | Low-medium | Alembic test harness | Low |
| P0-4 | Case authorisation untested; case→analysis link has no FK | Create two real principals in the case test; add FK after backfill/cleanup | Real regression guard and DB-level integrity | Low-medium | Data cleanup policy for existing dangling links | Medium — migration must handle existing rows |
| P0-5 | Broken Reports markup, wrong similarity key, missing SPA deep links | Fix table primitives, pass `result.sha256` to similarity, register the three paths in `frontend/spa.py` | Analyst-visible defects from the report's own figures disappear | Low | None | Low |

P0 items are the minimum before a pilot. P0-A, P0-B, P0-D, P0-1 and P0-5 are small enough to ship immediately; P0-A is the first of all.

---

## 10. High-Value Enhancements (P1)

| ID | Current problem | Proposed solution | Expected benefit | Complexity | Dependencies | Risk |
|---|---|---|---|---|---|---|
| P1-1 | Benign macro cohorts are 3 DOCM / 20 XLSM / 17 PowerPoint | Acquire source-separated benign cohorts with family/source grouping and time-aware splits | First defensible FPR estimates for macro routes | High | Licensing and access | Medium — procurement and labelling effort |
| P1-2 | No final-configuration end-to-end benchmark | Execute the shipped protocol on frozen manifests; publish resolved and failed coverage together | Separates detection quality from test-pass counts | High | Labelled per-family manifests | Medium — may reveal weak routes |
| P1-3 | Capability `VALIDATED` is self-attested | Require an independent evidence reference/digest before promoting a sidecar list to `VALIDATED` | Prevents overstated capability in the Models page | Medium | Evidence manifest format | Low |
| P1-4 | Split control is not universally grouped by family/source/time | Add group keys to split manifests and assert no group crosses train/validation/test | Reduces leakage-optimistic metrics | Medium | Dataset metadata | Low |
| P1-5 | PR-AUC missing from evaluation CLI; no calibration or drift measurement | Add PR-AUC parity test, reliability diagrams on a reserved subset, drift metrics over time | Comparable metrics and honest probability semantics | Medium | Reserved evaluation data | Low |
| P1-6 | SI engines unvalidated on labelled corpora; MISP unverified | Benchmark YARA/capa/IOC on labelled data; verify read-only MISP if authorised | Turns SI from "works on harmless input" into measured evidence | Medium-high | Labelled corpus, authorised MISP instance | Medium — external service policy |
| P1-7 | React console lacks feedback, cases and rescan-job controls | Surface existing endpoints on analysis detail; add minimal job create/cancel and attribution drilldown | Closes the analyst loop in the default UI | Medium | API client already present | Low |
| P1-8 | Documentation conflicts across report, README, limits, readiness and floorplan | Publish one HEAD-pinned current-state sheet and an erratum for stale in-repo documents | Operators can trust a single source of truth | Low-medium | Owner decision on licence and readiness wording | Low |
| P1-9 | Watchlists cannot match submitted SHA-256 or YARA rule IDs | Inject those indicators into matching and add executor-level tests for both paths | Known-indicator monitoring actually covers its declared types | Low-medium | Existing watchlist store | Low |
| P1-10 | Risk coverage denominators and IOC status are wrong | Build `engine_results` from all engine verdicts and normalise the IOC engine key | Honest coverage percentages and IOC status | Low | None | Low |
| P1-11 | YARA workbench rollback no-op, unused `max_rules`, YARA-X namespace overwrite, ad-hoc scan ignores DB rules | Implement or remove rollback; enforce rule caps; use DB rule metadata in scan results | Workbench controls match their labels | Medium | YARA/YARA-X runtime behaviour | Low |
| P1-12 | IOC index has no rebuild path; rescan changes do not alert; feedback `assessment` overwrites `category` | Rebuild from authoritative payload on startup/failure; decide rescan alert policy; fix assessment-only updates | Recovery, correct feedback and predictable alerting | Medium | Startup hook; alert policy decision | Low |
| P1-13 | Token scopes stored but never enforced | Enforce required scopes against `Rule` in middleware, or remove the field from tokens and `Principal` | Removes a misleading security control | Low-medium | Scope policy per route | Low |
| P1-14 | Retained samples are never reaped; owner metadata lost | Wire `cleanup_expired()` into a scheduler and populate owner metadata on retained copies | Retention policy actually deletes bytes after expiry | Medium | Scheduler choice; P0-C route availability | Medium — destructive job needs safeguards |
| P1-15 | Structured audit events exist only for rescan | Add `AuditEvent` writes for login success/failure, password change, token mint/revoke, model activation and retention cleanup | Traceable security state changes | Medium | Event schema already present | Low |
| P1-16 | Per-process rate limiting and client mismatches | Use a shared limiter for multi-worker deployments or document single-worker requirement; reconcile CSRF form field and CORS `PATCH`/`PUT` | Predictable abuse limits and working native forms | Low-medium | Deployment topology decision | Low |

---

## 11. New Feature Proposals (P2)

| ID | Current problem | Proposed solution | Expected benefit | Complexity | Dependencies | Risk |
|---|---|---|---|---|---|---|
| P2-1 | Custody ledger is synthesised at export, not appended over time | Persist a controlled custody-event table, append at real case/analysis/export actions, and test export after restart plus tamper detection | Actual chain-of-custody for forensic cases | Medium | P0-4 DB integrity; retention policy | Medium — sensitive data at rest |
| P2-2 | 6 declared validators missing | Implement them or remove them from the declared list | Honest capability reporting and structural evidence for ELF/MSI/OOXML/legacy/script/archive | Medium | Format specs and fixtures | Low |
| P2-3 | Static deobfuscation exists but is not surfaced in the report or UI prominently | Surface bounded decoding findings with provenance in analysis detail; evaluate against obfuscated samples | More useful script/macro triage without executing content | Medium | Existing `analyzers/deobfuscation/engine.py` | Low — decoded content is inert but must stay clearly labelled as untrusted |
| P2-4 | Report PDF and `ml_error` / verification-failure UI states have no captures | Generate a report PDF from the stored record and add deterministic fixtures for those states | Completes the console evidence set the report calls out as missing | Low-medium | Fixture design | Low |
| P2-5 | Threat Intel exploration is partly dead | Make Pivot submit-driven, URL-synced and paginated; remove `pointerEvents: 'none'`; debounce typing | Usable threat-graph workflow | Low-medium | None | Low |
| P2-6 | Archive handler chosen by extension | Unify magic-byte identification across detector, analyzer and ML path | Prevents renamed-archive mis-scoring | Low | Shared detector helper | Low |

---

## 12. Long-Term Opportunities (P3)

| ID | Current problem | Proposed solution | Expected benefit | Complexity | Dependencies | Risk |
|---|---|---|---|---|---|---|
| P3-1 | Static-only by design | Add an optional, clearly separated dynamic sandbox (VM/container with no network, disposable filesystem) | Covers packing and runtime behaviour that static features cannot see | Very high | Isolated infrastructure, legal/privacy policy | High — changes threat model and operational cost |
| P3-2 | Scores are uncalibrated | Calibrate serving models on reserved data and expose probabilities with reliability evidence | Verdicts that mean something quantitative | High | P1-2, P1-5 | Medium |
| P3-3 | No drift monitoring or retraining schedule | Version datasets, monitor feature/score drift, gate controlled retraining | Sustainable model lifecycle | High | Data governance | Medium |
| P3-4 | Single-process assumptions in limits and rate control | Design for multi-replica deployment with shared rate/state and durable queues | Operational scalability | Very high | Redis/Celery or equivalent, if actually adopted | High |
| P3-5 | No ATT&CK coverage scoring over time | Aggregate evidence-backed technique coverage across cases with confidence bounds | Strategic threat picture rather than per-file evidence | Medium-high | P1-6 | Low |
| P3-6 | Licence and redistribution status unresolved | Resolve MIT vs "Proprietary"; define third-party corpus redistribution rules | Legal clarity for release | Low | Owner decision | Low |

---

## 13. What Should Be Preserved

- **Content-first detection and explicit unsupported/withheld states.** Never replace them with extension-based shortcuts or an invented prediction.
- **The worker protocol's honesty:** no fabricated evidence on failure, explicit `indeterminate` / `not_checked`, stdout detachment, frame cap, analysis-id echo.
- **Model-selection gates and test-metric exclusion.** The DOCM rejection despite high accuracy is a model of good practice.
- **Separation of states:** trained, selected, report-only, enforcing, and static-only must remain distinct in code, API and UI.
- **Static evidence independent of ML**, with risk severity never used as a substitute for a missing verdict.
- **Explanation integrity** — "unavailable" instead of a constructed attribution.
- **Central deny-by-default authorisation and ownership scoping**, plus synchroniser-token CSRF, fail-closed bearer handling, rotating signed sessions, hashed tokens and 404-on-unknown IDs. Do not replace these with client-side checks or permissive CORS.
- **Durable SI evidence and owner-scoped similarity/clustering**, plus idempotent reindexing, unique alerts and exact (non-substring) IOC matching.
- **Best-effort SI enrichment that never fails core analysis**, and the refusal to invent ATT&CK mappings, YARA matches or STIX malware objects from ML scores alone.
- **Manifest hash verification on evidence export with no malware binaries in export packages**, and rescans that never overwrite original analyses.
- **Migration safety tooling** and dynamic head discovery at startup/health.
- **The report's epistemic style:** no summed profile counts, no population FPR from malware-only cohorts, no sandbox guarantee from application limits, no hidden defect in a screenshot.

Any future refactor should be checked against this list first; several of these properties are easy to lose accidentally when "simplifying" the pipeline.

---

## 14. Prioritized Development Roadmap

| Order | Priority | Work item | Depends on | Rough size |
|---:|---|---|---|---|
| 1 | P0 | Sanitize the three SI upload filenames; add traversal tests (P0-A) | None | Hours |
| 2 | P0 | Make YARA rule changes admin-only (P0-B) | None | Hours |
| 3 | P0 | Add ownership checks to feedback endpoints (P0-D) | None | Hours |
| 4 | P0 | Close the ~37 policy gaps; remove duplicate registrations; gate route-inventory test (P0-C) | Access decisions | 2–4 days |
| 5 | P0 | Fix report-only verdict leak + regression test (P0-1) | None | Hours |
| 6 | P0 | Fix the confirmed UI defects and deep links (P0-5) | None | Hours |
| 7 | P0 | Derive migration head dynamically; add populated upgrade cases (P0-3) | None | 1–2 days |
| 8 | P0 | Real cross-user case test; FK/backfill for case→analysis (P0-4) | Item 7 | 2–3 days |
| 9 | P0 | Move API-side re-parses and SI scanning into the worker (P0-2) | Worker contract design | 1–2 weeks |
| 10 | P0 | Bring APK inference under supervision with an RSS cap (P0-2) | Item 9 | 3–5 days |
| 11 | P1 | Publish HEAD-pinned current-state sheet and stale-doc erratum (P1-8) | Owner decision | 1 day |
| 12 | P1 | Watchlist/SI coverage, IOC rebuild, YARA workbench, feedback bug (P1-9–P1-12) | None | 1–2 weeks |
| 13 | P1 | Token scopes, retention reaper, audit events, rate-limit/client fixes (P1-13–P1-16) | Items 4, 11 | 1–2 weeks |
| 14 | P1 | Independent benign macro cohorts + grouped splits (P1-1, P1-4) | Licensing/access | Weeks |
| 15 | P1 | Run end-to-end benchmark protocol; publish resolved and failed coverage (P1-2) | Item 14 | 1–2 weeks |
| 16 | P1 | Capability evidence requirement, PR-AUC/calibration, SI validation (P1-3, P1-5, P1-6) | Items 14–15 | 2–4 weeks |
| 17 | P1 | React feedback/case/rescan workflows (P1-7) | Item 12 | 1–2 weeks |
| 18 | P2 | Missing validators, durable custody log, surface deobfuscation (P2-1–P2-3) | Items 8–9 | 2–4 weeks |
| 19 | P2–P3 | Optional dynamic sandbox, calibration at scale, multi-replica design | All P0/P1 | Quarter+ |

The ordering puts exploitable security defects first, then contract violations and reachability, then architecture, then evaluation. Items 1–3 are hours-scale and need no design decisions.

---

## 15. Top Five Recommended Improvements

1. **Fix the arbitrary file write/delete in the three SI upload endpoints** (`api/routes/security_intelligence.py:219-220,272-273,575-576`). It is exploitable by any authenticated user today and the safe sanitizer already exists.
2. **Repair privilege and reachability**: make YARA rule changes admin-only, add ownership checks to feedback, close the ~37 policy gaps, and enforce or remove token scopes.
3. **Make the worker boundary real** by moving the API-side re-parses and `apktool` under supervision. This is the largest architectural gap between report and code.
4. **Restore the enforcement contract and visible correctness**: stop report-only predictions driving the SI verdict, and fix the Reports headings, declined/Enforced label, wrong similarity key and missing deep links already visible in the report's figures.
5. **Repair verification credibility, then evaluation discipline**: dynamic migration head, real cross-user tests, honest SI coverage/custody claims, a machine-readable CI summary, independent benign cohorts, an executed benchmark, calibration and SI validation.

---

## 16. One Recommended Next Development Task

**Sanitize multipart filenames in the three security-intelligence upload endpoints, with a traversal regression test.**

- **Change sites:** `malguard/api/routes/security_intelligence.py:219-220` (`yara_scan`), `:272-273` (`ioc_extract`) and `:575-576` (`capa_scan`). Each joins a raw `file.filename` to a temp directory; the `finally` blocks at `:239-242`, `:292-297` and `:604-609` then delete the joined path. The existing helper `malguard/security/upload_sanitizer.py:28-40` already provides safe naming and is used on the main upload path (`api/routes/analyze.py:122-125`) — reuse it rather than inventing a new one, and assert `path.resolve().is_relative_to(tempdir.resolve())` before writing.
- **Test:** parameterised multipart cases with `../../pwn.txt` and an absolute Windows path, asserting no file is created or deleted outside the temp directory, plus one ordinary filename to prove the endpoints still work.
- **Why this one:** it is a confirmed high-severity vulnerability reachable by any authenticated user, the fix is a few lines reusing existing code, and leaving it open makes every other improvement less meaningful. The report-only verdict leak is the immediate second task (§15 item 4).
- **Explicitly not done here:** no code was changed. This is the recommendation only.

---

## 17. Final Honest Verdict

MalGuard earns respect. It is a broad, carefully structured static-analysis platform with real integrations, a defensible model-selection policy, and a report that refuses to oversell what it measured. The separation of static evidence, ML output, report-only candidates, enforcing incumbents and deployment policy is the project's best idea and should be a template for similar work.

It is not yet a product. There is a confirmed arbitrary file write/delete path reachable by any authenticated user, privilege checks on YARA policy and feedback are wrong, dozens of registered routes are silently unreachable, the worker boundary is weaker than described, a documented enforcement contract is violated in one analyst-facing path, several visible UI defects remain, and the verification story is pinned to a stale snapshot. The detection evidence is genuine but narrow: one frozen malware-only recall figure, tiny benign macro cohorts, source-label confounding in archive and MSI data, and no calibration, drift, adversarial or final end-to-end ablation.

**Recommendation:** pass as an experimental analyst-assist tool and as a strong engineering submission; withhold any production or detection-quality claim. Fix the filename traversal first, then the remaining P0 items before any pilot, then invest in independent cohorts and the benchmark protocol before making any accuracy statement. Preserve the honesty of the current report while correcting the code and documentation that do not yet match it.

---

*Skipped by design: no test suite, build, browser session or deployment run was executed; no dynamic verification of runtime counts, CI green status or container build was possible under the read-only mandate. Residual risk: the working tree contains 628 pre-existing changed entries, so any line reference describes this snapshot, not necessarily a clean checkout. The two report figures whose raster images could not be visually inspected were assessed through their captions and surrounding prose.*
                           �mypyc.ir.opsr   r   r   �mypyc.ir.rtypesr   r   r	   r
   �mypyc.primitives.registryr   r   �raise_exception_op�set_sto