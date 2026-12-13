# APK central-route integration report

**Date:** 2026-12-13
**Verdict:** **Complete — APK is a genuine first-class central route.** The reviewed
v0.3.0 candidate is discovered, evaluated, persisted, verified and displayed by the
same central machinery as every other route. It resolves as a **provisional Tier 2,
report-only** winner, not a quality-approved model. No quality gate was lowered, no
evidence was fabricated, and no APK execution was introduced.

- **Base:** `main` @ `a86f6dc0d281d44e6ed77addc8b97ebe70b7b197`
- **Branch:** `feat/apk-central-route`
- **Implementation commits:** `91078bc` (discovery/selection), `dd3ae98`
  (execution), `6871252` (dashboard), `a0c86c6` (regression tests), `a36ba12`
  (mypy narrowing), `8f08377` (dedicated-vs-central test expectations), `7106b8b`
  and this report (documentation).
- **PR:** https://github.com/ibr3himkhaled/MalGuard-AI/pull/81 — open against
  `main`, not merged.

## 1. Root cause

APK inference already worked, but it was bolted onto the executor as a dedicated
capability. The central model-selection layer discovered only production sidecars
under `models/`, had no `apk` route, never persisted an APK selection, never
recorded an APK verification cell, and the matrix therefore exposed 18 routes and
54 cells. The dashboard fell back to the dedicated-capability overlay, so APK was
never shown as a centrally selected route even though it scored uploads.

The reviewed candidate lives outside `models/` (`experiments/apk_candidate_v0.3.0.*`),
so discovery, provenance, selection, verification and dashboard had to learn about
it without copying it into the production registry or inventing a second APK route.

## 2. What changed

| Area | File(s) | Change |
|---|---|---|
| Discovery/provenance | `malguard/ml/apk_candidate.py` (new) | Finds the reviewed pair under `MALGUARD_MODEL_DIR`, the configured experimental root, `<experimental_root>/apk_candidate/v030`, and the source tree. Derives provenance from reviewed sidecar facts only: artifact SHA-256, 4,556-name feature-schema digest, `schema_id=apk_lamda_v030`, `worst_evidence_class=C`, `validation={mcc, false_positive_rate}`. Refuses a hash/profile mismatch. |
| Selection | `malguard/ml/model_selection.py` | `apk` is a route; candidate resolution delegates to the APK adapter; `CandidateEvaluation.artifact_path` carries the resolved artifact; a candidate that records an FPR but no validation recall now **fails** the recall gate (provisional Tier 2) instead of passing silently; a read-only `models/` mount is tolerated. |
| Matrix | `malguard/ml/unified_matrix.py` | Merges the APK sidecar into the matrix and records the artifact location. |
| Verification | `malguard/ml/verification.py` | `_verify_apk_cell` loads the selected artifact, checks the schema/feature count and runs a CSR sparse smoke inference (never a dense conversion). |
| Execution | `malguard/execution/{executor,pool,worker}.py` | Executor resolves `resolve_for_inference("apk")` and passes the selection (including `artifact_path`) to the pool; the worker loads exactly that artifact and fails closed on a missing file or hash mismatch. |
| Model identity | `malguard/mobile/{apk_inference,apk_model_loader}.py`, `src/mobile/` mirrors | Model/version/feature count are derived from the loaded handle; the pinned profile set is unchanged; mirrors are byte-identical. |
| Dashboard | `malguard/dashboard/presentation.py` | `apk` is a central route; the dedicated overlay applies only when no central route exists, so central selection wins. |
| Documentation | `malguard/core/capability_registry.py`, `malguard/ml/compatibility.py`, `docs/architecture/APK_ANALYSIS_FLOW.md` (+ package copy), `docs/reports/MALGUARD_THREE_ALGORITHM_ROUTE_COVERAGE_REPORT.md` | Corrected the stale "inactive" claim, the 4,561/4,556 contract wording, the historical 18-route scope, and the known limits. |
| Tests | `tests/unit/test_ml/test_apk_central_route.py` (new) and updated matrix/selection/dedicated/e2e/presentation tests | Regression coverage for discovery, provenance, gate failure, artifact resolution, fail-closed worker load and CSR verification. |

The APK inference path itself is untouched: official LAMDA extraction (apktool
2.9.3), the frozen 4,561 → 4,556 projection, `scipy.sparse.csr_matrix` input,
XGBoost margin → sigmoid at threshold 0.25.

## 3. Selected identity

| Field | Value |
|---|---|
| Route | `apk` |
| Candidate | `apk/XGBoost/apk_candidate@v0.3.0` |
| Algorithm | XGBoost |
| Artifact SHA-256 | `fef1fe358f01d2a1dbe76f9780ec2d94da7b7fb4e299b334bd3b6f200e4607b3` |
| Sidecar SHA-256 | `010107af9cdecf084a2caa7b5e010bb82e3ca11de961d7c7afbefc5761e380a5` |
| Schema | `apk_lamda_v030`, feature-schema digest `4d63e07c2006e448db1f3ba2994bdac8d8f56ba227b149c415e430299b9ff61c` |
| Features | 4,556 |
| Threshold | 0.25 |
| Evidence | `provisional`; selection status `degraded`; tier `provisional` |
| Enforcement | requested `full_enforcement`, **effective `report_only`**, `enforcement_eligible=false` |
| Gate failure | `validation recall is not recorded, so the recall quality gate cannot be passed` |

## 4. Before / after

| Surface | Before | After |
|---|---|---|
| Central matrix | 18 routes, 54 cells | **19 routes, 57 cells** (XGBoost 19 candidates, Random Forest 18, LightGBM 18) |
| APK in matrix | absent | XGBoost cell `SELECTED`; RF and LightGBM cells `UNAVAILABLE` with `no candidate registered for this cell` — no fabricated rows |
| Selection quality | 18 routes, no APK record | `{quality_approved: 12, provisional: 2, insufficient_evidence: 6, with_problems: 2, total: 19}` |
| Persisted selection | none for `apk` | `apk_candidate` 0.3.0, XGBoost, policy `3.0.0`, provisional/degraded |
| Dashboard Android card | dedicated overlay only | `ml_route=apk`, `ml_state=selected`, `ml_candidate=apk_candidate`, `ml_version=0.3.0`, `evidence_class=provisional`, `effective_enforcement_mode=report_only`, `experimental=true` |

## 5. Integrity and inference evidence

- Verification manifest (`docs/reports/ROUTE_ALGORITHM_VERIFICATION_MANIFEST.json`,
  environment-generated, not committed): **57 records, 55 with a candidate, 2 empty
  cells, 55 verified, 0 failed**. The APK XGBoost record: `load_success=true`,
  `schema_match=true`, `inference_success=true`, `feature_count=4556`, artifact
  digest above.
- The verification smoke input is a synthetic CSR matrix of shape (1, 4556);
  absent features stay absent. Raw XGBoost boosters cannot consume the generic
  pandas/dense frame, so no dense conversion is performed.
- The worker is fail-closed by construction: a job with no central selection
  raises `no central APK inference selection`; a missing artifact/sidecar raises
  `selected APK artifact/sidecar is missing`; the loader rejects a mixed or
  unrecognized artifact/sidecar pair.
- **Not executed:** end-to-end scoring of a real APK in this environment. There is
  no JRE on this host, so apktool extraction cannot run here. What was verified is
  the full selected-artifact path up to and including model scoring on a CSR row.

## 6. Tests and CI

Executed locally with the reviewed artifacts staged:

- `622 passed, 1 skipped` — execution, API, presentation, model selection, matrix,
  manifest, APK central route and parity suites.
- `835 passed, 40 skipped` — APK CSR inference, LAMDA parity and analyzer suites.
- `15 passed` — `tests/unit/test_dedicated_inference.py` (dedicated capabilities
  still yield to the central APK route; `script` stays dedicated).
- Focused re-run after the documentation changes: `113 passed, 1 failed` and
  `43 passed`. The single failure is **pre-existing and local-only**:
  `test_capability_routing.py::TestReportShowsRealCapability::test_the_report_includes_evaluation_coverage_with_evidence_classes`
  asserts the literal `"evidence C"`, while the report generator emits an
  `"Evidence class"` table with a `C` cell. It reproduces unchanged at base
  `a86f6dc` when model artifacts are present; CI skips it without artifacts. It is
  not caused by this work and was not modified.

CI: every CI job, the quality gate, the combined coverage gate, CodeQL (both
languages) and Graphify passed on implementation head `8f08377`; the documentation
commits after it are text-only and re-ran the same jobs (see the PR checks). The
frontend React job passed in CI; the local frontend build was not run because the
worktree has no `node_modules`.

## 7. Phase 6 review — feature coverage and evidence handling

- **Contracts are distinct.** The APK model consumes 4,556 LAMDA BoW features; the
  universal 231-feature EMBER contract is *not* the APK model input. The analyzer
  adds its own observation keys beside the universal contract, declared in
  `APK_STATIC_FEATURE_NAMES`.
- **Policy-filled values are not measurements.** Permissions, components, SDK
  levels, `has_dex` and `has_native_code` are recorded through `defaults_out` when
  they come from policy rather than the file. Verified on a real reference APK:
  `min_sdk=33`, `target_sdk=36`, `has_dex=true`, `has_native_code=true` were real
  measurements, not defaults.
- **Two observation fields are structurally zero (pre-existing, dispositioned, not
  changed).** `num_api_calls` always returns 0 because androguard's `get_dex()`
  returns raw bytes and the helper expects a DEX object; `num_intents` always
  returns 0 because `get_intent_filters("activity", "main")` passes `"main"` as a
  component name. Confirmed on `Auditor.apk` (0 and 0, with 2 activities and 2
  receivers that do declare filters). Neither is a model input, a gate signal or
  an enforcement input. Changing them would silently reinterpret previously
  stored evidence and risk scores across unrelated analyses, so they are
  documented instead of rewritten.
- **Extraction is bounded and fails closed.** The official extractor enforces
  APK size/ZIP limits, apktool runs as a supervised child process with a timeout,
  and any missing asset or parse failure yields an explicit failure — never a
  fabricated probability.

## 8. Phase 8 review — evaluation and evidence integrity

- **Test metrics never drive selection.** The sidecar carries `test_metrics`
  (MCC 0.921, recall 0.915, FPR 0.011) and `per_year_test`, but provenance and the
  quality gates read only reviewed validation facts: `val_mcc=0.9338` and the
  external F-Droid benign `fdroid_fpr=0.008`. A test asserts this separation.
- **The gate correctly fails closed.** Because no validation *recall* is recorded,
  the recall gate cannot pass and the candidate is provisional Tier 2, degraded,
  report-only. This is the honest state, not a downgrade.
- **Temporal drift is recorded and limits the claim.** Per-year test recall falls
  0.949 (2022) → 0.776 (2023) → 0.577 (2024) → 0.174 (2025). Benign FPR stays
  ≈0.9–1.4%. The candidate was trained/tested on LAMDA and has no independent
  modern-malware recall study, so it is not quality-approved and must not be
  enforced.
- **The sidecar's top-level `model_sha256` is the preserved original
  (`ee9cd1f4…`).** The active artifact differs (`fef1fe35…`) only by the added
  `feature_names` attribute; provenance records the active digest and the loader
  rejects any mixed pair. Nothing was re-hashed to hide the divergence.
- **No artifact or evidence was deleted.** The preserved originals, sidecars,
  historical reports and the untracked evidence remain in place.

## 9. Deployment configuration

- Discovery roots: `MALGUARD_MODEL_DIR` (default `./models`),
  `MALGUARD_EXPERIMENTAL_MODEL_DIR` (default `<model_dir>/../experiments`),
  `<experimental_root>/apk_candidate/v030`, and the source-tree `experiments/`.
  **No new environment variable was added.**
- Supply the reviewed pair (`apk_candidate_v0.3.0.json` + `.joblib`) in one of
  those roots. `docker-compose` already mounts `./models` and `./experiments`
  read-only; a read-only `models/` mount is tolerated (the computed selection is
  served from memory).
- APK scoring additionally needs `experiments/apk_lamda_parity` with its official
  sources (`feature_mapping.csv`, `vocabulary_selected.txt`,
  `SmallCasePScoutPermApiDict.json`), `tools/apktool.jar`, and a JRE
  (`MALGUARD_JAVA`/`JAVA_HOME` or `java` on PATH). The Docker image ships none of
  these and does not install a JRE, so a container that is given the model pair
  but not these assets **selects the route but cannot score**; the failure is
  explicit and fail-closed, leaving APK on static analysis.
- Inference availability is gated by a real verification record generated in that
  environment. The manifest is environment-specific and intentionally not
  committed. Where it is absent, the route is discovered and can be selected as a
  provisional winner, but `resolve_for_inference` returns nothing.
- Enforcement is unchanged: `report_only`, `enforcement_eligible=false`.

## 10. Known limitations

1. Provisional/report-only, not quality-approved: no validation recall, LAMDA-only
   population, recall collapses on later test years, no independent modern-malware
   recall study.
2. Only an XGBoost APK candidate exists; the RF and LightGBM cells are explicitly
   `UNAVAILABLE` rather than invented.
3. No real-APK scoring was run here (no JRE); verification used a CSR smoke row.
4. Deployment must supply the model pair, LAMDA sources/apktool/JRE and a
   verification manifest, or APK stays static-analysis-only.
5. The two structurally-zero observation fields in section 7 remain as documented
   pre-existing limits.
6. `.doc`/`.xls` legacy remediation and the evidence-explorer work live in their
   own worktrees and are untouched here; `.planning/` and `experiments/` are not
   committed.
