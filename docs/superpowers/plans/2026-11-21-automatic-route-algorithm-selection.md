# Automatic Route and Algorithm Selection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task (subagents are forbidden for this task). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Upload a file, let MalGuard detect its route, automatically select the best of RF/XGBoost/LightGBM for that route from genuine comparable evidence, and analyse it — with no manual route or algorithm choice.

**Architecture:** A persisted verification manifest proves all 54 combinations can load and execute; a two-tier per-route ranking policy chooses one automatic winner (provisional when all gates fail); the engine falls back transparently only to another verified candidate on the same route; the GUI becomes a read-only view of backend decisions.

**Tech Stack:** Python 3 / FastAPI / scikit-learn, XGBoost, LightGBM; React + TypeScript frontend; pytest.

**Spec:** `docs/superpowers/specs/2026-11-21-automatic-route-algorithm-selection-design.md`

## Global Constraints

- Do NOT commit, stage, reset, revert, stash, clean, or discard; preserve all pre-existing dirty state.
- Do NOT use subagents.
- Keep all 18 production routes and all 54 route × algorithm combinations. No removal, hiding, merging, renaming, or retirement.
- No manual route or algorithm selection in the user workflow; the GUI must not ask for either.
- No global algorithm winner, no hardcoded winners, no selection by artifact size/load speed/candidate count/existence alone.
- No fabricated datasets, models, metrics, validation, counters, or GUI status. A smoke test proves technical execution only, never accuracy.
- Do not claim a quality-failing or provisional candidate is validated or approved.
- Keep frozen thresholds and report-only enforcement semantics intact.
- Verification must run sequentially, one artifact loaded at a time, and invalidate on artifact digest or feature-schema change.

## Review Focus

- A route whose three candidates were evaluated on different dataset/split fingerprints: must be marked incomparable and get a documented deterministic provisional selection, not a MCC-based "winner" claim. Test: Task 2 + Task 3 comparability tests.
- A route where all three candidates fail quality gates (e.g. `docm_ooxml`): must still have a winner, marked degraded/provisional with exact failures and an insufficient-evidence statement. Test: Task 3 degraded-winner test.
- A selected artifact that fails at execution time: must retry only same-route verified candidates, disclose algorithm actually executed, exact failure, and audit event. Test: Task 4 fallback disclosure test.
- A stale manifest after a retrain or schema change: must be reported as stale and never presented as proof of availability. Test: Task 1 invalidation test.
- The 18/18/18 availability figures: must be derived from manifest evidence and route inventory, not from database record counts or artifact existence. Test: Task 2 counters test.

---

### Task 1: Persisted verification manifest

**Files:**
- Create: `malguard/ml/verification.py`
- Create: `scripts/verify_route_algorithm_execution.py`
- Create: `tests/unit/test_ml/test_verification_manifest.py`
- Create: `docs/reports/ROUTE_ALGORITHM_VERIFICATION_MANIFEST.json` (generated)

**Interfaces:**
- Consumes: `ModelRegistry.load(name, version) -> ModelRecord | None`; `ModelRecord.predict/predict_proba`; `PRODUCTION_ROUTES`, `PRIMARY_ALGORITHMS`, `build_matrix()`.
- Produces: `VerificationRecord` dataclass with fields `route, algorithm, candidate_id, candidate_version, artifact_sha256, schema_id, feature_count, schema_match, load_success, inference_success, verified_at, failure_reason`; `load_manifest(path=None) -> VerificationManifest`; `VerificationManifest.record(route, algorithm) -> VerificationRecord | None`; `VerificationManifest.is_stale(matrix) -> bool`; `record_fallback_event(event: dict) -> None` writing JSONL to the resolved data dir; constant `MANIFEST_PATH`.

- [ ] **Step 1: Write the failing test**

Test that a synthesized manifest with 54 rows and matching artifact digests/schema ids yields `is_stale() is False`, that changing one digest makes it stale, and that `record('zip','XGBoost')` returns that row. Add a test that `verify_candidate_execution(...)` on one real candidate returns `load_success=True, inference_success=True, schema_match=True` and that its smoke input is described as smoke evidence (never accuracy).

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/unit/test_ml/test_verification_manifest.py -v`
Expected: FAIL, module not found.

- [ ] **Step 3: Implement the manifest module**

`verify_candidate_execution(model_dir, route, algorithm, candidate_meta)` loads one artifact with `ModelRegistry.load`, checks sidecar `feature_names` against the estimator's `n_features_in_`/`feature_names`, builds a neutral schema-shaped vector from those exact names, calls `predict` and `predict_proba` where available, and returns a `VerificationRecord` with the exact exception text on failure. `load_manifest` reads JSON with a schema version and returns the manifest object; `is_stale` compares recorded artifact digests and feature-schema hashes with those in `build_matrix()` cells. Never invent evaluation data or metrics.

- [ ] **Step 4: Implement the sequential CLI script**

`scripts/verify_route_algorithm_execution.py` iterates `build_matrix().cells` in order, calls `verify_candidate_execution` once per cell, drops references after each cell, writes the manifest atomically with a schema version and UTC timestamp, prints a summary of successes/failures, and exits non-zero on any failure.

- [ ] **Step 5: Run the script to generate the real manifest**

Run: `.venv\Scripts\python.exe -X utf8 scripts/verify_route_algorithm_execution.py`
Expected: 54 rows, 54 successes, no failures. If any fail, record exact reason in the manifest and report it; do not fabricate success.

- [ ] **Step 6: Run tests**

Run: `pytest tests/unit/test_ml/test_verification_manifest.py -v`
Expected: PASS.

### Task 2: Truthful matrix fields and counters

**Files:**
- Modify: `malguard/ml/unified_matrix.py` (`MatrixCell`, `MatrixReport.summary`, `build_matrix`)
- Modify: `malguard/dashboard/presentation.py`
- Modify: `malguard/api/routes/models.py`
- Modify: `frontend/src/lib/types.ts`
- Test: `tests/unit/test_ml/test_unified_matrix.py`, `tests/unit/test_presentation.py`, `tests/unit/test_model_selection/test_api.py`

**Interfaces:**
- Consumes: `VerificationManifest` from Task 1.
- Produces: `MatrixCell.technical_availability: bool`, `verification_status: str`, `verification_timestamp: str | None`, `verification_failure: str`, `evaluation_cohort_id: str`, `comparison_status: str`; `MatrixReport.summary()` keys `compatible_routes` (technical only), `technically_available_routes`, `production_routes`, `model_route_combinations`, plus existing truthful counts.

- [ ] **Step 1: Write the failing tests**

Assert: `compatible_routes == technically_available_routes == production_routes == model_route_combinations == 18` per family when the manifest verifies all cells; `selected_routes` sums to 18 across families; `validated_routes` and `candidate_records` remain their genuine unequal values; a stale manifest forces `verification_status == "stale"` and `technical_availability is False`. Assert `capabilities.algorithms` equals the matrix summary and is not a second recount.

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/unit/test_ml/test_unified_matrix.py tests/unit/test_presentation.py tests/unit/test_model_selection/test_api.py -q`
Expected: FAIL on new fields/counts.

- [ ] **Step 3: Implement matrix fields and summary**

Add fields to `MatrixCell`; in `build_matrix`, join each cell to the manifest and compute `evaluation_cohort_id` from `(dataset_fingerprint, split_fingerprint)` and `comparison_status` across the three families of a route. In `summary()`, define `compatible_routes` from `technical_availability` only; no quality threshold.

- [ ] **Step 4: Propagate to presentation and API**

Map the new summary keys into `capabilities.algorithms` and `capabilities.matrix_algorithms`; keep `other_algorithms` behaviour. Ensure `/models/matrix`, `/models/algorithms` and `/ui/bootstrap` expose the new fields.

- [ ] **Step 5: Run tests**

Run: same command as Step 2. Expected: PASS.

### Task 3: Automatic two-tier champion per route

**Files:**
- Modify: `malguard/ml/model_selection.py`
- Test: `tests/unit/test_model_selection/test_automatic_champion.py`

**Interfaces:**
- Consumes: manifest availability, `evaluation_cohort_id`, `comparison_status`.
- Produces: `SELECTION_POLICY_VERSION` bumped; `CandidateEvaluation.technical_available: bool`, `cohort_id: str`; `SelectionRecord.selection_tier` (`"quality_pass" | "provisional"`), `selection_status` (`"active" | "degraded"`), `quality_gate_failures: list[str]`, `comparison_status: str`, `ranking_policy_version: str`; `_compare_candidates(a, b) -> int`; `ModelSelectionManager.evaluate_candidates(route) -> RouteSelection` selecting exactly one winner; `ModelSelectionManager.recalculate_all() -> dict[str, SelectionRecord]`.

- [ ] **Step 1: Write failing tests**

Cover: (a) Tier 1 candidate beats Tier 2 regardless of MCC; (b) comparable cohort beats higher MCC from incomparable cohort; (c) evidence quality/sample-size ordering beats raw MCC when evidence is materially weaker; (d) all-gates-fail route gets one provisional/degraded winner with exact gate failures and the insufficient-evidence sentence; (e) two routes can have different winning algorithms; (f) a stale policy version is recomputed on next evaluation; (g) `recalculate_all()` returns 18 winners.

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/unit/test_model_selection/test_automatic_champion.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement ranking and selection**

Add new fields with safe defaults for old persisted records. Rewrite `_compare` as `_compare_candidates` implementing the documented order: tier, comparability, evidence class, evidence adequacy (sample size/class balance/limitations), MCC → recall → FPR → precision → PR-AUC → ROC-AUC, active, version, name. `evaluate_candidates` ranks quality-pass candidates first, then technically available failing candidates; persists the single winner with truthful reason. `_restore_recorded` refuses stale policy versions. `recalculate_all()` clears caches and re-persists winners.

- [ ] **Step 4: Fix stale selection reason copy**

Replace the "highest validation accuracy" wording with text matching the actual comparator; ensure provisional reasons never say validated/approved.

- [ ] **Step 5: Run tests**

Run: Task 3 Step 2 command plus `tests/unit/test_model_selection/test_three_algorithm_coverage.py`. Expected: PASS, 18 winners.

### Task 4: Transparent same-route execution fallback

**Files:**
- Modify: `malguard/ml/engine.py`
- Modify: `malguard/common/types.py` (MLResult fallback metadata)
- Modify: `malguard/execution/executor.py` (result payload disclosure)
- Test: `tests/unit/test_execution/test_automatic_fallback.py`

**Interfaces:**
- Consumes: `ModelSelectionManager.evaluate_candidates` ranked candidates, `VerificationManifest.record`.
- Produces: `MLEngine.predict(..., allow_fallback: bool = True)`; `MLResult.fallback: dict | None` with keys `original_algorithm, original_candidate, executed_algorithm, executed_candidate, reason`; `record_fallback_event` audit from Task 1.

- [ ] **Step 1: Write failing tests**

Simulate a selected artifact raising on load or predict; assert the engine retries only candidates of the same route and verified in the manifest, returns the executed candidate in `MLResult.model_name`, sets `fallback` with original/executed/reason, and writes one audit event. Assert that when no verified same-route candidate remains, the engine raises the original failure (no cross-route/other-family substitution).

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/unit/test_execution/test_automatic_fallback.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement fallback in the engine**

On load/schema/predict failure, resolve the next verified same-route ranked candidate, retry once per candidate in order, and attach truthful fallback metadata to `MLResult`. Log and append an audit event with original selection, executed candidate, and exact failure. Never alter the persisted automatic winner because of a transient runtime fallback.

- [ ] **Step 4: Expose disclosure in results**

Ensure `AnalysisResult`/API payload includes the `MLResult.fallback` dict when present, so the UI can display which algorithm actually produced the result.

- [ ] **Step 5: Run tests**

Run: Task 4 Step 2 command. Expected: PASS.

### Task 5: GUI as read-only automatic view

**Files:**
- Modify: `frontend/src/pages/Models.tsx`
- Modify: `frontend/src/pages/About.tsx`
- Modify: `frontend/src/lib/types.ts`
- Test: `npm run typecheck`, `npm run lint`, `npm test -- --run`, `npm run build`

**Interfaces:**
- Consumes: backend matrix/bootstrap fields from Tasks 2–4.
- Produces: no manual selection controls; coverage panel; winner/warning display.

- [ ] **Step 1: Update types and remove mutation UI**

Remove `selectMutation`, `verifyMutation`, Select and Verify buttons and their feedback state from `Models.tsx`. Keep `api.models.selectAlgorithm`/`verifyCandidate` in the client only if other non-GUI tests require them; never render them in the workflow.

- [ ] **Step 2: Render truthful automatic view**

Add an "ML Route Coverage" panel showing backend-derived 18/18/18 for Production Routes, Technically Available Routes, Model-Route Combinations. Show per-route automatic winner with tier, quality-gate failures, validation status, comparison status, and degraded warnings. Keep Selected/Compatible/Validated/Candidate counters with their corrected definitions.

- [ ] **Step 3: Rebuild and verify frontend**

Run: `npm --prefix frontend run typecheck`, `npm --prefix frontend run lint`, `npm --prefix frontend test -- --run`, `npm --prefix frontend run build`
Expected: all pass; new bundle emitted.

### Task 6: End-to-end verification and live smoke test

**Files:**
- Create: `tests/unit/test_api/test_automatic_workflow_e2e.py`
- Modify: `tests/unit/test_model_selection/test_three_algorithm_coverage.py` if needed
- Test: all of the above

**Interfaces:**
- Consumes: everything from Tasks 1–5.

- [ ] **Step 1: Write end-to-end tests**

Assert: uploading representative ZIP/PDF/ELF/DOCX/MSI samples yields automatic route detection; each detected route has a persisted automatic winner among its three candidates; the winner executes; the response names the algorithm actually used; no endpoint in the normal workflow asks for route/algorithm choice. Assert all 54 manifest rows exist and all 18 routes have one winner.

- [ ] **Step 2: Run targeted and broader tests**

Run: `pytest tests/unit/test_model_selection tests/unit/test_ml/test_verification_manifest.py tests/unit/test_execution/test_automatic_fallback.py tests/unit/test_api/test_automatic_workflow_e2e.py tests/unit/test_presentation.py -q`
Run: broader `pytest tests/unit -q` and compare failures with the known 15 pre-existing SSR assertions.
Expected: new tests pass; no new failures beyond the documented pre-existing set.

- [ ] **Step 3: Live server and GUI smoke test**

Restart the detached Uvicorn server with the isolated data dir, open `/login`, verify `/api/v1/ui/bootstrap` reports 18/18/18 coverage, one automatic winner per route, and the rebuilt frontend bundle. Confirm no user-facing route/algorithm selector is rendered.

- [ ] **Step 4: Report results**

Summarise what was implemented, exact test commands and results, the manifest timestamp, and any genuine limitations (never fabricate success).

## Self-review

- Every spec section A–G and refinement 1–4 maps to Tasks 1–6.
- No commit steps: Global Constraints forbid them.
- Native execution only: subagents forbidden.
- Interfaces named consistently across tasks: `VerificationRecord`, `VerificationManifest`, `technical_availability`, `selection_tier`, `selection_status`, `MLResult.fallback`.
