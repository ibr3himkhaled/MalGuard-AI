# Automatic route detection and per-route algorithm champion — design

Date: 2026-11-21
Status: approved by partner (with refinements), ready to implement

## Intent and why

The user uploads a file. MalGuard detects its format, routes it to the correct
production pipeline, picks the best of three algorithms **for that route**, and
runs the analysis. The user never chooses a route or an algorithm. An earlier
iteration built an operator-facing manual selection UI; that was the wrong
architecture and is replaced here.

A second problem: the previous policy refused to select any candidate for a
route when all three failed a quality gate (`docm_ooxml`). Dataset limitations
must never remove route coverage. Such a route must still analyse, with a
provisional winner, visible warnings, and no false validation claim.

## Goals

1. Keep all 18 production routes and all 3 primary families: 54 combinations.
2. Automatic format detection and routing (already present in
   `malguard/core/analyzer_router.py`); verify it end to end.
3. Exactly one backend-managed automatic winner per route, chosen independently
   from that route's genuine, comparable evidence.
4. Two-tier policy: quality-passing candidates first; otherwise the best
   technically executable candidate, marked provisional/degraded.
5. Persisted verification manifest proving all 54 combinations load, bind to
   the route's feature schema, and execute one inference smoke test.
6. Transparent same-route runtime fallback with audit trail.
7. GUI is a read-only view of automatic decisions, availability, and truthful
   warnings/statistics.

## Non-goals / anti-goals

- No manual route or algorithm choice in the normal workflow.
- No global "best" algorithm reused across routes.
- No hardcoded winners, no selection on artifact size, load speed, candidate
  count, or mere file existence.
- No fabricated datasets, metrics, validation, counters, or GUI status.
- No promotion of a provisional/failing candidate to "validated" or
  "production approved" in any record or display.
- No removal, merging, hiding, renaming, or retirement of a route or candidate.
- No removal of the existing manual admin override API needed by other tests;
  it is simply no longer the user workflow and is no longer offered in the GUI.

## Constraints

- Leave the repository's pre-existing dirty git state untouched; no commit,
  stage, reset, revert, stash, clean, or discard.
- Do not use subagents.
- Existing frozen thresholds and report-only enforcement must not become claims
  of quality approval.
- Evidence classes are `"validated"`, `"provisional"`, `"INSUFFICIENT_EVIDENCE"`
  in this codebase; a smoke test does not change them.

## Approaches considered

Verification of the 54 combinations:

1. **Persisted manifest (chosen).** A script loads each artifact sequentially,
   binds its sidecar `feature_names` schema, runs one prediction, and writes
   per-cell evidence with a timestamp. Fast GUI, exact failure reasons,
   refreshable, never loads 54 models on page render.
2. GUI invokes `/verify` 54 times on mount — slow, client-derived, not a
   backend source of truth.
3. Verify inside `build_matrix()` on every call — always fresh but loads large
   artifacts (one RF artifact ~1.4 GB) on each page render. Rejected.

Selection policy:

- Keep the current all-or-nothing gate — rejected: leaves routes without an
  automatic winner.
- Two tiers with comparability check and deterministic provisional fallback —
  chosen.

## Design

### A. Automatic route detection

`malguard/core/analyzer_router.py` already resolves an analyzer from structural
validation (`validation.file_type`); `malguard/execution/worker.py` uses it.
No user input exists in that path. End-to-end tests will prove
upload → detection → route for ZIP, PDF, ELF, DOCX, MSI and the rest of the
18 routes. No new detection code unless a test exposes a real gap.

### B. Fair, route-specific comparison

Every candidate evaluation already records `dataset_fingerprint` and
`split_fingerprint` in `MatrixCell`, sourced from sidecar provenance. For a
route, the three families form a **comparable cohort** only when their
`(dataset_fingerprint, split_fingerprint)` values are equal. Metrics from
different cohorts are never ranked against each other as a performance claim.

- The trainer (`unified_route_trainer.py`) must keep writing the same genuine
  dataset/split fingerprints for all three families of a route; verify this.
- `matrix` exposes a per-cell `evaluation_cohort_id` and per-route
  `comparison_status`: `comparable`, `incomparable`, or `insufficient_evidence`.
- When cohorts differ or sample evidence is absent/imbalanced, raw MCC etc. are
  reported but not used to declare a genuine winner.

### C. Ranking policy v3 (`model_selection.py`)

Input: only candidates whose artifact is verified executable by the manifest
(or whose load was proven by an equivalent in-process check in tests).

1. **Tier 1** — candidates passing all quality gates (recall, FPR, plus the
   project's existing evidence requirements).
2. **Tier 2** — technically executable but failing ≥1 gate, or without
   comparable evidence.

Within a tier, deterministic ordering:

1. Comparable evidence before incomparable evidence.
2. Evidence class (`validated` > `provisional` > `INSUFFICIENT_EVIDENCE`).
3. Evidence adequacy: validation sample size, balanced class distribution,
   recorded dataset limitations. Smaller/imbalanced/defective evidence ranks
   lower; it never outranks stronger evidence on MCC alone.
4. MCC, then recall, then FPR (lower better), then precision, then PR-AUC,
   then ROC-AUC. Missing metrics sort below recorded ones.
5. Active before inactive; then semantic version; then name/version for total
   order.

Exactly one winner per route. If all three candidates are Tier 2, the winner is
still selected and recorded as `selection_tier: "provisional"`, with
`selection_status: "degraded"`, the exact failed gates, and the explicit
sentence that there is insufficient evidence to establish a genuine
performance winner. Neither GUI nor API may phrase this as validated or
approved.

`SelectionRecord` gains: `selection_tier`, `selection_status`,
`quality_gate_failures`, `comparison_status`, `ranking_policy_version`, and
retains candidate/version/artifact identity and reason. Bump
`SELECTION_POLICY_VERSION`; `_restore_recorded` refuses stale records so the
new policy recomputes automatically.

Fix the stale `_selection_reason` text that still claims "highest validation
accuracy" while the comparator actually ranks MCC first.

### D. Persisted verification manifest

Script: `scripts/verify_route_algorithm_execution.py`.

- Iterates the 18 routes × 3 families sequentially; loads exactly one artifact
  at a time and drops references between iterations.
- For each cell: resolve candidate id/version, artifact digest, sidecar
  `feature_names`, dataset/split fingerprints; load artifact via existing
  registry helpers; build a schema-shaped smoke input from the sidecar's own
  feature names (zero/neutral values, never presented as evaluation data) or a
  real existing route sample where available; run one `predict` and one
  `predict_proba` where supported.
- Records: route, algorithm, candidate id, version, artifact sha256, schema id,
  feature count, schema match, load success, inference success, timestamp,
  failure reason. A smoke test proves technical execution only, never accuracy.
- Invalidates itself when an artifact digest or feature-schema digest changes;
  `build_matrix()` exposes stale-state so the GUI can say "verification needed".
- Output: `docs/reports/ROUTE_ALGORITHM_VERIFICATION_MANIFEST.json` (or repo
  reports dir consistent with existing reports).
- Backend: matrix cells gain `technical_availability`, `verification_status`,
  `verification_timestamp`, `verification_failure`; summary gains
  `technically_available_routes`.

### E. Counters and GUI

- `Compatible Routes` is redefined as **technical compatibility/availability**
  only: loadable + schema-bound + executed. No quality threshold in this count.
- `Production Routes`, `Technically Available Routes`, `Model-Route
  Combinations` are 18/18/18 for each family, derived from the backend matrix
  and manifest. These are separate from validation and history counters.
- `Selected Routes` remains the number of routes whose automatic winner is that
  family; totals 18 with exactly one winner per route.
- `Validated Routes` and `Candidate Records` remain truthful and unequal.
- `frontend/src/pages/Models.tsx`, `About.tsx`, `lib/types.ts`: remove the
  manual Select/Verify controls and present the automatic winner, quality gate
  warnings, degraded markers, verification evidence, and the truthful counters.
  No UI element asks the user to choose a route or algorithm.

### F. Runtime fallback

`malguard/execution/executor.py` resolves through
`selection_manager.resolve_for_inference`. If the selected artifact fails to
load or execute, resolve the next technically verified candidate **for the same
route** using the v3 ranking. The analysis result and audit log record:

- originally selected algorithm/candidate/version;
- algorithm/candidate/version actually executed;
- exact failure reason;
- explicit `fallback_applied: true` disclosure in the result payload.

Never report the fallback result as the original winner's result. If no same-
route verified candidate remains, degrade safely and record the reason; never
substitute another route or algorithm family from a different route.

### G. Tests

- `tests/unit/test_model_selection/`: comparator/two-tier policy, per-route
  independence, comparability rules, deterministic provisional winner when all
  gates fail, stale-policy recomputation.
- `tests/unit/test_verification/`: manifest schema, all 54 rows, sequential
  execution result structure, invalidation on digest/schema change.
- `tests/unit/test_execution/`: runtime fallback disclosure and audit record.
- `tests/unit/test_api/`: new matrix fields/counters and absence of manual
  selection in the public workflow.
- Frontend: typecheck, lint, unit tests, build.
- End-to-end: upload → auto route detection → automatic winner → prediction,
  with representative formats and a degraded all-fail route.

## Implementation order

1. Truthful counters/matrix fields and verification manifest (backend).
2. Ranking policy v3 and automatic winner persistence.
3. Inference fallback with disclosure.
4. API and GUI read-only views.
5. Full verification: targeted tests, broader regression, frontend checks,
   live server smoke test.
