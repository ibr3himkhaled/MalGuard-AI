# MalGuard — three-algorithm route coverage: design

## Problem
Selection is candidate-driven: an algorithm absent from a route disappears from the UI instead of
appearing as an explicit state. Selection ranks on validation accuracy, not the required
recall/FPR/MCC policy. Inference never consults the selection manager. Archive routes still select
legacy Logistic Regression. There is no reproducible all-routes training workflow.

## Architecture

### 1. Complete matrix (new `malguard/ml/unified_matrix.py`)
- `PRIMARY_ALGORITHMS = ("Random Forest", "XGBoost", "LightGBM")` — exactly three.
- `MatrixCell` carries every column required by the deliverable CSV: route, algorithm, candidate id,
  version, training/evaluation status, dataset/split/schema fingerprints, all metrics, counts,
  artifact digest, selected flag, selection reason.
- `build_matrix()` iterates the dynamic route inventory × the three families. For each cell it picks
  the current (highest-version) candidate; older versions are history, never extra coverage. Missing
  candidates become `UNAVAILABLE` or `INSUFFICIENT_DATA` — never silently dropped.
- `summary()` derives family counts from the matrix; `legacy_baselines()` reports non-primary
  algorithms separately (never a fourth family).

### 2. Selection policy v2 (`malguard/ml/model_selection.py`)
- Bump `SELECTION_POLICY_VERSION` to `2.0.0`.
- Gates: trustworthy evidence → recall floor → FPR ceiling → MCC → macro F1 → balanced accuracy →
  PR-AUC/ROC-AUC → validation accuracy → operational performance → deterministic tie-break.
- Validation metrics only; test metrics never influence selection.
- Dynamic `discover_routes()` = union of configured routes and sidecar-discovered routes.

### 3. Training workflow (`malguard/ml/training/unified_route_trainer.py`)
- Discovers feature-ready route datasets (npz/jsonl). Uses the dataset's own split and groups by
  SHA-256/family/publisher where present. Same X/y/groups/split for all three estimators.
- Trains RF, XGBoost, LightGBM with fixed seeds and comparable budgets. Computes the full metric
  set, model size, training duration, batch throughput and single-sample p50/p95 latency.
- Writes one artifact+sidecar per route×algorithm, `report_only=True` and `experimental=True`
  (preserves current enforcement). Failure isolation and resume are per candidate.
- Routes with no feature-ready dataset produce a documented `INSUFFICIENT_DATA` cell, not a fake model.

### 4. Inference integration (`malguard/ml/inference.py`)
- `InferenceService` resolves the recorded selection for the route and passes the selected
  `model_name`/`model_version` to `MLEngine.predict`, subject to the existing active/enforcement
  gates. A `selection_metadata()` accessor reports what inference actually used, so the GUI's
  selection and the inference record cannot diverge.

### 5. API + GUI
- `GET /api/v1/models/matrix` exposes the full matrix; `/algorithms` derives counts from it.
- Models page renders a route × {RF, XGB, LGBM} matrix with explicit states and real metrics, keeps
  version history separate, and has no user-facing algorithm picker.

## Non-goals
- No new user accounts, no dataset downloads, no malware execution, no change to auth/enforcement.
- Historical artifacts are preserved; nothing is deleted.
