# Design: Model Selection Manager — per-format AI model selection

**Status:** awaiting human approval (brainstorming hard gate). Nothing in `malguard/`, `models/`, or `tests/` is built yet.

## Intent and why

MalGuard's Models page mixes ML algorithm families, format-specific candidates, historical versions, retired models, training-time metrics, and activation states into one grid that reads as if they were the same thing. There is no central authority that decides *which* algorithm and artifact answers *which* file format. Production inference resolves an active model per `target_analyzer`, but selection is implicit (deployment activation), not a documented per-format decision backed by comparable evidence.

Goal: MalGuard recognizes exactly three algorithm families (Random Forest, XGBoost, LightGBM), and each production format route has an independent, persisted, deterministic selection record whose winner is actually used by inference.

## Goals

1. Exactly three supported algorithm families: Random Forest, XGBoost, LightGBM.
2. One `ModelSelectionManager` that discovers compatible candidates per route, validates them, compares them on validation evidence only (never test-set leakage), and selects the best eligible candidate independently per route.
3. Selection persisted and deterministic across restarts.
4. Production inference (`executor._predict`) resolves the selected candidate from the manager and uses it — the GUI selection matches the serving selection.
5. GUI shows exactly three algorithm-family cards, a per-route selection table, per-route algorithm comparison, version history, and clear status labels. No fabricated global metrics, no historical candidates as separate algorithms, no misleading activation controls.
6. Existing artifacts, datasets, schemas, thresholds, activation states, and enforcement modes are untouched.
7. Tests cover selection-to-inference end to end; no existing assertions weakened.

## Non-goals

- Retraining every model. Existing sidecars' recorded validation metrics are the evidence.
- DB schema changes / Alembic migrations. Persistence uses one JSON file in `models/`.
- Changing route enforcement modes (report-only vs full) as a side effect of selection.
- Reintroducing retired formats (RTF/ODF) or retired universal models as scoring models.

## Constraints

- Do not commit anything; do not reset/revert unrelated uncommitted work; no destructive git ops.
- Do not delete model artifacts, datasets, or weaken existing tests.
- Exactly three algorithm families in the GUI and API.
- Selection must be reproducible: same candidates, evidence, policy → same winner.
- A candidate failing artifact/contract verification is ineligible.
- Test-set rows must never influence selection (honor `training/selection.py` guard).
- Manual admin override allowed, but automatic selection remains the default.
- Authorization, validation, and audit logging preserved on new endpoints.

## Approaches considered

**A (chosen):** Add `ModelSelectionManager` wrapping the existing registry, compatibility matrix, routing rule, and sidecar validation metrics. Persist selections in `models/route_selections.json`. Wire `executor._predict` to resolve the selected candidate. Add API endpoints to the existing `models` router. Rewrite `models.html` into the five required sections.

**B (rejected):** DB-backed persistence with new SQLAlchemy tables + Alembic migrations. Adds migration risk and more code for a single-process deployment; generation-counter refresh would need extending.

**C (rejected):** Full rewrite of registry/routing/inference/GUI. Highest risk; breaks existing analysis paths and contradicts the "do not destroy existing model work" constraint.

## The how (decisions)

### 1. New component: `malguard/ml/model_selection.py`

`class ModelSelectionManager` with methods:
- `discover_routes()` — authoritative production route inventory from `compatibility.MODEL_COMPATIBILITY` minus `universal` (retired) plus the routes the executor actually serves (pe, pdf, elf, msi, zip, rar, sevenzip, tar, gzip, docx_ooxml, docm_ooxml, xlsx_ooxml, xlsm_ooxml, powerpoint_ooxml, legacy_office, legacy_word, legacy_powerpoint, script).
- `discover_candidates(route)` — all production sidecars whose `target_analyzer == route` and that pass discovery (name shape, artifact present, hash bound, capability valid).
- `evaluate_candidates(route)` — read each candidate's sidecar validation metrics (from `evaluation_report.validation`/`validation_metrics`/`metrics.validation`, never test), compute eligibility (capability match to route format, artifact/contract verified, evidence sufficiency), rank by validation accuracy (primary), MCC / Macro-F1 / ROC-AUC as tie-breakers, apply quality/safety floors when recorded (min recall, max FPR).
- `select_best_candidate(route)` — deterministic ranked winner; returns selection record.
- `activate_selection(route, candidate_id)` / override — admin-only; persisted atomically.
- `get_selection_history(route)` / `explain_selection(route)` — reason string and timestamp.
- `resolve_for_inference(route)` — returns the selected candidate's name+version+artifact digest+schema id for the engine.

Selection rule (documented, deterministic):
1. eligible = capability matches route format AND artifact/contract verified AND is active OR production-before-experimental per existing routing rule.
2. rank among eligible: validation accuracy desc, then MCC desc, then ROC-AUC desc, then semantic version asc (newer does NOT win on its own — version only breaks ties after evidence).
3. Winner = ranked[0]. If none eligible → route marked unavailable, no silent activation.

Evidence classes (from sidecar `provenance.worst_evidence_class` / `provenance.metrics[...].evidence_class`):
- A independently reproduced → `validated`
- B reproduced on original split → `validated`
- C recorded at training time only → `provisional`
- D / unsupported → `INSUFFICIENT_EVIDENCE` (ineligible to win unless only candidate, then reported as provisional with explanation)

No candidate eligible → `UNAVAILABLE`, fallback to existing behavior (no ML verdict, static analysis continues).

### 2. Persistence: `models/route_selections.json`

Single JSON object keyed by route id:
```json
{
  "pdf": {
    "selected_candidate": "pdf_candidate",
    "version": "0.3.0",
    "algorithm": "lightgbm",
    "artifact_sha256": "...",
    "schema_id": "...",
    "selection_policy_version": "1.0.0",
    "selection_reason": "highest validation accuracy among eligible candidates",
    "selected_at": "2026-11-20T...Z",
    "override": null,
    "evidence_class": "C"
  }
}
```
Written atomically (temp + os.replace) on selection/override. Read at startup and cached; survives restart. Selection history is the file itself plus an append-only `models/selection_history.jsonl` (one line per selection/override event with route, candidate, actor, timestamp, reason).

### 3. Inference integration

`executor._predict` calls `ModelSelectionManager().resolve_for_inference(route)` to get the selected candidate name+version, then `MLEngine.predict(features, model_name=..., model_version=..., target_analyzer=route)`. If no eligible candidate → existing `withheld`/`unavailable` path (no ML verdict, static analysis continues, enforcement unchanged). Traceability added to MLResult-adjacent result metadata: route, algorithm, candidate id, version, artifact digest, schema id, selection policy version.

PE keeps its subtype-aware path (win32/win64/dotnet); the manager's PE route candidates are the PE-scoped sidecars.

### 4. API (existing `malguard/api/routes/models.py` conventions, auth from `access_control.py`)

- `GET /api/v1/models/algorithms` — exactly 3 families with route counts (compatible / validated / selected counts).
- `GET /api/v1/models/routes` — authoritative production route list.
- `GET /api/v1/models/selection` — full per-route selection matrix.
- `GET /api/v1/models/selection/{route}` — one route's selection + candidates + comparison.
- `GET /api/v1/models/selection/history` — append-only history.
- `POST /api/v1/models/selection/{route}/override` — admin only, exact identity + artifact digest verification, atomic persist + generation increment.
- `POST /api/v1/models/selection/reevaluate` — admin only, re-run selection for all routes.

### 5. GUI (`models.html` rewrite)

Section A: exactly three algorithm-family cards (Random Forest / XGBoost / LightGBM) — routes with compatible candidates, routes with validated evaluations, routes where selected, availability status. No global pooled accuracy/AUC/F1.

Section B: per-route table — format, selected algorithm, selected candidate, model version, accuracy/precision/recall/f1/mcc/auc (from sidecar, blank if missing), evaluation evidence class, selection status (automatic/manual/provisional/unavailable), enforcement mode (unchanged, from sidecar `activation_policy.mode` / `report_only`).

Section C: per-route expansion showing all eligible algorithms for that format with actual evidence-backed values, winner highlighted, reason text.

Section D: version history per route — selected candidate at top, previous versions below; retired candidates no Activate button.

Section E: status labels SELECTED / ELIGIBLE / CANDIDATE / HISTORICAL / RETIRED / INSUFFICIENT_EVIDENCE / INCOMPATIBLE / UNAVAILABLE.

### 6. Tests: new `tests/unit/test_model_selection/`

- `test_discovery.py` — routes and candidates discovered correctly.
- `test_compatibility.py` — route-to-candidate compatibility, ineligible on mismatch.
- `test_selection.py` — per-route winner, different winners for different routes, deterministic, insufficient evidence, invalid artifact, contract mismatch, no eligible → unavailable.
- `test_persistence.py` — selection survives restart (file round-trip), override persistence.
- `test_inference.py` — executor uses selected candidate, traceability fields, safe fallback.
- `test_api.py` — endpoints, authorization, invalid requests.
- `test_gui.py` — three family cards, no historical-as-algorithm, status labels.

No existing tests removed or assertions weakened.

## What's left to the builder

- Write `malguard/ml/model_selection.py` (the manager).
- Wire `executor._predict` to resolve through the manager.
- Add API endpoints to `malguard/api/routes/models.py` + `access_control.py` rules.
- Rewrite `malguard/dashboard/templates/models.html`.
- Write tests under `tests/unit/test_model_selection/`.
- Run focused tests + full relevant regression; write `docs/reports/MALGUARD_INTELLIGENT_MODEL_SELECTION_REPORT.md`.
- Inspect final diff; confirm nothing committed and ML artifacts unchanged.

---

**Approval requested:** Confirm this design, and I'll implement incrementally. The one open item: the selection rule currently ranks validation accuracy first with MCC/ROC-AUC tie-breakers — the spec's "balanced selection policy for imbalanced data" is deferred to route-specific quality floors read from the sidecar's `activation_policy.criteria` when present. Is that acceptable, or should I implement a separate explicit balanced-policy branch now?
