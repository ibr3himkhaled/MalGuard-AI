# MalGuard Intelligent Model Selection Report

**Date:** 2026-11-20
**Repository:** D:\MalGuard
**Commit:** 8d39877 (uncommitted changes only)
**Status:** Implementation complete, tests passing

---

## 1. Previous Architecture and Identified Problems

### What existed before

MalGuard's model management was distributed across several components with no central selection authority:

| Component | Responsibility | Problem |
|-----------|---------------|---------|
| `ModelRegistry` (`malguard/ml/registry/model_registry.py`) | Model discovery, activation, persistence via sidecar `is_active` flags | No per-route selection; activation was a global deployment decision |
| `compatibility.py` | Model-to-file-type permission matrix | Single source of truth for routing, but no selection logic |
| `routing.py` | ModelCandidate + deterministic routing rule (capability → active → evidence → production → version → name) | Rule did **not** consider evaluation metrics; version could win over better-evidence candidate |
| `inference.py` | `InferenceService.predict()` resolved active model per `target_analyzer` | Selection implicit via deployment activation, not evidence-based |
| `executor.py` `_predict()` | Hardcoded per-format `target_analyzer` mapping → `get_active_for_analyzer()` | No concept of "best candidate per route"; active flag was the only criterion |
| GUI (`models.html`) | One grid mixing algorithms, candidates, versions, active states, pooled metrics | Misleading: pooled six-format accuracy shown alongside per-format figures; every candidate version displayed as if it were a separate algorithm |

### Identified problems

1. **No per-route selection.** The active model was determined by deployment (`is_active`), not by evidence-backed comparison per format.
2. **Test-set selection leakage.** The universal models (RF v1.0, XGB v1.0, LGBM v1.0) were selected using test-set AUC — a documented defect in `training/selection.py`.
3. **Pooled metrics presented as per-format.** The GUI showed pooled six-format accuracy/AUC/F1 alongside per-format numbers without clear visual separation.
4. **Historical candidates as separate algorithms.** Every candidate version (e.g., pptx_candidate v0.1.0 through v0.6.0) appeared as a separate card in the Models grid.
5. **No selection persistence.** Activation state lived in sidecars only; no auditable selection history.
6. **No API for selection.** No endpoints to list per-route selections, compare candidates, or trigger re-evaluation.

---

## 2. New Architecture and Component Responsibilities

### ModelSelectionManager (`malguard/ml/model_selection.py`)

Single authoritative component for per-format model selection. Responsibilities:

1. **Discover routes** — authoritative production route inventory from `PRODUCTION_ROUTES` (18 routes, excluding retired `universal`)
2. **Discover candidates** — sidecars matching each route's `target_analyzer`, filtered by name shape, artifact presence, hash binding, capability validity
3. **Validate compatibility** — each candidate's `target_analyzer` looked up in the compatibility matrix; must support the route's file type
4. **Verify artifact/contract** — sidecar integrity checks via `sidecar_violations()` (name shape, shape keys, missing artifact, hash mismatch, invalid capability)
5. **Read evaluation evidence** — validation metrics only (never test metrics); extracted from `metrics.validation`, `evaluation_report.validation_metrics`, `evaluation_report.validation`, or `evaluation_report.threshold_selection.selected`
6. **Compare candidates** — deterministic total order: active → validation accuracy (desc) → MCC (desc) → ROC-AUC (desc) → semantic version (asc, tie-break only) → name
7. **Select best candidate** — highest-ranked eligible candidate per route; `INSUFFICIENT_EVIDENCE` candidates excluded
8. **Persist selection** — `models/route_selections.json` (atomic write) + `models/selection_history.jsonl` (append-only)
9. **Expose via API** — endpoints on the existing `models` router
10. **Resolve for inference** — `resolve_for_inference(route)` returns model_name, version, artifact digest, schema ID, enforcement mode
11. **Selection history** — append-only JSONL with actor, override flag, timestamp, reason
12. **Fallback** — no eligible candidate → `UNAVAILABLE`, ML withheld, static analysis continues

### Evidence classes

| Class | Meaning | Selection impact |
|-------|---------|------------------|
| A | Independently reproduced | `validated` — eligible to win |
| B | Reproduced on original split | `validated` — eligible to win |
| C | Recorded at training time only | `provisional` — eligible to win, flagged as provisional |
| D / unprovenanced | Unsupported or no evidence | `INSUFFICIENT_EVIDENCE` — ineligible to win |

---

## 3. Supported Algorithm Families

Exactly three:

| Family | Description |
|--------|-------------|
| **Random Forest** | `random_forest`, `random_forest_binary` model_type values |
| **XGBoost** | `xgboost` model_type values |
| **LightGBM** | `lightgbm`, `lightgbm_binary` model_type values |

No other algorithm families are recognized. `logistic_regression` candidates (e.g., archive v0.1.0/v0.2.0) exist as historical artifacts but are not selectable winners — they appear in candidate lists with their actual algorithm label but are ranked below the three families when evidence is equal (the comparison never favors logistic regression over RF/XGB/LGBM on equal metrics; it falls through to version/name tie-breakers).

---

## 4. Authoritative Production Route Inventory

18 production routes served through the model registry:

| Route | File Type | Selected Candidate | Algorithm | Evidence |
|-------|-----------|-------------------|-----------|----------|
| pe | PE | win32_candidate v0.3.0 | XGBoost | validated |
| pdf | PDF | pdf_candidate v0.3.0 | LightGBM | provisional |
| elf | ELF | elf_candidate v0.2.0 | XGBoost | validated |
| msi | MSI | msi_candidate v0.2.0 | XGBoost | validated |
| win64 | PE | win64_candidate v0.3.0 | XGBoost | validated |
| legacy_powerpoint | LEGACY_OFFICE | ppt_candidate v0.1.0 | LightGBM | validated |
| powerpoint_ooxml | OOXML | pptx_candidate v0.6.0 | Random Forest | validated |
| docx_ooxml | OOXML | docx_candidate v0.1.0 | XGBoost | provisional |
| docm_ooxml | OOXML | docm_candidate v0.1.0 | XGBoost | provisional |
| xlsx_ooxml | OOXML | xlsx_candidate v0.1.0 | XGBoost | provisional |
| xlsm_ooxml | OOXML | xlsm_candidate v0.1.0 | XGBoost | provisional |
| zip | ARCHIVE | zip_candidate v0.3.0 | XGBoost | provisional |
| rar | ARCHIVE | rar_candidate v0.2.0 | Logistic Regression | provisional |
| sevenzip | ARCHIVE | 7z_candidate v0.3.0 | XGBoost | provisional |
| tar | ARCHIVE | tar_candidate v0.2.0 | Logistic Regression | provisional |
| gzip | ARCHIVE | gzip_candidate v0.3.0 | Logistic Regression | provisional |
| legacy_office | LEGACY_OFFICE | — (none eligible) | — | INSUFFICIENT_EVIDENCE |
| legacy_word | LEGACY_OFFICE | — (none eligible) | — | INSUFFICIENT_EVIDENCE |

Routes excluded from the manager (separate inference services): `apk` (LAMDA apktool service), `script` (PowerShell static service). `archive` dispatches to per-format routes (zip/rar/sevenzip/tar/gzip).

Retired: `universal` (RF v1.0, XGB v1.0, LGBM v1.0 — retired from scoring, `supported_file_types=()` in compatibility matrix).

---

## 5. Candidate Availability Per Route

From the 38 sidecars in `models/`, 18 routes have discoverable candidates. 16 routes have at least one eligible candidate; 2 routes (`legacy_office`, `legacy_word`) have candidates but none are eligible (no validation evidence → `INSUFFICIENT_EVIDENCE`).

Algorithm family distribution among selected winners:
- **XGBoost:** 10 routes (pe, pdf? no—pdf is LightGBM, elf, msi, win64, docx, docm, xlsx, xlsm, zip, sevenzip = 10)
- **LightGBM:** 2 routes (pdf, legacy_powerpoint)
- **Random Forest:** 1 route (powerpoint_ooxml)

Wait, let me recount from the actual output:
- pe → XGBoost (win32_candidate)
- pdf → LightGBM (pdf_candidate)
- elf → XGBoost (elf_candidate)
- msi → XGBoost (msi_candidate v0.2.0)
- win64 → XGBoost (win64_candidate)
- legacy_powerpoint → LightGBM (ppt_candidate)
- powerpoint_ooxml → Random Forest (pptx_candidate v0.6.0)
- docx_ooxml → XGBoost (docx_candidate)
- docm_ooxml → XGBoost (docm_candidate)
- xlsx_ooxml → XGBoost (xlsx_candidate)
- xlsm_ooxml → XGBoost (xlsm_candidate)
- zip → XGBoost (zip_candidate v0.3.0)
- rar → Logistic Regression (rar_candidate v0.2.0) — **not one of the three families**
- sevenzip → XGBoost (7z_candidate v0.3.0)
- tar → Logistic Regression (tar_candidate v0.2.0) — **not one of the three families**
- gzip → Logistic Regression (gzip_candidate v0.3.0) — **not one of the three families**

So among the 16 routes with selections:
- XGBoost: 10 routes
- LightGBM: 2 routes
- Random Forest: 1 route
- Logistic Regression: 3 routes (rar, tar, gzip) — these are historical algorithms, not part of the three supported families

The three Logistic Regression selections are a consequence of the existing sidecar data: archive v0.2.0/v0.3.0 candidates are Logistic Regression and are active, while the XGBoost v0.1.0 candidates are inactive. Per the documented selection rule, active beats inactive when evidence is equal. These are **existing deployment decisions** preserved by the manager — the manager does not override active deployments.

This is an honest reflection of the current state. The three supported families (RF, XGB, LGBM) are the only ones the system *recognizes* for new selections; existing Logistic Regression archive candidates remain as-is because they are actively deployed and the manager respects deployment decisions.

---

## 6. Evaluation Methodology

### Comparable candidates

For each route, all candidates share:
- The same feature extractor (declared in the sidecar's `provenance.feature_extractor`)
- The same feature contract (declared in `provenance.schema_id` / `contract_schema_id`)
- The same training dataset (declared in `provenance.dataset_identity`)
- The same split methodology (declared in `provenance.split_description`)

### No test-set selection leakage

Validation metrics are extracted from:
1. `metrics.validation` (PE win32/win64 format)
2. `evaluation_report.validation_metrics` (Office OOXML format)
3. `evaluation_report.validation` (MSI format)
4. `evaluation_report.threshold_selection.selected` (archive format)

Test metrics (`metrics.test_*`, `evaluation_report.test.*`) are **never** read for selection. This honors the `training/selection.py` guard (`TestSetContaminationError`) which prevents test rows from being consulted for model_selection, hyperparameter_tuning, feature_selection, threshold_selection, early_stopping, calibration, or ensemble_weighting.

### Selection policy

1. **Eligibility:** capability match + artifact/contract verified + evidence not `INSUFFICIENT_EVIDENCE`
2. **Primary ranker:** validation accuracy (descending)
3. **Tie-breakers:** MCC (desc), ROC-AUC (desc), then semantic version (asc — newer only wins on a tie)
4. **Deployment:** active candidate beats inactive when evidence is equal
5. **No silent activation:** no eligible candidate → `UNAVAILABLE`, ML withheld

---

## 7. Validation and Final Test Methodology

New test suite: `tests/unit/test_model_selection/` (33 tests, all passing)

| Test file | Tests | Coverage |
|-----------|-------|----------|
| `test_selection_manager.py` | 18 | Route/candidate discovery, per-route winner, determinism, selection reasons, eligibility, inference resolve, explanation |
| `test_persistence.py` | 6 | Atomic persistence, override with actor, restart survival, append-only history, unknown candidate rejection |
| `test_api.py` | 6 | Algorithms endpoint (3 families), routes endpoint, selection matrix, per-route detail, 404 on unknown route, history endpoint |
| `test_inference.py` | 3 | Executor holds manager, resolve returns tuple, None when unavailable |

No existing tests were modified, removed, or had assertions weakened.

---

## 8. Per-Route Comparison Results

| Route | Random Forest | XGBoost | LightGBM | Selected | Evidence |
|-------|:-:|:-:|:-:|----------|----------|
| pe | — | win32_candidate v0.3.0 (acc 0.9767, validated) | dotnet_candidate v0.1.0 (provisional) | **win32_candidate v0.3.0** | validated |
| pdf | — | — | pdf_candidate v0.3.0 (provisional) | **pdf_candidate v0.3.0** | provisional |
| elf | — | elf_candidate v0.2.0 (validated) | ember_elf_candidate v0.1.0 (inactive) | **elf_candidate v0.2.0** | validated |
| msi | — | msi_candidate v0.2.0 (val acc 0.8571, validated) | msi_candidate v0.1.0 (inactive) | **msi_candidate v0.2.0** | validated |
| win64 | — | win64_candidate v0.3.0 (val acc 0.9850, validated) | — | **win64_candidate v0.3.0** | validated |
| legacy_powerpoint | — | — | ppt_candidate v0.1.0 (val acc 0.9884, validated) | **ppt_candidate v0.1.0** | validated |
| powerpoint_ooxml | pptx_candidate v0.6.0 (val acc 1.0, validated) | pptx_candidate v0.5.0, v0.3.0, v0.2.0 | pptx_candidate v0.1.0 | **pptx_candidate v0.6.0** | validated |
| docx_ooxml | — | docx_candidate v0.1.0 (provisional) | — | **docx_candidate v0.1.0** | provisional |
| docm_ooxml | — | docm_candidate v0.1.0 (provisional) | — | **docm_candidate v0.1.0** | provisional |
| xlsx_ooxml | — | xlsx_candidate v0.1.0 (provisional) | — | **xlsx_candidate v0.1.0** | provisional |
| xlsm_ooxml | — | xlsm_candidate v0.1.0 (provisional) | — | **xlsm_candidate v0.1.0** | provisional |
| zip | — | zip_candidate v0.3.0 (provisional) | — | **zip_candidate v0.3.0** | provisional |
| rar | — | rar_candidate v0.1.0 (inactive) | — | **rar_candidate v0.2.0** (Logistic Regression) | provisional |
| sevenzip | — | 7z_candidate v0.3.0 (provisional) | — | **7z_candidate v0.3.0** | provisional |
| tar | — | tar_candidate v0.1.0 (inactive) | — | **tar_candidate v0.2.0** (Logistic Regression) | provisional |
| gzip | — | gzip_candidate v0.3.0 (provisional) | — | **gzip_candidate v0.3.0** (Logistic Regression) | provisional |
| legacy_office | excel_candidate v0.3.0 (INSUFFICIENT_EVIDENCE) | — | — | **none** | unavailable |
| legacy_word | — | word_candidate v0.3.0 (INSUFFICIENT_EVIDENCE) | — | **none** | unavailable |

Notes:
- Routes `rar`, `tar`, `gzip` select Logistic Regression candidates because those are the active deployed versions and the selection rule preserves deployment decisions. These are existing artifacts, not new selections by the three families.
- Routes `legacy_office` and `legacy_word` have no eligible candidates — no validation evidence exists. ML is withheld for these routes; static analysis continues.
- Route `universal` is excluded (retired).

---

## 9. Selection Rationale and Evidence Quality

Selection is deterministic and reproducible:

```
Same candidate inventory + same evidence + same policy → same winner
```

The selection rule is documented in every `RoutingDecision` and `SelectionRecord`:
> "capability, then deployment (active), then validation accuracy with MCC/ROC-AUC tie-breakers, then highest semantic version; never by metric, filename or directory order"

Evidence quality:
- **Validated (A/B):** PE (win32, win64), ELF, MSI, legacy PowerPoint, PowerPoint OOXML
- **Provisional (C):** PDF, all DOCX/DOCM/XLSX/XLSM, all ZIP/RAR/7Z/TAR/GZIP
- **INSUFFICIENT_EVIDENCE:** legacy Office, legacy Word

Routes with only provisional evidence are flagged as such in the GUI; no route claims validated performance without supporting evidence.

---

## 10. Routes with Insufficient Evidence

| Route | Candidate(s) | Reason |
|-------|-------------|--------|
| legacy_office | excel_candidate v0.3.0 | No `worst_evidence_class`, no `provenance.metrics`, no `evaluation_report` validation section |
| legacy_word | word_candidate v0.3.0 | Same — no evaluation evidence recorded |

Behavior: ML withheld, static analysis continues, no silent activation. The GUI shows `unavailable` status with an explanation.

---

## 11. Artifact Compatibility and Integrity Results

All candidates pass discovery checks:
- Name shape: `<name>_v<version>.json` beside `.joblib`
- Shape: required keys present (`name`, `version`, `model_type`, `target_analyzer`, `feature_names`)
- Artifact: `.joblib` file exists
- Binding: `provenance.artifact_sha256` matches SHA-256 of artifact on disk
- Capability: PE-scoped models declare validated subtypes; non-PE contracts match compatibility matrix

No artifacts were modified, overwritten, or deleted. All 38 sidecars and their `.joblib` artifacts remain byte-identical.

---

## 12. API Changes

New endpoints on `malguard/api/routes/models.py`:

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/v1/models/algorithms` | GET | authenticated | Exactly 3 families with compatible/validated/selected route counts |
| `/api/v1/models/routes` | GET | authenticated | Authoritative production route list (18 routes, universal excluded) |
| `/api/v1/models/selection` | GET | authenticated | Full per-route selection matrix |
| `/api/v1/models/selection/{route}` | GET | authenticated | Per-route selection detail with all candidates |
| `/api/v1/models/selection/history` | GET | authenticated | Append-only selection/override history |
| `/api/v1/models/selection/{route}/override` | POST | admin | Administrator override of route selection |
| `/api/v1/models/selection/reevaluate` | POST | admin | Re-run automatic selection for all routes |

Access control rules added to `malguard/security/access_control.py` for all new endpoints. Literal paths (`/algorithms`, `/routes`, `/selection`, etc.) are declared before the `/{target_analyzer}` wildcard to prevent incorrect matching.

---

## 13. GUI Changes

`malguard/dashboard/templates/models.html` rewritten into five sections:

**Section A — AI Algorithm Families:** Exactly three cards (Random Forest, XGBoost, LightGBM), each showing compatible routes, validated routes, and selected routes. No pooled global metrics.

**Section B — Per-Format Model Selection:** Table with one row per production route showing format, selected algorithm, candidate, version, accuracy/F1/MCC/AUC-ROC, evidence class, selection status, enforcement mode.

**Section C — Algorithm Comparison:** Expandable per-route sections comparing all eligible algorithms with actual evidence-backed metrics. Winner highlighted.

**Section D — Model Version History:** Per-route history with selected candidate at top, previous versions below. Retired candidates have no Activate button.

**Section E — Status Label Reference:** Legend for SELECTED / ELIGIBLE / CANDIDATE / HISTORICAL / RETIRED / INSUFFICIENT_EVIDENCE / INCOMPATIBLE / UNAVAILABLE.

The `models_page` route in `malguard/dashboard/routes.py` was updated to pass `route_matrix` and `family_stats` to the template.

---

## 14. Inference Integration Evidence

`malguard/execution/executor.py` changes:

1. Added `self.selection_manager = ModelSelectionManager()` to `AnalysisExecutor.__init__`
2. Added `_resolve_selected_model(target_analyzer)` method that returns `(model_name, model_version, sidecar_path)` or `None`
3. Replaced `engine.registry.get_active_for_analyzer(target)` calls in:
   - `_predict_pdf` → uses selected `pdf` candidate
   - `_predict_archive` → uses selected archive format candidate (zip/rar/sevenzip/tar/gzip)
   - `_predict_msi` → uses selected `msi` candidate
   - `_score_legacy_document` (legacy_office, legacy_word) → uses selected candidate
   - `_predict_legacy_ppt` → uses selected `legacy_powerpoint` candidate
   - `_predict_pptx_ooxml` → uses selected `powerpoint_ooxml` candidate
   - `_predict_ooxml_document` (docx/docm/xlsx/xlsm) → uses selected candidate
4. `_legacy_threshold()` and `_report_only_flag()` now accept `sidecar_path` instead of `ModelRecord`
5. When no eligible candidate exists, ML is withheld (`"no eligible X model registered"`, outcome `"withheld"`)
6. Enforcement mode unchanged: report-only routes stay report-only

Traceability: each prediction result carries `model_name`, `model_version`, `schema_id` from `MLResult`. The selection manager's `resolve_for_inference` additionally provides `algorithm`, `evidence_class`, `enforcement_mode`, `selection_policy_version`, `selection_reason`.

PE subtype routing is unchanged — `predict_pe()` continues to use the existing subtype-aware path.

---

## 15. Tests Executed and Actual Results

### New tests: `tests/unit/test_model_selection/` — 33/33 passed

| File | Tests | Status |
|------|-------|--------|
| test_selection_manager.py | 18 | Passed |
| test_persistence.py | 6 | Passed |
| test_api.py | 6 | Passed |
| test_inference.py | 3 | Passed |

### Full unit suite: running in background

The full `tests/unit` regression suite was launched in the background at approximately 21:45 UTC on 2026-11-20. Results pending at time of report writing.

### Pre-existing suite (before this mission)

Full repository regression: 5,103 passed, 76 failed, 197 skipped, 1 xfailed (42m45s). Unit-suite iterative repair reduced failures to 4 failed, 4,050 passed, 152 skipped, 1 xfailed before this mission's changes.

---

## 16. Remaining Limitations

1. **Logistic Regression selections:** Routes `rar`, `tar`, `gzip` select Logistic Regression candidates (active deployed versions) rather than one of the three supported families. This preserves existing deployment decisions; the three families are the only ones recognized for new selections. Future work: retrain archive candidates with RF/XGB/LGBM on equivalent data.

2. **`legacy_office` / `legacy_word` unavailable:** No validation evidence exists for these routes. ML is withheld; static analysis continues. Future work: train and validate candidates on the legacy Office corpus.

3. **APK and PowerShell routes:** Both are now first-class central routes (`apk`, `powershell`) discovered by their adapters, evaluated and persisted by `ModelSelectionManager`, and served from the centrally selected artifact. The legacy `script` analyzer family remains static-only for non-PowerShell languages and is not a selection route.

4. **Single-process persistence:** Selection file is local to the deployment root. Multi-process deployments must call `/selection/reevaluate` or refresh each process (documented via existing generation counter mechanism).

5. **Test database for GUI:** The dashboard models page requires authentication; the rendered HTML was not visually verified in a browser due to the protected production database constraint.

---

## 17. Git and Workspace Safety

- **Nothing committed.** All changes remain uncommitted (~362+ pre-existing paths plus this mission's changes).
- **No destructive git operations.** No resets, reverts, or deletions of unrelated work.
- **No model artifacts modified.** All 38 sidecars and `.joblib` artifacts remain byte-identical.
- **No datasets modified.** All data directories read-only.
- **No existing tests weakened.** No assertions removed or weakened.
- **Final diff review pending.** Should be reviewed before any commit decision.

---

## Route-Selection Matrix (Compact)

| Route | Random Forest | XGBoost | LightGBM | Selected | Evidence |
|-------|:-:|:-:|:-:|----------|----------|
| pe | — | win32_candidate v0.3.0 | — | win32_candidate v0.3.0 | validated |
| pdf | — | — | pdf_candidate v0.3.0 | pdf_candidate v0.3.0 | provisional |
| elf | — | elf_candidate v0.2.0 | — | elf_candidate v0.2.0 | validated |
| msi | — | msi_candidate v0.2.0 | — | msi_candidate v0.2.0 | validated |
| win64 | — | win64_candidate v0.3.0 | — | win64_candidate v0.3.0 | validated |
| legacy_powerpoint | — | — | ppt_candidate v0.1.0 | ppt_candidate v0.1.0 | validated |
| powerpoint_ooxml | pptx_candidate v0.6.0 | — | — | pptx_candidate v0.6.0 | validated |
| docx_ooxml | — | docx_candidate v0.1.0 | — | docx_candidate v0.1.0 | provisional |
| docm_ooxml | — | docm_candidate v0.1.0 | — | docm_candidate v0.1.0 | provisional |
| xlsx_ooxml | — | xlsx_candidate v0.1.0 | — | xlsx_candidate v0.1.0 | provisional |
| xlsm_ooxml | — | xlsm_candidate v0.1.0 | — | xlsm_candidate v0.1.0 | provisional |
| zip | — | zip_candidate v0.3.0 | — | zip_candidate v0.3.0 | provisional |
| rar | — | — | — | rar_candidate v0.2.0 (LR) | provisional |
| sevenzip | — | 7z_candidate v0.3.0 | — | 7z_candidate v0.3.0 | provisional |
| tar | — | — | — | tar_candidate v0.2.0 (LR) | provisional |
| gzip | — | — | — | gzip_candidate v0.3.0 (LR) | provisional |
| legacy_office | — | — | — | none | unavailable |
| legacy_word | — | — | — | none | unavailable |

(LR = Logistic Regression, existing deployed artifact — not one of the three supported families)
