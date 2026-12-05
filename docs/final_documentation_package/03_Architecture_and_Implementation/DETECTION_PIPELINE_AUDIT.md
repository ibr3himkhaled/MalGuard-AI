# Detection Pipeline Audit — verified flow from upload to verdict

**Date:** 2026-10-21
**Scope:** end-to-end trace of the live analysis path as of `main` after
`7af533c`, verified by reading the implementation (not inferred from
filenames) and exercised by the integration suites listed in §6.

---

## 1. Flow, with source modules and key functions

| Stage | Module · entry point | Notes verified in code |
| --- | --- | --- |
| Upload acceptance | `malguard/api/routes/analyze.py::_submit_analysis` | Incremental capped read (`_read_upload_capped`): a body larger than `max_upload_bytes` is refused while still streaming, never fully buffered. |
| Sanitisation | `malguard/security/upload_sanitizer.py::sanitize_upload` | Path traversal (`../`), absolute/anchored names (`Path(...).name` parity), extension allowlist, size cap. Runs before anything touches disk. |
| Type identification | `malguard/core/file_type_detector.py::detect_from_bytes` | Content signatures, not extensions; extension is only a cross-check. An upload whose bytes do not match any supported type is refused (422 `file_type_not_supported`) before persisting — this is also where magic-byte validation lives. |
| Persist to disk | `analyze.py::_persist` | Storage name is `{sha256}_{uuid}{effective_ext}`; the client filename never becomes a filesystem path. |
| Capacity reservation | `malguard/execution/executor.py::AnalysisExecutor.reserve` | Bounded `workers + queue`; over capacity → `QueueAtCapacity` → HTTP 429. |
| Process dispatch | `malguard/execution/executor.py::AnalysisExecutor._analyze` (relay thread) | Blocking work runs in `malguard/execution/worker.py` — a plain `python -m malguard.execution.worker` subprocess with deadline supervision and process-tree termination (`malguard/execution/pool.py`). |
| Analyzer selection | `malguard/core/analyzer_router.py::AnalyzerRouter.get_analyzer` | `file_type` (from the byte-level detector) → exactly one analyzer; unknown type raises `FileTypeNotSupported`. |
| Feature extraction | per-analyzer `extract_features` (`malguard/analyzers/{pe,apk,pdf,script,archive,msi,ooxml,legacy_office,rtf,odf,elf}/…`) | Static parsing only. Returns a `FeatureVector` (a `dict[str, float\|int\|str\|bool]`-shaped mapping, `malguard/common/types.py`). |
| Static-only contract | `malguard/analyzers/base.py::BaseAnalyzer.analyze` | Analyzers never run ML. `BaseAnalyzer.analyze` computes static risk (`risk_engine.compute(features, None)`) and returns `ml_result=None`, so the record's verdict is `inconclusive`, never `benign`. The API path does not even call this method — the worker returns features and the executor continues (below) — but the contract is identical in both entry points. |
| Inference | `malguard/ml/inference.py::InferenceService.predict` (the only caller of `MLEngine.predict`) | Reads the compatibility matrix (`malguard/ml/compatibility.py`), for PE uses subtype routing (`route_pe`: `PREDICT` / `UNSUPPORTED_SUBTYPE` / `INCONCLUSIVE_SUBTYPE` / `NO_PE_CAPABILITY` → historical universal path), and the deployment gate: an inactive/experimental candidate is refused (`ExperimentalCandidateInactive`) — selection and invocation are separate decisions. |
| Schema validation | `malguard/ml/engine.py::MLEngine._vectorize` / `_schema_for` | `FeatureSchemaMismatch` raised on missing required features; only declared optional keys are zero-filled; ordering/dimensionality are validated against the model contract. |
| Refusal representation | `executor._predict`; `AnalysisResult.ml_error` | A refusal is recorded as `ml_error` with `ml_result=None`; nothing downstream renders an ML probability. Static evidence is untouched by a refusal. |
| Heuristic scoring | `malguard/risk/engine.py::risk_engine.compute(features, ml_result)` | Rule-based indicators; the ML result, when present, is one more signal. `RiskLevel` including `inconclusive` (nothing to score) is preserved. |
| Explanation | `malguard/risk/explainer.py::risk_explainer.explain`; `malguard/ml/explainability/*` | Global feature importance is labelled by `global_importance_kind`; local explanations only where real SHAP values were computed. |
| Verdict | `malguard/common/types.py::AnalysisResult.verdict` (single rule; `_verdict_for` delegates) | `failed` ⇒ `failed`; not completed or no prediction ⇒ `inconclusive`; only a real prediction yields `malicious`/`benign`. `is_malicious` is `None` rather than "safe" whenever no prediction exists. Measured-vs-default risk 0.0 is distinguished by `AnalysisResult.is_scored`. |
| Persistence | `malguard/api/analysis_store.py` via `malguard/db/session.py::session_scope` | Normalised SQL (SQLite). Withheld inference leaves **no** detection row; risk rows carry the `scored` flag; timestamps are UTC-normalised. |
| API serialization | `malguard/api/routes/analyze.py` + schemas | Served fields derive from the same `AnalysisResult`; the verdict filter and the UI badge read the same property (M6 reconciliation). |

## 2. Which analyzers can invoke ML

ML is decided by the model/feature-contract compatibility matrix, not by
per-analyzer capability. Allowed scoring populations today: formats covered by
the active `universal` models' trained population (`pe`/`apk`/`pdf` map to
EMBER2024 rows through the byte-level extractor; `script` and `archive` are
refused by name in `compatibility.py`), plus PE subtype-routed models when a
registered model carries a capability record for the detected subtype and is
active. **MSI**: static-analysis-only by design — `compatibility.py` refuses it
with the explicit reason that no measured population exists; ML refusal for
MSI is established, not a gap. No analyzer invokes or even contains inference
code (`BaseAnalyzer` forbids it structurally).

## 3. How missing/invalid features and inference errors are handled

* Missing **required** features: `FeatureSchemaMismatch` → the analysis becomes
  `inconclusive` (never a zero-filled confident prediction).
* Missing **optional** features: zero-filled, only after being declared
  optional in the schema contract.
* Parser failure inside the worker: worker outcome carries `error_kind`/`error`;
  the executor raises and records a `failed` analysis (`_failed_result`) with
  `is_malicious=None` and verdict `failed` — never a fabricated clean result.
* ML refusals: recorded in `ml_error` (reason strings name the contract, the
  subtype, or the deployment state); `ml_result=None`; the persisted detection
  row is deleted if a prior one existed.
* Process death/timeout: pool supervision kills the tree, the job is released
  back to capacity, and the stored record is `failed`.

## 4. Persisted versus in-process fields (verified)

Persisted (SQL): file metadata (`file_samples`), analysis status/verdict/
`is_malicious`/explanation/error/`ml_error`/`pe_subtype`/timestamps/duration,
model prediction row (`detection_results` — only when a prediction exists),
risk row (`risk_assessments`, with the `scored` flag) and `risk_findings`.
**Not persisted:** the per-file `features` mapping and the MLEngine's input
vector (only aggregates like top-20 `feature_importance` and the serialised
`local_explanation` reach the database).

## 5. Limitations recorded honestly

* `confidence` is the model's raw positive-class probability for the shipped
  XGBoost family — probability **calibration has not been measured** (no
  calibration subset exists in-repo). This is unchanged by this audit; see the
  M9.1 withheld-metrics overlay for what is and is not verified.
* The `universal` pooled six-format metrics are scope-C evidence (recorded by
  `train_universal.py`, unreproduced for four of six formats); the M9.1
  overlay keeps them withheld from display.
* PE subtype coverage is per-capability-record; undeterminable subtypes are
  refused as `inconclusive_subtype`, naming the reason.

## 6. Exercise evidence

`tests/integration/test_analysis_workflow.py`, `test_analyze_endpoint.py`,
`test_all_analyzers_api.py`, `tests/integration/security/*` (auth path),
`tests/unit/test_ml/test_schema_contract.py` + `test_compatibility_matrix.py`
(contract + refusal), `tests/unit/test_analyzers/test_msi_database.py`
(MSI static path), `tests/integration/test_m7_persistence.py`
(persistence semantics) — all green in the post-fix full-suite run of
2026-10-20 (3,375 passed / 1 xfailed / 0 failed).
