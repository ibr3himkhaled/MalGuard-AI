# APK Analysis Flow — Current Architecture Map

**Status:** Verified against the working tree at HEAD `df384b33bd5f9a435d470c6fb6cab9f9598905ac`
**Audience:** APK candidate development (see top-level project brief, "Android APK Malware Detection")

> **⚠️ Historical snapshot.** Sections 1–10 describe the tree at the commit above, before
> `apk_candidate_v0.3.0` was activated. APK traffic is no longer served by the universal model.
> See §11 for the current flow; the authoritative record is
> `docs/reports/APK_V030_POST_ACTIVATION_VERIFICATION.md`.

## 1. Upload and classification

```text
POST /api/v1/analyze/upload
    -> malguard/api/routes/analyze.py::_accept_upload
        -> sanitize_upload (malguard.common.utils / security limits)
        -> _persist: sha256(content), file_type_detector.detect_from_bytes -> ValidationResult
            invalid            -> 422 file_type_not_supported (validation.error carries reason)
            valid (apk)        -> storage under MALGUARD_UPLOAD_DIR (hash-prefixed name)
        -> task_queue.create_task + event_bus.publish(queued)
        -> analysis_executor.launch(job, JobContext(...))   # bounded worker pool
```

- `malguard/core/file_type_detector.py` is the single detector; `apk` accepts `.apk` and is
  ZIP-structure gated (see `malguard/validation/apk.py`).
- `malguard/common/constants.py::FileType.APK = "apk"`.

## 2. Worker: feature extraction (no inference here)

```text
AnalysisExecutor/Worker (malguard/execution/worker.py)
    -> analyzer_router.get_analyzer("apk")          # AnalyzerRouter: apk -> APKAnalyzer
    -> APKAnalyzer.extract_features(path)
         -> extract_apk_features(path)              # malguard/analyzers/apk/features.py
              #   androguard.misc.AnalyzeAPK (optional; degrades to a zeroed basic vector)
              #   -> num_permissions / dangerous_permissions / num_*_components / num_intents
              #      / num_urls / num_api_calls / suspicious_api_count / has_native_code / has_dex
              #      / min_sdk / target_sdk
         -> extract_universal_features_complete(path)   # malguard/ml/universal_features.py
              #   thrember PEFeatureExtractor raw features -> flatten_features -> 231-feature
              #   EMBER2024 universal vector; zero-fill for documented-optional keys
    -> _extraction_provenance(file_type="apk", ..., contract=UNIVERSAL_SCHEMA)  # apk in _CONTRACT_TYPES
    -> terminal WorkerOutcome frame carries features + structural + extraction provenance
```

- Structural validation for `apk` is registered as `malguard.validation.apk:validate_apk`
  (ZIP container checks + `AndroidManifest.xml` entry rules, container-level only).
- Inference is deliberately **not** performed in the worker; there is exactly one
  `InferenceService` per process (API process).

## 3. Inference: the one routing decision

```text
malguard/ml/inference.py::InferenceService
    route(features, file_type=...) -> malguard/ml/routing.py::route
        file_type == "pe"  -> _route_pe (subtype detection -> ModelCandidate selection)
        else               -> _route_format_level (apk/pdf/script/archive/...)

_malguard.ml.routing._route_format_level
    -> select(candidates, "apk", None)
        candidates = _scan_pe_models(production_engine, experimental_engine)
            # production dir + experimental dir; discovery enforces registry key shape + digest audit
        ranking (compare_candidates, in order):
            1. capability (trained_on / evaluated_on / supported_for_inference axes)
            2. deployment (is_active before is_active)
            3. evaluated evidence for this population
            4. production before experimental
            5. highest semantic version
            6. model name (lexicographic last resort)
    -> RoutingDecision(outcome=PREDICT|UNSUPPORTED_FORMAT, candidate=winner)

InferenceService.predict_pe / predict
    -> decision = route(...)
    -> if PREDICT and candidate selected:
         _is_active_pe_model(label) must be True -> else ExperimentalCandidateInactive (fail closed)
         -> _score_with(decision, features) -> engine.predict(features, model_name, model_version, target_analyzer)
    -> if NO_PE_CAPABILITY for PE: historical fallback to universal
```

- `InferenceService.predict(features, file_type, target_analyzer="universal")`:
  `target_analyzer == "pe"` -> `predict_pe`; otherwise `check(file_type, target_analyzer)` then
  `engine.predict(..., target_analyzer=...)`.

## 4. Scoring and verdict

```text
MLEngine.predict(features, model_name=..., model_version=..., target_analyzer=..., enforce_pe_subtypes=True)
    -> resolve model (registry / experimental registry / default)
    -> _schema_for(model)                       # UNIVERSAL_SCHEMA for the universal models
    -> check_feature_schema(features, model.feature_names, required_names=schema.required_keys)
         -> FeatureSchemaMismatch on missing required / non-numeric / non-finite / coverage floor
    -> _check_pe_subtype_capability (PE-only gate; not applied to apk contract path)
    -> _vectorize(features, model.feature_names, zero_fill=schema.optional_keys)
    -> model.predict / model.predict_proba -> MLResult(prediction, confidence, model_name, model_version, ...)
    -> threshold from the model's sidecar applied to produce verdict (benign/malicious/inconclusive/failed)
```

- `AnalysisResult.verdict` is one of `malicious | benign | inconclusive | failed`;
  `is_malicious is None` when there is no verdict (never rendered as "not malicious").
- ML refusal paths (`UnsupportedFileType`, `ExperimentalCandidateInactive`, `FeatureSchemaMismatch`,
  `ModelNotFound`) surface honestly; `ml_outcome == "unavailable"` records a prediction-error metric.

## 5. Current APK model state (production vs experimental)

| Model | Registry kind | Sidecar | `is_active` | Contract | Served for APK today |
|-------|--------------|---------|-------------|---------|---------------------|
| `xgboost_v1.0` | production | `models/xgboost_v1.0.json` | true | `universal` (231-feature EMBER2024 contract, `SCHEMA_VERSION 1.0.0`, extractor `thrember.PEFeatureExtractor`, version `thrember-0.1.0`) | **YES** — incumbent; evaluated on APK (`apk_test_auc_roc` evidence class A) |
| `apk_candidate` v0.1.0 | experimental | `experiments/exp-007-apk-model*` | false | `apk` (231-name universal contract, schema id `9e8169dd826762ec`) | NO — inactive; gated by `ExperimentalCandidateInactive` |
| `apk_candidate` v0.2.0 | experimental | `experiments/exp-008-apk-model-v02*` | false | `apk` | NO — inactive |

- Feature parity between training and runtime for APK is by construction: both the
  `scripts/ml/train_apk_candidate.py` corpus path and the runtime `extract_universal_features_complete`
  path use the same `UNIVERSAL_SCHEMA` / `flatten_features` / `safe_float` implementation
  (`malguard/ml/universal_features.py`), with `train_universal.py` as the training-side twin.
- The candidate sidecar writes `target_analyzer: "apk"`, `supported_format: "apk"`,
  `capability: "apk_malware_classification"`, `feature_count: 231`, threshold selected on
  validation; `is_active: false` and `activated: false` are hard-coded in the sidecar writer.

## 6. Existing APK training / evaluation pipeline (reference implementations)

- `scripts/ml/train_apk_candidate.py` — orchestration over shared primitives:
  `malguard.ml.training.{preparation,selection,experiment,binary_metrics,comparison}`:
  extract-once-cache (`prepare`, schema/digest-keyed), deduplicate on SHA-256 (`deduplicate`),
  temporal split (`make_temporal_split`, week granularity, validation carved from train weeks),
  fit candidates (`build_model`), select threshold (`select_threshold`, Youden J, validation only),
  score test once (`SplitBundle.test_rows`, `TestPurpose.FINAL_EVALUATION`, `assert_test_untouched`),
  compare candidate vs previous candidate vs incumbent (`delong_auc`, same rows).
- Grids: `v01` (`xgboost_d6_lr03`, `xgboost_d3_lr10`, `lightgbm_default`) and `v02` (baseline +
  two alternatives), drawn from `DEFAULT_CANDIDATES`.
- Source: EMBER2024 per-week APK JSONL under `datasets/ember2024/apk/raw/`
  (train weeks + 12 test weeks), schema/digest recorded in `experiments/apk_model_expansion*.json`.

## 7. Required regression/integration surfaces for any APK change

- `tests/unit/test_analyzers/test_apk_analyzer.py`
- `tests/unit/test_validation/test_apk_validator.py`
- `tests/unit/test_ml/test_apk_candidate_v02.py`
- `tests/unit/test_ml/test_apk_model_expansion.py`
- `tests/unit/test_ml/test_capability_routing.py`, `test_inference_service.py`, `test_routing_validation.py`,
  `test_universal_features.py`, `test_universal_schema.py`, `test_universal_model_rebaseline.py`, `test_win32_model_routing.py`
- `tests/integration/test_pe_inference.py`, `tests/unit/test_eval/test_inference_boundary.py`

## 8. Hard safety invariants (must not regress)

- Static-only: no APK execution, no emulator, no dynamic analysis, no external malware submission.
- Fail-closed activation: experimental/inactive candidate never invoked; `is_active` strict boolean.
- Fail-closed feature contract: missing required / non-numeric / non-finite / coverage-floor violations
  raise `FeatureSchemaMismatch`; no fabricated probability.
- No production model modification: `models/xgboost_v1.0*` and the Win32/Win64/ELF/Universal artifacts
  and sidecars are byte-frozen for this project phase.
- No Docker; native Windows validation host.

## 9. Existing documentation that already covers parts of this flow

- `docs/ml/ML_CAPABILITY_AND_ROUTING.md`, `docs/ml/MODEL_COMPATIBILITY_MATRIX.md`, `docs/ml/FEATURE_SCHEMA_SPECIFICATION.md`,
  `docs/ml/TRAINING_PROTOCOL.md`, `docs/ml/EVALUATION_PROTOCOL.md`, `docs/ml/REPRODUCIBILITY_CONTRACT.md`,
  `docs/ml/APK_MODEL_EXPANSION_REPORT.md`, `docs/ml/TRAINING_PIPELINE.md`, `docs/ml/VECTORIZER_RECOVERY.md`
- `docs/architecture/WORKER_ARCHITECTURE.md`, `docs/architecture/CROSS_ANALYZER_EVIDENCE_CORRELATION.md`
- `docs/reports/WIN64_*` (recent operational pattern for refresh/rollback/metrics/drift that the APK
  candidate phase should reuse, per the ongoing MalGuard engineering practice)
- `docs/datasets/*` (dataset strategy, inventory, compatibility, readiness contract, candidates)
- `docs/reports/APK_*`, `docs/ml/APK_MODEL_EXPANSION_REPORT.md`

## 10. Current known state relevant to the APK candidate mission

- Production APK traffic is served by the **universal** model (`xgboost_v1.0`), not by any dedicated
  APK candidate; the dedicated candidates exist only as **inactive experiments**.
- The mission ("develop a dedicated Android APK static malware detection model ... integrate the best
  candidate ... without changing any active production model") therefore starts from an existing
  experimental APK candidate lineage that must be reviewed before building anything new.
- Dataset assets already present locally: EMBER2024 Android APK JSONL splits under
  `datasets/ember2024/apk/raw/`; other dataset roots under `datasets/` (bodmas, cic_maldroid, drebin,
  ember, ember2024, napierone_documents, powershell, sorel).

---

## 11. Update 2026-11-08 — the activated v0.3.0 APK flow

This is the current behaviour; text above is historical.

```text
upload (.apk)
    -> file_type_detector  -> "apk"
    -> APKAnalyzer / mobile APK feature adapter
         apktool 2.9.3 decompile (subprocess, timeout, size/ZIP guards)
         LAMDA feature extraction (permissions, APIs, intents, components)
         project to the frozen 4,556-feature vocabulary (5 legacy indices removed)
         CSR sparse vector, missing stays missing
    -> InferenceService.predict(..., target_analyzer="apk")
         compatibility record "apk" supports ONLY "apk"
         router selects apk_candidate v0.3.0 (active, experimental)
         XGBoost Booster, output_margin -> sigmoid -> threshold 0.25
    -> verdict: Suspicious | Likely Benign | Inconclusive
```

- `MODEL_COMPATIBILITY["apk"].supported_file_types == ("apk",)`; the universal contract is
  now PE + PDF only and refuses APK uploads before any vector is built.
- Active model: `apk_candidate_v0.3.0` (`is_active: true`, `experimental: true`), 4,556
  features, threshold 0.25; the preserved originals live in `experiments/apk_candidate/v030/`.
- Benign performance: 0.00% FPR on 27 processable validation samples; 0.80% on 229 external
  F-Droid samples.
- Malware performance is **not established**: a 30-sample MalwareBazaar batch yielded 11/13
  analyzable samples flagged Suspicious, but 16 of 29 in-limit samples could not be parsed, and
  the batch is not a validation study. See `docs/reports/APK_V030_MALWARE_EVALUATION.md`.
- `Nested archive not allowed` rejects ordinary modern APKs that bundle `META-INF/jars/*.jar`
  — an open false-rejection risk.

> **APK v0.3.0 is an experimental static malware assessment model. Independent
> validation against a representative corpus of real-world Android malware has not
> been completed. Its malware detection recall is unknown.**

---

## 12. Update 2026-12-13 — the APK candidate is a central route

APK is now a first-class route (`apk`) in the central selection matrix as well as a
dedicated inference capability. The central manager discovers the reviewed artifact
under `MALGUARD_MODEL_DIR` or the configured experimental root, derives provenance
from the sidecar's reviewed facts, persists its selection, and exposes it on the
dashboard; the executor resolves the selected artifact path before scheduling the
job, and the worker loads exactly that artifact, failing closed on a missing file
or hash mismatch. The inference path itself is unchanged: LAMDA extraction, the
frozen 4,556-feature projection, CSR sparse input, XGBoost margin → sigmoid.

- The route resolves **provisional** (Tier 2, selection status `degraded`): the
  sidecar records an external benign FPR (0.008) but no validation recall, so the
  recall gate cannot pass. Enforcement stays `report_only`; the model stays
  `experimental`. Selection only becomes usable for inference when a real
  verification record exists in that environment.
- The sidecar's test-split numbers (`test_metrics`, `per_year_test`) never feed
  provenance or selection. They remain audit-trail evidence only; later test
  years lose most recall (2025: 0.174), which is why the candidate is not
  quality-approved.
- The 231-feature universal contract is not the APK model input. Policy-filled
  observation values (permissions, components, SDK levels, `has_dex`,
  `has_native_code`) are recorded through `defaults_out` so they are never
  presented as measurements. Two observation fields are structurally zero —
  `num_api_calls` (androguard's `get_dex()` returns raw bytes, so the DEX-object
  branch never matches) and `num_intents` (`get_intent_filters` is queried with
  `"main"` as a component name). Neither is a model input or an enforcement
  signal; they are documented rather than changed so stored evidence is not
  silently reinterpreted.
- Inference needs external, untracked assets: `experiments/apk_lamda_parity`
  with its official sources (`feature_mapping.csv`, `vocabulary_selected.txt`,
  `SmallCasePScoutPermApiDict.json`), `tools/apktool.jar`, and a JRE. A deployment
  that supplies the reviewed model pair but not these assets selects the route
  but cannot score: the failure is explicit and fail-closed, and APK remains
  static-analysis-only. See `docs/reports/APK_CENTRAL_ROUTE_INTEGRATION_REPORT.md`.
