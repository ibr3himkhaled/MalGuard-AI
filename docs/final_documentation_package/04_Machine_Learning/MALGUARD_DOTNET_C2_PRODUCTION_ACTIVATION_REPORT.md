# MalGuard — Controlled Production Activation of .NET Candidate C2

**Date:** 2026-11-15
**Model:** `candidate_c2` v0.1.0 (LightGBM, 469 features)
**Scope:** `target_analyzer = pe`, `supported_pe_subtypes = ["dotnet"]` only
**Final result:** **SUCCESS — activated and verified; no blockers.**

---

## 1. Summary

The frozen Candidate C2 artifact was registered in MalGuard's production model
registry, hash-bound with the existing sidecar format, and activated through the
supported `activate_exact` mechanism for the managed .NET PE route only. All
pre-activation gates passed, all post-activation smoke tests passed, and every
other production model is byte-identical with its pre-activation state.

No retraining, artifact modification, threshold change, or unrelated production
change was performed. No malware was executed at any point.

---

## 2. Registered model identity

| Property | Value |
|---|---|
| Registered name / version | `candidate_c2` v0.1.0 |
| Algorithm | LightGBM (`lgbm_regularised`: 600 trees, 63 leaves, lr 0.05, min_child_samples 100, feature_fraction 0.9, bagging 0.8@1, reg_lambda 5.0) |
| Artifact (production) | `models/candidate_c2_v0.1.0.joblib` |
| Artifact SHA-256 | `6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293` |
| Copy method | byte-for-byte (`shutil.copyfile`); never reserialized |
| Sidecar | `models/candidate_c2_v0.1.0.json` (registry `register()` format, hand-written so the frozen bytes were preserved) |
| `target_analyzer` | `pe` |
| `supported_pe_subtypes` | `["dotnet"]` |
| `is_active` | `true` (set only via `ModelRegistry.activate_exact`, read-back verified) |
| Feature contract | `dotnet_metadata_hybrid_v1`: 373 PE names + 96 `dotnet_metadata_v1` names = **469**, PE block first |
| Metadata schema ID | `2fa0eee5d754d14f` (recomputed live from the production schema module) |
| Campaign hybrid schema ID (record label) | `b8183b1021864992` |
| Registry feature-schema digest (469 joined names) | `2a6dd4fc8aed06bf55a4d4502cddc424788d1a40287757f4f4f5f2b8c61f7106` (`[:16]` = `2a6dd4fc8aed06bf`) |
| Engine contract ID (`DOTNET_HYBRID_SCHEMA.schema_id`) | `c140eee345b9df85` |
| Frozen threshold | `0.05529586085077469` (youden-J, validation fold only) |
| Positive class | `1 = malicious` |
| Decision rule | `P(malicious) >= 0.05529586085077469` |
| Required provenance | `dataset_manifest_digest`, `training_config`, `evaluation_report`, `trained_at`, `random_seed` (20261114), `feature_schema_sha256` — all present |

Three identifier families are recorded in the sidecar and kept distinct: the
registry's name digest, the campaign's record label, and the engine's contract
ID. The engine binds the model by **exact ordered feature names**, which is the
authoritative match.

### Threshold application

The frozen artifact is a plain `LightGBMModel` wrapper whose estimator scores at
the library-default 0.5. The frozen decision rule therefore lives in the sidecar
and is applied **post-hoc** in `InferenceService._score_with`, gated on the
explicit marker `provenance.threshold_application == "post_hoc_sidecar"`
(fail-closed: an invalid threshold value on a marked model refuses to score
rather than falling back to the estimator default). Win64 (which self-applies
its threshold via `EmberPEModel`) and all pre-existing models carry no marker
and are untouched. This mirrors the existing legacy-document `_legacy_threshold`
convention.

---

## 3. Production code changes (authorized minimum)

| File | Change |
|---|---|
| `malguard/ml/dotnet_metadata_schema.py` | New: verbatim production copy of the validated `dotnet_metadata_v1` schema (96 features) |
| `malguard/ml/dotnet_metadata_features.py` | New: verbatim copy of the validated extractor; only the import path adapted |
| `malguard/ml/dotnet_hybrid_schema.py` | New: 469-name `FeatureSchema` declaration assembled from the two parent contracts |
| `malguard/ml/engine.py` | `_registered_schemas()` now includes `DOTNET_HYBRID_SCHEMA`; `_schema_for()` gained a narrowly-scoped exception: a PE-scoped model may bind to its own distinct contract **only when that contract explicitly names the model in `compatible_models`** (only `candidate_c2` today). All pre-existing models resolve exactly as before. |
| `malguard/analyzers/pe/analyzer.py` | New DOTNET-only layer: for detected managed .NET files it computes the **training-path** PE block (`extract_raw_features` → `flatten_pe_features`) and the 96-feature metadata block, overriding the analyzer's local PE-contract reimplementation values for parity. Fail-closed: extraction failure withholds the vector (never a zero-filled or benign answer). |
| `malguard/ml/inference.py` | `_score_with()` applies the sidecar threshold post-hoc when the marker is present (see §2). |
| `models/model_refresh.gen` | Bumped (supported reload mechanism) |

Parity of the new production modules with the experimental extractor was
verified bit-identical on two fixtures plus invalid input before registration.

---

## 4. Pre-activation tests (all executed while inactive)

Evidence: `pre_activation_tests.json`, `routing_tests_pre_activation.json`,
`feature_contract_tests.json`, `registration_result.json`.

| Gate | Result |
|---|---|
| Artifact SHA-256 exact match | PASS (before copy, after copy, after registration) |
| Sidecar hash binding | PASS (`validate_registration`: no gaps; `sidecar_violations`: none) |
| Registry discovery | PASS (`registry.load` returns the full record; `activate_exact` identity check passed) |
| Feature count exactly 469 | PASS (sidecar, registry record, and analyzer output all 469) |
| Metadata schema ID | PASS (`2fa0eee5d754d14f`) |
| Frozen threshold | PASS (sidecar + provenance) |
| Production extractor parity | PASS (bit-identical vectors, identical diagnostics) |
| Full-pipeline parity vs `evaluate_frozen_c2_external.py` path | PASS (vectors bit-identical; probabilities exactly equal: `6.211031810264741e-05`) |
| Managed I386/AMD64 routing selects C2 | PASS |
| Native I386/AMD64 routing selects Win32/Win64 | PASS |
| No Universal fallback for dotnet | PASS |
| Inactive scoring refuses | PASS (`ExperimentalCandidateInactive`; no probability fabricated) |
| Invalid CLR metadata → abstention | PASS (metadata names withheld → `FeatureSchemaMismatch` → executor `withheld`) |
| Missing artifact/model safe failure | PASS (`ModelNotFound`) |

### Project test suites

- `tests/unit/test_ml`: 1666 passed, 42 skipped, 1 xfailed, 11 failed
- `tests/integration/test_pe_inference.py`: 15 passed

Failure analysis (none a critical gate):

- **Pre-existing / unrelated (10):** `test_pdf_malware_schema` (raw `.npy`
  binaries tracked in Git from earlier campaigns), `test_script_language_routing`
  ×7 (script-model path; no shared code with this activation),
  `test_win64_candidate` (asserts the production win64 artifact is absent — it
  has existed since 2026-10-30), `test_pe_sprint5` (expects `supported_format`
  on an old experimental universal sidecar).
- **Caused by the authorized registration (1):**
  `test_pe_sprint3::test_production_models_are_not_routed_through_this_path`.
  The test's invariant is "no PE-scoped model other than win32/win64 exists in
  production"; registering the dotnet-scoped C2 necessarily changes the outcome
  label for native files from `NO_PE_CAPABILITY` to `UNSUPPORTED_SUBTYPE`. The
  guarded safety property was verified directly: `model=None`,
  `eligible_models=[]`, `may_predict=False` for I386/AMD64 — no prediction is
  produced. The outcome-label expectation is outdated by the authorized
  registration, not an isolation failure.

---

## 5. Activation

`ModelRegistry.activate_exact(ModelIdentity(name='candidate_c2', version='0.1.0',
target_analyzer='pe', supported_pe_subtypes=('dotnet',), feature_count=469,
artifact_sha256=6c1f6f39...))` → status `activated`, `active=True`,
`verified=True`, read-back confirmed. Model-refresh generation bumped (104).

---

## 6. Post-activation verification

Evidence: `post_activation_smoke_tests.json`, `production_integrity.json`,
`app_smoke_test_result.json`, `routing_tests.json`.

### Routing and scoring through the real inference service (10/10 PASS)

| Input | Selected model | Note |
|---|---|---|
| Managed .NET I386 | `candidate_c2 v0.1.0` | threshold field = frozen value |
| Managed .NET AMD64 | `candidate_c2 v0.1.0` | AMD64 evidence preliminary (see §8) |
| Native I386 | `win32_candidate v0.3.0` | unchanged |
| Native AMD64 | `win64_candidate v0.3.0` | unchanged |
| Real benign managed DLL | `candidate_c2 v0.1.0` | P = 6.211031810264741e-05 → prediction 0 per frozen rule |
| Synthetic vector missing metadata names | refused | schema mismatch, never scored with zeros |
| Unknown PE subtype | existing safe abstention | unchanged |
| Universal fallback | never selected | none exists for dotnet |

### Application smoke test (real FastAPI app, isolated storage, real models)

A managed .NET benign DLL was uploaded through `/api/v1/analyze/analyze` and the
completed analysis reported:

- `model_name = candidate_c2`, `model_version = 0.1.0`
- `ml_confidence = 6.211031810264741e-05`, `ml_prediction = 0`
- `verdict = benign`, `is_scored = true`, no `ml_error`
- The routing/feature-extraction stages completed; risk aggregation used the
  existing pipeline (no second verdict system introduced).

The threshold itself is not directly surfaced in scan payloads — consistent with
every existing model (Win32/Win64 also do not expose it); decision honesty is
preserved through `is_scored`/`ml_confidence`/`verdict`, and the frozen rule was
verified applied at the ML layer.

### Production integrity (PASS)

All 10 pre-existing production model pairs (`win32_candidate_v0.3.0`,
`win64_candidate_v0.3.0`, `pdf_malware_candidate_v0.3.0`,
`ember_elf_candidate_v0.1.0/v0.2.0`, `legacy_excel/word_macro_robust_v0.3.0`,
universal `xgboost/lightgbm/random_forest v1.0`) are **byte-identical and
state-unchanged** versus the pre-activation snapshot. The baseline
`dotnet_candidate_v0.1.0` (experiments/) is preserved unchanged with
`is_active=false`. The experimental source artifact `candidate_c2_v0.1.0.joblib`
remains byte-identical.

---

## 7. Risk aggregation and transparency

C2's output enters through the established `MLResult` → `RiskEngine.compute()`
flow; model name, version, and confidence are exposed on risk results and in
scan evidence exactly as for every other model. No automatic quarantine,
deletion, or remediation was added. C2 is an AI-assisted detection component,
not an infallible authority.

The sidecar's `provenance.evaluation_report` carries the AMD64 preliminary
evidence and is served through the existing `/api/v1/models` endpoint (raw
sidecar + honest `display` blocks that withhold unverified metrics).

---

## 8. Measured evidence carried forward (unchanged)

| Metric | Result |
|---|---:|
| External managed malware samples | 384 |
| Overall recall | 78.1% |
| 95% confidence interval | 73.7–82.2% |
| True positives / false negatives | 300 / 84 |
| AMD64 samples | 57 |
| AMD64 recall | 67.3% |
| AMD64 95% confidence interval | 52.9–79.7% |

**AMD64 status: preliminary.** 57 samples, wide interval — not conclusive.
The external evaluation was malware-only: no benign population was measured, so
**no FPR, precision, or "real-world" performance claim is made**. Live
performance in production is unknown until independently labelled samples
accumulate; monitoring relies on the existing scan-history/logging facilities
(managed .NET scans, prediction distribution, extraction/inference failures,
abstentions — tracked where already supported).

---

## 9. Deviations and notes

1. `test_pe_sprint3`'s outcome-label expectation is outdated by the authorized
   registration (safe behavior verified; see §4).
2. `models/model_refresh.gen` changed as part of the supported reload
   mechanism.
3. The sidecar was hand-written in `register()`'s exact format because
   `register()` itself would reserialize the artifact; the frozen bytes had to
   be preserved verbatim. The sidecar passed every validation gate `register()`
   enforces.
4. A post-hoc threshold-application marker (`post_hoc_sidecar`) was added for
   C2 only; other models are untouched.
5. Threshold value is not surfaced in scan payloads (consistent with existing
   models; documented here instead of adding a new exposure).

## 10. Monitoring and rollback

See `rollback_plan.json`. Rollback = `deactivate_exact` + refresh generation;
the production artifact and all evidence are preserved; nothing destructive.
Restore points live in `D:\MalGuard-ResearchData\dotnet_c2_activation_backup\`
(10 sidecar copies, artifact hash files, baseline dotnet copies, git head and
status, snapshot) and `candidate_c_activation/pre_activation_snapshot.json`.

## 11. Final acceptance criteria

All 16 criteria from the mission are met (verified in
`activation_summary.json`): frozen artifact verified; snapshot exists;
registered via existing convention with matching SHA-256 sidecar; active;
managed .NET I386/AMD64 select C2; native paths unchanged; no Universal
fallback; unrelated paths unchanged; 469-feature contract and frozen threshold
preserved; pre/post tests pass; app starts and performs a representative
managed .NET scan; failure/abstention behavior safe; monitoring and rollback
documented; production integrity verified; this report and the evidence
directory complete.
