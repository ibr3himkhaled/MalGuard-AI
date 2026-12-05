# Candidate C2 Production Activation — Evidence Directory

Controlled production activation of the frozen managed-.NET model
`candidate_c2_v0.1.0` (LightGBM, 469 features, threshold
`0.05529586085077469`), scoped strictly to the `pe`/`dotnet` route.

Full report: `docs/reports/MALGUARD_DOTNET_C2_PRODUCTION_ACTIVATION_REPORT.md`

## Contents

| File | Purpose |
|---|---|
| `pre_activation_snapshot.json` | Full production inventory, hashes, activation states, git state, baseline dotnet model, C2 record — taken before any change |
| `make_pre_activation_snapshot.py` | Snapshot script |
| `register_candidate_c2.py` | Verbatim artifact copy + hand-written sidecar mirroring `register()` format, validated before writing |
| `registration_result.json` | Registration validation output |
| `activate_candidate_c2.py` | Activation via the supported `ModelRegistry.activate_exact` mechanism |
| `activation_result.json` | Activation result + hash re-verification (source + production unchanged) |
| `routing_tests_pre_activation.py` / `.json` | Routing matrix while inactive (11/11 PASS) |
| `routing_tests.json` | Routing matrix, pre + post activation |
| `feature_contract_parity_test.py` / `feature_contract_tests.json` | Production serving path vs the validated external-eval path: bit-identical 469-name vectors, exactly equal probabilities |
| `pre_activation_tests.json` | Consolidated pre-activation gates + project suite results |
| `post_activation_smoke_tests.py` / `.json` | End-to-end smoke through the real inference service after activation (10/10 PASS) |
| `production_integrity_check.py` / `production_integrity.json` | Every production model hash + activation state vs snapshot; baseline dotnet and experimental source artifact unchanged |
| `rollback_plan.json` | Non-destructive rollback procedure |
| `activation_summary.json` | Final summary |

## Key facts

- Frozen artifact SHA-256: `6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293` — verified repeatedly; the copy in `models/` is byte-for-byte.
- Sidecar: `models/candidate_c2_v0.1.0.json` in the registry's own format, hash-bound, `supported_pe_subtypes=["dotnet"]`, `is_active=true` (set only via `activate_exact`).
- Threshold applied post-hoc in the serving path, gated on `provenance.threshold_application == "post_hoc_sidecar"` (fail-closed).
- Baseline `dotnet_candidate_v0.1.0` preserved unchanged and inactive; no other model touched.
- Production modules added: `malguard/ml/dotnet_metadata_schema.py`, `malguard/ml/dotnet_metadata_features.py`, `malguard/ml/dotnet_hybrid_schema.py`; minimal edits to `malguard/analyzers/pe/analyzer.py` (DOTNET-only hybrid layer), `malguard/ml/engine.py` (register the hybrid contract; explicit `compatible_models` exception in `_schema_for`), `malguard/ml/inference.py` (post-hoc sidecar threshold application in `_score_with`).
- No malware was executed. No retraining, threshold change, or unrelated production change.
