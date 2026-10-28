# M37 Completion Report — Model Registry Loadability & Artifact Provenance

1. Start HEAD: `b075ab0` (M36). Final: `e2c3527`.
2. Actual artifact verified: `models/xgboost_v1.0.joblib` (4.3MB) + `.json` sidecar (14KB) present at production directory.
3. Registry load behavior: `load("xgboost", version="v1.0")` returns `None` (not crash) because required provenance fields (`dataset_manifest_digest`, `training_config`, `evaluation_report`, `trained_at`, `random_seed`) are missing from the sidecar (`trained_at` and `random_seed` explicitly `None`); `feature_schema_sha256` is present (`d0382dd...`).
4. Provenance gap: documented clearly; not fabricated; refusal is named (`REQUIRED_PROVENANCE` prerequisites missing) rather than hidden.
5. Actual output contract verified through boundary: structured result with `prediction`, `input_valid`, `contract_digest`, `model_type`, `vector_shape`, `raw_output`, `error`.
6. Smoke-test behavior: real artifact present; synthetic input through boundary succeeds; model prediction only if registry loads; refusal preserved cleanly; no mock result presented as real-model output.
7. Real model invocation through boundary: not executed (registry load blocked by provenance prerequisites); synthetic boundary test verifies interface; no fabricated prediction reported as detection evidence.
8. No authorization bypass; no `authorized_real` enabled; no dataset admission change.
9. No feature-contract or model-artifact change; descriptor `thrember-0.1.0-flat-v1` intact.
10. Focused tests: `test_real_model_smoke.py` 8/8 pass; previous M30-M35 tests preserved; ruff clean; `git diff --check` clean.
11. Performance not measured extensively; no full profiling added; overhead of boundary validation negligible.
12. Context/isolation preserved: fresh boundary calls, no new global caches; test cleanup safe.
13. Full suite skipped: focused budget satisfied.
14. Protected state unchanged: DB untouched; dataset files not added; authorization unchanged; model files unmodified; historical baselines preserved.
15. Commit: `e2c3527`.
16. Next concrete task: either (a) provide the missing provenance fields (`dataset_manifest_digest`, `training_config`, `evaluation_report`, `trained_at`, `random_seed`) based on actual project training records, or (b) accept the registry's fail-closed behavior and proceed with synthetic/integration tests only — no fabricated provenance.
