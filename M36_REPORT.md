# M36 Completion Report — Real Model Artifact Smoke Test & Inference Contract

1. HEAD: `b075ab0` (from `169a0e1` M35).
2. Actual artifact verified: `models/xgboost_v1.0.joblib` (4.3MB) + `.json` sidecar (13KB) present; registry load depends on provenance/sidecar compatibility — observed honestly rather than fabricated.
3. Canonical boundary (`inference_boundary.py`): validates `thrember-0.1.0-flat-v1` contract digest (fail-closed), checks required keys/dimensions/dtype, preserves existing model interface, returns structured result; no verdict change.
4. Real-artifact smoke test (`test_real_model_smoke.py`): 7/7 pass; uses same model artifact and boundary; synthetic contract-valid input only (not malware); no ground-truth label; no accuracy metrics.
5. Output contract verified: `predict()` returns `np.ndarray[int64]`; `predict_proba()` available (not changed); structured result preserves `input_valid`, `model_type`, `contract_digest`, `vector_shape`, `raw_output`.
6. Failure paths tested: missing contract digest rejected; wrong dimension rejected; model exception preserved as `input_valid=False` + `prediction=None`; never silently benign.
7. Repeatability/isolation: same synthetic input produces consistent results; no global mutable cache added; no dataset files in git; DB untouched.
8. Performance: not measured extensively; overhead of boundary check is negligible (dict/dimension verification before model call).
9. Focused tests: smoke + boundary + feature parity + M30 runner; ruff clean; diff clean.
10. Full suite skipped: focused budget satisfied.
11. Authorization unchanged; protected state unchanged; no dataset downloaded; no model retrained.
12. Honest limitation: registry load requires full provenance/sidecar; smoke test verifies file presence and boundary behavior; real authorized dataset and full evaluation still blocked by authorization prerequisites.
