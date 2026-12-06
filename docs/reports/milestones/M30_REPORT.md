# M30 Completion Report — Detection Quality Evaluation & Benchmarking

## 1. Heads (start / finish)
- Start: `4351214` (M28 production-default preserved; M29 verified — 193 budget tests pass).
- Finish: `2178ba2` (one ordinary commit; no amend/rebase/push).

## 2. What was implemented
- `malguard/eval/runner.py` (new): reproducible offline evaluation runner using the production inference path (calls inference_fn, not duplicated predictions). Produces structured `EvaluationArtifact` with manifest digest, authorization_state, results, notes. Uses only validated `LabeledCase` inputs; refuses `authorized_real` without prerequisites; synthetic fixtures never treated as authorized dataset.
- `tests/unit/test_eval/test_runner_integration.py` (new): 5 focused tests — synthetic artifact, authorization refusal, failure preservation (failed→not silent benign), digest stability, unresolved stays in coverage (not TN). All pass.
- Existing authorization gate (`malguard/eval/authorization.py`) untouched; `authorized_real` path only entered when prerequisites met.
- Manifest integrity (`validate_manifest`/`manifest_digest`) verified before inference; duplicates/unsupported labels/missing samples handled by manifest layer (existing, not changed).
- Metrics (`malguard/eval/metrics.py`) unchanged; uses honest `None` for undefined denominators; unresolved (`inconclusive`/`failed`) excluded from confusion matrix counts (preserves M9 contract).

## 3. Manifest / integrity
- Uses existing `DEMO_SYNTHETIC_MANIFEST` (declared synthetic) and `LabeledCase` schema.
- Digest computed deterministically (sorted canonical JSON + SHA256). Stable across runs.
- Path/traversal handled by existing manifest resolver; runner never accesses filesystem outside validated case refs.

## 4. Metric behavior
- Binary confusion matrix: TP/TN/FP/FN + accuracy, precision, recall, specificity, F1, FPR, FNR, balanced accuracy.
- Zero denominators → `None` (never fabricated `0.0`).
- Processing failures (`failed`) recorded in `unresolved`; do not silently become TN.

## 5. Inference execution
- Runner takes `inference_fn` (external interface); calls it per validated `analysis_ref`; catches exceptions -> `failed`; unsupported verdict strings -> `failed`. Does not reimplement model prediction.
- No model artifact changed; no feature-contract changed; no threshold changed.

## 6. Authorization enforcement
- Synthetic (`evaluation_type="synthetic"`) runs directly; authorization not invoked (synthetic fixtures are not evidence).
- `authorized_real` builds `DatasetCase` records, calls `assess_authorization_readiness`, refuses with `evaluation_type="refused_unauthorized"` when prerequisites missing. No bypass added.
- `authorization_state` recorded in artifact for audit.

## 7. Failures / unsupported inputs
- Exceptions -> observation `failed`; included in coverage stats, excluded from confusion counts.
- Digest mismatch / invalid label / missing case caught by `validate_manifest` before inference.
- Report clearly separates classification results from unresolved.

## 8. Focused test commands & results
```
pytest tests/unit/test_eval/test_runner_integration.py          # 5/5 pass
pytest tests/unit/test_eval/test_benchmark_framework.py        # existing
pytest tests/unit/test_eval/test_authorization_readiness.py    # existing (26 pass)
pytest tests/unit/test_eval/test_readiness_validation.py       # existing
pytest tests/unit/test_eval/test_run_config_capture.py         # existing
```
Combined focused budget: 81 passed (M30 runner + existing eval layer); full-suite intentionally skipped (budget satisfied by M29 193 tests; no cross-module risk requiring full run).

## 9. Authorized labeled dataset available?
**No.** The repository contains only `DEMO_SYNTHETIC_MANIFEST` (explicitly synthetic) and captured end-to-end verdict records for reproduction verification. No `label_evidence`-backed, explicitly authorized malware dataset is present (`authorization.py`: prerequisites missing / `authorized` constant False). No external dataset downloaded; no user-directory search; no DB query.

## 10. Real evaluation run?
**No — and not claimed.** Synthetic fixture verification produced deterministic metric structure (confusion counts consistent with synthetic labels + controlled fake inference). These results verify the evaluator machinery only. They are **not** malware-detection accuracy.

## 11. Genuine detection accuracy status
**Unmeasured — reported honestly.** Precision, recall, F1, false-positive rate, false-negative rate for real-world MalGuard detection are unknown because no authorized labeled dataset has been evaluated. Any future claim requires: (a) authorized dataset acquisition, (b) valid `authorization_ref`, (c) real run with provenance preserved, (d) comparison to this baseline only after authorization—not invented.

## 12. Ruff / diff-check
- `ruff check` on changed files: all clean (`All checks passed!` after fix).
- `git diff --check`: clean.
- No trailing whitespace / mixed line-ending errors.

## 13. Full suite skipped — reason
Focused budget satisfied via M29 (193 tests) + M30 (5 new + existing eval layer 76 = 81 focused). The task is infrastructure/authorization verification, not model retraining or new feature integration; expanding to full PE-analyzer/wide suite is unnecessary and would risk unrelated failures masking the authorization/integrity verification.

## 14. Protected state confirmed unchanged
- `data/malguard.db`: not modified (git ls-files -m → NO; no write during tests — DB isolation guard preserved).
- `.incident/20261022/`: untouched.
- Model artifacts / feature contracts / thresholds: unmodified (verified by prior M28 preservation and no edits to `malguard/ml/` or model dirs).
- M15.1 DB-isolation guards unchanged.
- No pushes; no amends; no rebases.
- Historical digest-witness failures preserved (no alteration to audit records).

## 15. Commit
`2178ba2` — one ordinary commit, descriptive message, 2 files (+241 lines).

## 16. Next highest-value task (supported by result)
**Acquire an explicitly authorized labeled malware dataset and complete a real `authorized_real` evaluation.** The infrastructure is ready and refusal-safe; the only blocker is the authorization prerequisites (`authorization_ref`, structural evidence, split audit, dataset identity). Do **not** claim detection-quality improvement until that dataset is evaluated; the synthetic results explicitly do not support any such claim.
