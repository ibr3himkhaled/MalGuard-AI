# M9.4 — Detection Pipeline Hardening & Contract Enforcement — Completion Report

**Status:** COMPLETED (one defect fixed; all other candidate defects verified sound,
already pinned, or not reproduced).
**Baseline:** branch `main`, HEAD `e3cabb6`, clean tree, 35 commits ahead of
origin/main, nothing pushed. **Final:** HEAD `M9_4_DETECTION_BOUNDARY_HARDENING`,
clean tree, nothing pushed.

---

## 1. What was inspected

* Analyzer routing and the type boundary (`core/analyzer_router.py`,
  `core/file_type_detector.py`, `analyzers/base.py`, the PDF/APK/PE analyzer
  entry points).
* Feature-contract enforcement (`ml/schema.py`, `ml/engine.py`,
  `ml/universal_schema.py`) and the producer/consumer pair
  (`analyzers/*_features` merged with `ml/universal_features`).
* Inference and deployment gates (`ml/inference.py`, `ml/routing.py`,
  `ml/compatibility.py`).
* Analysis-outcome accounting (`common/types.py` `AnalysisResult.verdict`,
  `risk/engine.py`, `api/presentation.py`, `api/routes/analyze.py`,
  `api/analysis_store.py`, `execution/executor.py`, `execution/worker.py`,
  `execution/pool.py`, `execution/contracts.py`).
* Existing M9.1–M9.3 regression suites and the eval/manifest validation.

## 2. Findings

### FIXED — the feature-contract gate crashed on float64-unrepresentable ints

**Violated invariant.** `ml/schema.py`::_is_finite's documented contract: a
vector that cannot be a valid model input is *refused with a compatibility
report* / `FeatureSchemaMismatch`, never crashes the gate.

**Reproduction.** `FeatureVector`'s value union includes `int`. For an int
larger than float64 can hold (`10**400`), `float()` raises `OverflowError`
while a *string* like `"1e999"`—which overflows the same way numerically—saturates
to `inf` and is refused. `_is_coercible` short-circuits `True` on
`isinstance(value, int)` without converting, and `_is_finite` called
`float()` catching only `(TypeError, ValueError)`, so:

* `check_feature_schema` raised a raw `OverflowError` (demonstrated);
* `MLEngine.check_compatibility` raised `OverflowError` instead of returning
  an incompatible report (demonstrated with a stubbed registry);
* `MLEngine.predict` raised `OverflowError` instead of
  `FeatureSchemaMismatch` (demonstrated).

**Observable impact.** Every other non-measurement (`"abc"`, `nan`, `inf`)
produces an honest refusal. This one produced an uncaught exception class; in
the production analysis path (`executor._predict`) the exception fell into the
generic `except Exception` branch and was logged as "ML prediction
**unavailable**" (reads as an infrastructure fault) rather than
"withheld: feature schema mismatch" — the refusal reason class is
misstated. The verdict remained honestly inconclusive either way, so this was
an accounting/observability defect of the gate, not a scoring defect.

**Smallest correction.** Catch `OverflowError` alongside
`(TypeError, ValueError)` in both pure predicates (`_is_coercible`,
`_is_finite`). An out-of-range value is now reported in the `nonfinite`
bucket — from the model's point of view it is exactly as unusable as an
infinity — and in-range behaviour is bit-for-bit unchanged (an `int` short-circuits
`True` in `_is_coercible` before any conversion, exactly as before).

**Compatibility implications.** None. No contract, schema version, feature
order, threshold or verdict rule changed; the fix only makes the documented
refusal reachable for a value class the union type already permits. The
three production tests that pin coercible/nonfinite behaviour are untouched
and still pass.

### VERIFIED BY EXISTING TESTS

* **Refused/failed ≠ clean.** Four-state verdict semantics, terminal-state
  guard, `set_status` guarded transitions, and the injected-failure tests:
  `tests/unit/test_common/test_verdict.py`,
  `tests/unit/test_history/test_verdict_column_consistency.py`,
  `tests/unit/test_api/test_analysis_store.py::test_a_terminal_state_cannot_be_reopened`,
  `::test_a_failed_write_leaves_nothing_behind` (29 tests in this pass).
* **Re-analysis consistency.** Findings replaced, not accumulated:
  `test_analysis_store.py::test_a_re_analysis_replaces_findings_instead_of_accumulating`;
  a withheld inference leaves no stale detection row (`_upsert_detection`
  deletes it) and `pe_subtype` is written unconditionally (including as NULL).
* **Unsupported formats refused consistently.** Content-signature-first
  detector (`test_file_type_detector.py`), router refusal for unknown
  families (`test_analyzer_router.py`), upload-time 422 before persistence
  (`integration/test_file_type_validation.py`).
* **Analyzer exceptions → documented outcome.** The worker answer frame
  (`ok: false`) becomes a `failed` record with an `error` string and never a
  verdict; worker fixtures (`tests/fixtures/workers/*`) exercise crash, hang,
  memory and noise paths (`integration/test_worker_protocol.py`,
  `test_analysis_status.py`, `test_m4_isolation.py`).
* **Unresolved ≠ true negative in evaluation accounting**, and synthetic-vs-real
  provenance honesty: pinned by `tests/unit/test_eval/test_benchmark_framework.py`
  and `test_readiness_validation.py` (36 tests, verified M9.3).
* **No ML in analyzers; exactly one inference path; PE routing + deployment
  gate**: `test_no_ml_in_analyzers.py`, `test_inference_service.py`,
  `test_routing_validation.py`, `test_pe_subtype_routing.py`,
  `test_win32_model_routing.py`.

### NOT REPRODUCED (candidate found during the audit, cleared)

* **Static/universal feature-merge clobber in `{**static, **universal}`**
  (PDF and APK analyzers). The only overlapping keys are `entropy` and
  `file_size`, and both extractors measure the *same quantities the same
  way* (static's rounded 4.7616 vs universal's 4.7615904… on a synthetic
  minimal PDF — a rounding difference, not a semantic conflict). The merged
  value the risk engine reads is therefore the same measurement; no
  correction indicated.
* **"Empty extraction mistaken for a fully observed vector."** An empty dict
  against the universal contract is refused (55 required keys missing,
  `compatible=False`); optional zero-fill is recorded as `zero_filled`, and
  `_vectorize` refuses any *required* key's absence as a second, independent
  gate.

### DOCUMENTED LIMITATION (unchanged from M9.2; not re-litigated)

* A signature-confirmed malformed PDF/APK still produces a contract-shaped
  vector from the byte-level extractor and is scored by the universal model —
  the fabricated-vector finding. Per the M9.4 constraints it is not
  addressed by thresholds, confidence reinterpretation or generic `is_pe`
  handling; the path to an authorized evaluation remains
  `docs/evaluation/PRE_EVALUATION_PLAN.md` (P1/P2/P6 open) and the
  refusal-gate memo's conclusion stands.
* `NO_PE_CAPABILITY` PE uploads are still answered by the active universal
  model — the documented historical fallback, retained by design.

## 3. Production code changed

* `malguard/ml/schema.py` — `OverflowError` added to the refusals of
  `_is_coercible` and `_is_finite` (two `except` clauses + docstrings).
  No other production file touched.

## 4. Tests added

`tests/unit/test_ml/test_schema_guard.py`:

1. `test_values_outside_float64_range_are_refused_not_raised`
2. `test_engine_predict_refuses_out_of_range_integers_with_the_schema_error`
3. `test_check_compatibility_reports_out_of_range_integers_without_raising`

## 5. Exact commands and results

```
pytest tests\unit\test_ml\test_schema_guard.py tests\unit\test_ml\test_schema_contract.py
       tests\unit\test_ml\test_universal_schema.py tests\unit\test_ml\test_engine_annotations.py
       -q -p no:randomly   -> 51 passed
pytest tests\unit\test_common\test_verdict.py tests\unit\test_history\test_verdict_column_consistency.py
       tests\unit\test_ml\test_routing_validation.py tests\unit\test_analyzers\test_analyzer_router.py
       -q -p no:randomly   -> 29 passed
ruff check malguard\ml\schema.py tests\unit\test_ml\test_schema_guard.py -> All checks passed!
```

Focused runs only; the full suite was not needed for a two-clause change in
one pure-predicate module. No failures, no skips.

## 6. Integrity confirmations

* No restricted dataset accessed; no sample executed; no external service used.
* No model artifact changed (`models/xgboost_v1.0.joblib` digest unchanged:
  `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8`).
* No feature *contract* change (universal schema names/order/version
  untouched; `schema_version` stays `1.0.0`).
* No threshold, risk weight, verdict-policy or production-routing change.
* No production refusal gate introduced from the M9.2 finding.
* Local commits only; nothing pushed.
