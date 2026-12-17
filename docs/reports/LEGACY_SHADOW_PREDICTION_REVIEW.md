# Legacy report-only prediction restoration review

Scope: PR #114, branch `fix/script-ml-refusal-state`. This review covers only the
legacy report-only restore path. It does not retrain, re-feature, re-threshold or
reweight the model, and it does not change any risk score or enforcement policy.

## 1. The defect

`malguard/api/analysis_store.py::_restore_ml_governance` rebuilt the ML fields
for a stored analysis row. When the row was report-only and stored no shadow
class, the old code did this:

```python
elif ml.report_only:
    ml.shadow_prediction = ml.prediction
```

A legacy report-only row stores `prediction = 0` as an *enforcement-safe
placeholder*, not as the model's answer. Copying it into `shadow_prediction`
published a historical "benign" class that the row never recorded. The same
placeholder could equally have represented an unavailable answer, so the restore
was inventing a class from a value whose only meaning was "do not enforce".

The reference record makes the ambiguity concrete. It stores:

| Field | Stored value |
|-------|--------------|
| `prediction` | `0` (placeholder) |
| `shadow_prediction` | `null` |
| `confidence` | `0.027511587366461754` |
| `threshold` | `0.4173818315437171` |
| `threshold_source` | `sidecar.threshold` |
| `configured_enforcement_mode` | `full_enforcement` |
| `effective_enforcement_mode` | `report_only` |
| `enforcement_eligible` | `false` |

The stored `prediction` alone cannot distinguish "model said benign" from "model
answer was withheld". The verified score and threshold can.

## 2. Precedence now implemented

`_legacy_shadow_class` resolves in this order and never falls back to the
placeholder:

1. **Explicit stored shadow class.** A stored `shadow_prediction` of `0` or `1`
   is authoritative and is preserved (`source = "recorded"`). A stored value
   that is not a binary class (bool, `7`, `"x"`, …) is rejected.
2. **Verified reconstruction.** Only when the record carries a positive-class
   score in `[0.0, 1.0]`, a finite threshold in `(0.0, 1.0)`, and a
   `threshold_source` whose decision rule is the project's own post-hoc rule —
   `sidecar.threshold` or `provenance.threshold` — the class is recomputed as
   `int(confidence >= threshold)`. The source is recorded as
   `reconstructed_from_positive_class_score`.
3. **Unavailable.** Everything else (missing metadata, non-finite scores,
   `model_native` or empty threshold source) leaves `shadow_prediction = None`
   with `shadow_prediction_unavailable_reason` set to a fixed explanation. The
   reason text never names Benign or Malicious.

`model_native` is deliberately excluded: a native estimator applies a class
boundary internal to the artifact that this store cannot verify.

The restore also writes the resolved values back into the `ml_governance` block
so the persisted governance, the `MLResult` fields and the decision trace cannot
disagree.

### Why `int(confidence >= threshold)`

`malguard/ml/inference.py::_apply_sidecar_threshold` derives the prediction with
`int(confidence >= record.threshold)` and `confidence` is the positive (malicious)
class probability. That is the only post-hoc rule that produced these stored
values, so it is safe to invert for the two accepted sources. No other rule is
assumed.

## 3. Reference record outcome

With the current code the reference row restores to:

- `report_only = true`
- `shadow_prediction = 0` via `reconstructed_from_positive_class_score`
  (`0.0275 < 0.4174`)
- `effective_prediction = 0`
- `prediction_status = advisory`
- `ml_stored_prediction = 0` (placeholder preserved separately)
- static risk **32.2 Medium** unchanged; no Benign conversion

The reconstruction is honest: the class is derived from a score and a verified
rule, and the source is published next to it. It is not copied from the
placeholder.

Direct verification against the stored row (not a synthetic fixture) returns
`(0, "reconstructed_from_positive_class_score", None)`. Two controls make the
distinction visible: the same record with a malicious score (`0.95`) reconstructs
`1`, while the old placeholder copy would still publish `0`; and dropping the
threshold rule returns `(None, None, "<unavailable reason>")` instead of a class.

## 4. Tests

`tests/unit/test_ml/test_report_only_consistency.py` (all passing):

| Scenario | Test |
|----------|------|
| fresh report-only marks result, keeps answer | `test_report_only_decision_marks_the_result_and_keeps_the_model_answer` |
| enforceable decision not marked report-only | `test_enforceable_decision_does_not_mark_report_only` |
| **A** placeholder + no metadata → unavailable | `test_a_legacy_placeholder_without_metadata_stays_unavailable` |
| **B** placeholder + broken score → not reconstructed | `test_a_legacy_placeholder_with_a_broken_score_is_not_reconstructed` |
| **C** verified score/threshold → benign class | `test_verified_score_and_threshold_reconstruct_the_benign_class` |
| **D** verified score/threshold → malicious class | `test_verified_score_and_threshold_reconstruct_the_malicious_class` |
| **E** explicit shadow preserved | `test_explicit_shadow_prediction_is_preserved_without_reconstruction` |
| non-binary stored shadow fails safe | `test_an_invalid_stored_shadow_class_fails_safe` |
| **F** enforceable current prediction unchanged | `test_enforceable_current_prediction_is_unchanged` |
| **G** malformed metadata not guessed | `test_malformed_threshold_metadata_is_not_guessed` |
| API / explanation / trace agree | `test_api_explanation_and_trace_agree_on_historical_unavailability` |

The last test asserts the analysis response (`ml_prediction = null`,
`ml_stored_prediction = 0`, `ml_predicted_class = null`, status `advisory`), the
`ModelExplanation` (`prediction = null`, `prediction_status = advisory`,
`prediction_unavailable_reason` set) and the decision trace (placeholder stored,
class absent, same reason) all tell the same story.

## 5. Limitations

- The reference Intel installer bytes and CAPA binary are still absent locally, so
  the stored reference row was inspected but not re-executed end to end.
- A legacy row that lost both its shadow class and its score/threshold metadata
  can never be recovered. It is now reported as unavailable, which is the honest
  answer.
- Only the two known project threshold sources are reconstructed. Any future
  post-hoc source must be added explicitly; the code does not guess.
