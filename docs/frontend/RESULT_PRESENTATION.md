# Result, Risk and ML Presentation

What MalGuard claims on screen, and the rule that decides whether a claim is
allowed at all.

## The one rule

**A number is displayed only if a measurement produced it.**

Everything below follows from that. When an analysis produces no risk score,
the dashboard says so in words. It does not show `0`, it does not show `0/100`,
and it does not show a filled or empty bar that a user would read as a
measurement.

## Why `is_scored` exists

`RiskResult.score` is a plain `float`, and for an analysis that was never
scored it holds `0.0` — that is its zero value, not a measurement of zero risk.

That makes the field ambiguous on its own. `0.0` legitimately means two very
different things:

- the engine ran and found nothing suspicious, **and**
- the engine never ran, because the upload failed, the format is unsupported,
  or the file is still queued.

Rendering the second as the first is the exact failure M2 and M6 were opened to
eliminate: a green `0/100` on a scan that crashed, with no error shown.

`AnalysisResult.is_scored` is the discriminator. It is not derived from the
verdict, and that distinction matters:

| Situation | `is_scored` | Verdict | Why they differ |
| --- | --- | --- | --- |
| Scored, nothing found | `True` | `benign` | agrees |
| Scored, threats found | `True` | `malicious` | agrees |
| **Scored, score was zero, verdict inconclusive** | `True` | `inconclusive` | **a score exists but does not settle the verdict** |
| Failed, queued, or unsupported format | `False` | `failed` / `inconclusive` | **no measurement at all** |

A verdict says what MalGuard concluded. A score says what the risk engine
measured. They answer different questions, so branching the UI on the verdict
mixes them up — and the breakdown is what suffers. An unscored analysis can
still carry a populated, internally consistent `breakdown`, because the
explanation engine is a separate component that runs for failures too.
Rendering that breakdown under a "Risk Factors Breakdown" heading describes a
risk analysis that was never performed.

So every risk surface branches on `is_scored`, never on the verdict.

## The three layers

### API

`AnalysisResponse.risk_score` is `Optional[float]`, set to `None` when
`is_scored` is `False`, alongside an `is_scored` boolean. A client that reads
`risk_score` alone still cannot tell `0.0` from absent, which is why the flag
ships rather than relying on the null.

`AnalysisResponse.breakdown` is still populated regardless of `is_scored`. The
API is a data contract and the payload is real; whether to *render* a breakdown
is the caller's judgement. The shipped callers all decline to.

### Dashboard detail (`analysis_detail.html`)

Gated on `is_scored`. An unscored analysis gets an explicit
"No risk score was produced for this file." in place of the factor table.

### History list (`reports.html`)

Each row shows "Not scored" where a score would go, and "No ML verdict
available" where the model verdict would go. The row is never blank where a
value belongs — silence reads as "still loading", and a list of twenty-five
silences reads as a broken page.

## Model verdicts

`ml_prediction`, `ml_confidence` and `model_name` are each `None` when there is
no model result, and are rendered as an explicit absent state rather than as a
zero confidence. `0.0` confidence is a real, reportable value — a model that
refuses to commit — and is not the same as "no model ran".

Model identity and feature-schema identity travel with the response
(`model_name`, `model_version`, `feature_schema_id`, `schema_id`). When the
versions disagree, the presentation says the schema and the model are out of
agreement rather than rendering a feature-importance chart that was computed
against a schema the active model never expected.

### Report-only predictions

Some dedicated document models are declared `report_only`. Their answer is
recorded but cannot set the system verdict, so the detection row stores an
enforcement-safe `0`. That stored value is not the model's answer, and it is
never allowed to stand where a prediction belongs.

- `ml_prediction` is the model's **actual** prediction and always agrees with
  `ml_predicted_class`. It is `None` only when no prediction was recorded; it
  is never inferred from `ml_confidence`.
- `ml_stored_prediction` is the enforcement-safe value persisted in the
  detection row. For report-only serving this is the `0` placeholder.
- `ml_prediction_status` is `advisory` for report-only serving and `enforced`
  when the prediction was allowed to become the system verdict.
- The model explanation mirrors the split with `prediction`,
  `stored_prediction`, `shadow_prediction`, `report_only` and
  `prediction_status`. Its `positive_class_score` is the malicious-class
  probability; `base_value` and `reference_output` are SHAP values on `unit`
  (`log_odds` for tree and linear models), never probabilities.
  `raw_score` and `baseline_prediction` survive only as legacy aliases of the
  two accurately named fields.
- The decision trace's `ml_prediction` event records the same split, so a
  reloaded analysis can reconstruct the advisory answer without re-running
  inference.

No consumer may present the stored placeholder as the model's prediction, and
no component may derive a class from the score alone.

## Persistence agreement: `model_signal` vs `model_output`

M10 found a latent production bug rather than a cosmetic one.

The explanation engine has always emitted a risk finding whose
`evidence` is `model_signal` — a model *prediction*, with the numbers preserved
in `analyses.model_verdict`. The `risk_findings.evidence` CHECK constraint,
created in M7, allowed only `static_indicator` and `model_output`.

The ORM declared `model_output`, so the two agreed with each other and
disagreed with the engine. Every code path that would have exposed the
mismatch was a path that had not yet run with a real finding attached.

This is why the M10 migration exists:

`malguard/db/migrations/versions/20260928_2005-f1a7c93be204_m10_risk_finding_evidence_vocabulary.py`

It widens the CHECK to `static_indicator`, `model_output` **and**
`model_signal`, and rewrites any existing `model_output` rows to `model_signal`
in both directions. Reversible because a `model_signal` finding is a model
prediction, and the prediction itself is preserved in `model_verdict`
regardless — the downgrade loses the provenance distinction, not a measurement.

Two implementation notes, both of which are the kind of thing that works in a
test and fails in a deployment:

- **The rewrite must not precede the constraint replacement.** `model_signal`
  is not in the *old* allowed set, so an `UPDATE` running while the old CHECK is
  still in place cannot write its own result. Drop first, rewrite, re-add.
- **The CHECK name is passed unprefixed.** The metadata naming convention
  expands `ck_%(table_name)s_%(constraint_name)s` at render time, so passing
  the already-prefixed name makes the convention apply the prefix a second time
  and the drop fails with `No such constraint: 'ck_risk_findings_ck_risk_findings_evidence_is_known'`.

The legacy import path is unaffected: the 152 protected records in
`data/analyses.json` carry no `evidence` key on their breakdown entries, so
`legacy_import` defaults them to `static_indicator`, which every revision of the
constraint allows.

## Coverage

`tests/integration/test_result_detail_honesty.py` (12 tests) asserts the
contract above rather than the rendered strings' exact wording: that an
unscored analysis exposes `risk_score is None` and `is_scored is False`; that a
scored analysis keeps a genuine `0.0`; that the ORM CHECK, the migration's
CHECK and the engine's emitted value agree, so the vocabulary cannot drift
silently again.

`tests/integration/test_honest_verdicts.py` (13 tests) holds the M6
presentation contract, and `tests/integration/test_dashboard_rendering.py`
guards the CSP and accessibility properties of the pages described here.
