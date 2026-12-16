# PE Model Enforcement Consistency

Date: 2026-12-16
Reference analysis: `e3728b89-f042-4364-aae7-ad2382b6bffd` (PE, Intel installer)

## 1. Contradiction observed

The stored record said all of the following at once:

| Field | Stored value | Contradiction |
|-------|--------------|---------------|
| `configured_enforcement_mode` | `full_enforcement` | configuration only |
| `effective_enforcement_mode` | `report_only` | no enforcement authority |
| `enforcement_eligible` | `false` | no enforcement authority |
| `prediction_status` | `advisory` | no enforcement authority |
| `report_only` | `false` | claims the result is not report-only |
| `shadow_prediction` | `null` | model answer has nowhere to live |
| `prediction` | `0` | placeholder, not the model's answer |

The model had actually scored: raw probability `0.027511587366461754` against a
sidecar threshold `0.4173818315437171`, giving class `0`. Under report-only
serving that class belongs in `shadow_prediction`, and `report_only` must be
`true`. A reader could not tell whether the prediction was enforced, advisory, or
absent.

## 2. Governance semantics applied

The rule now enforced everywhere: **effective mode and eligibility decide the
serving flag; the model answer is preserved separately.**

- `malguard/ml/enforcement.py` — `apply_decision` still sets the configured and
  effective modes, eligibility, reason, experimental flag and `governance_applied`.
  When the decision is not enforceable (or the effective mode is
  `report_only`/shadow/disabled/inactive), it sets `report_only = True` and, if
  `shadow_prediction` is empty, copies the current `prediction` into it. Nothing
  is invented: the placeholder class is the recorded model class.
- `malguard/ml/inference.py` — both sidecar-threshold and registry-missing
  report-only paths set `report_only` and preserve the class as the shadow answer.
- `malguard/api/analysis_store.py` — `_restore_ml_governance` derives
  report-only state from the effective mode and from `enforcement_eligible is
  false`, even when a legacy record stored `report_only=false`. It preserves an
  explicitly stored binary `shadow_prediction`; otherwise it reconstructs a
  class only from a validated positive-class score plus a verified post-hoc
  threshold (`sidecar.threshold` / `provenance.threshold`). A missing or
  malformed score, threshold or rule leaves the historical class unavailable
  with a recorded reason. The enforcement-safe `prediction` placeholder is never
  copied into `shadow_prediction`.
- `malguard/security_intelligence/explanations.py` — `_prediction_facts` derives
  `report_only` from the serving flag, the effective mode, and eligibility before
  choosing the canonical prediction. `prediction_status` is `advisory` exactly
  when the prediction lacks authority, so `report_only=false` beside `advisory`
  can no longer be produced. The canonical class is `shadow_prediction` in
  report-only serving, `prediction` otherwise.
- `malguard/common/types.py` — `MLResult.effective_prediction` and
  `prediction_is_advisory` already encoded this; the docstrings now match the
  enforced rule.

With the reference record restored under the current code: `report_only=true`,
`shadow_prediction=0`, `effective_prediction=0`, `prediction_status=advisory`,
`effective_enforcement_mode=report_only`, `enforcement_eligible=false`. The
class is reconstructed from the recorded positive-class score `0.0275` and the
verified `sidecar.threshold` `0.4174` (score below threshold), and the source is
recorded as `reconstructed_from_positive_class_score`. The stored `prediction`
stays `0` as the non-enforcing placeholder and is not treated as evidence.
Static risk is untouched: advisory predictions never cancel static findings and
never force `Benign`.

## 3. Static/ML separation

- `RiskEngine` keeps static score authoritative. A report-only or ineligible
  prediction is described as advisory and contributes no factor.
- Uncapped raw model scores are never rendered as calibrated probabilities. The
  reference artifact records `calibration_status=not_recorded`, and the
  probability remains a model score, not a malware likelihood.
- An advisory/benign model answer cannot remove, down-weight, or override a
  static finding. Regression tests pin this on a signed PE with independent
  entropy/import evidence.

## 4. Candidate and selection wording

- The current `model_selection._selection_reason` reports a single executable
  same-route candidate as "only executable same-route candidate", and appends
  the insufficient-evidence wording when `comparison_status != "comparable"`.
  It does not claim a performance comparison that never happened.
  `tests/unit/test_ml/test_apk_central_route.py` pins both the required phrase
  and the absence of "winner among 1".
- The reference record's stored legacy string ("winner among 1") describes the
  old policy, not current behaviour; it is not rewritten in storage.
- No activation or selection policy change was made: the Win32 candidate
  remains experimental and report-only (`experimental=true`,
  `enforcement_eligible=false`), and no model selection, metric, threshold or
  feature set was altered.

## 5. Verification

- `tests/unit/test_ml/test_report_only_consistency.py` — report-only decision
  marks the result and preserves the answer; an enforceable decision does not;
  legacy restore never copies the placeholder, reconstructs only from a
  verified score and post-hoc threshold, preserves explicit shadow classes, and
  reports an unavailable class with a reason across the API, model explanation
  and decision trace.
- `tests/unit/test_security_intelligence/test_explanations.py` — an advisory
  explanation is now required to report `report_only=true`, matching its
  `prediction_status`.
- `tests/unit/test_advisory_prediction_presentation.py`,
  `tests/unit/test_security_intelligence/test_report_only_verdict.py` — API
  presentation and verdict logic unchanged and passing.
