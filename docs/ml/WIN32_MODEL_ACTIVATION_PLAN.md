# Win32 Model Activation Plan

**Status: not activated, not eligible for activation, and not activated by this
document.**

This is the plan for what activation would require, written while the model is
still experimental. It is deliberately a *plan* rather than a procedure to be
followed this sprint: PE Sprint 5 withholds activation authority, and a document
that read like a checklist would be an invitation to complete it.

---

## 1. Where the model stands today

| Property | Value |
| --- | --- |
| Artifact | `experiments/exp-004-win32-model/exp-004-win32-model.joblib` |
| Sidecar | `experiments/exp-004-win32-model/win32_candidate.sidecar.json` |
| `supported_format` | `pe` |
| `trained_subtypes` | `["win32"]` |
| `is_active` | `false` |
| `activation.auto_activate` | `false` |
| Written to `models/` | no — the writer refuses by path |

Nothing in this repository can activate it. `train_pe_experiment` has no flag
that writes to the production directory or sets `is_active`;
`stamp_win32_sidecar` raises `SystemExit` if the output path falls under
`models/`; `stamp_provenance` is the only writer of production sidecars and
this model is not one of them.

---

## 2. Why it is not activated now

Not because the numbers are bad — that has not been decided, and this document
does not decide it. Activation is withheld because:

1. **The sprint does not grant the authority.** The mandate is to train,
   evaluate and record. Promotion is a separate decision with its own review.
2. **A Win32-only model changes what the product can be trusted on.** The three
   shipped models declare no PE subtype capability at all, so today ML abstains
   on every PE upload and the static analyzer's findings stand. Activating a
   Win32-scoped model turns an unconditional abstention into a conditional
   answer — correct, but a change in kind, not degree.
3. **The threshold is one run old.** It was selected on one validation window
   of one corpus. §5 below is the evidence that would have to accumulate before
   that stops being a fresh number and starts being a settled one.

---

## 3. What activation would change

`malguard.ml.pe_routing.route_pe` already exists and is already tested with a
Win32 capability. Activation is the step where a model with
`target_analyzer: "pe"` and `supported_pe_subtypes: ["win32"]` becomes eligible
for `RoutingOutcome.PREDICT` on I386 PE uploads.

What it would **not** change:

* `malguard.ml.engine.MLEngine` — the production entry point resolves on
  `target_analyzer` alone, which is the historical path and stays as it is.
* Behaviour for Win64, .NET, unknown or unreadable PE — those keep abstaining,
  because `can_score()` returns `False` and the refusal names the model's scope.
* Behaviour for non-PE uploads — untouched.
* Static-analysis findings — ML answers would be additional, not
  authoritative.

---

## 4. Preconditions, all of them, in order

Each is a gate. A gate that cannot be evidenced is not passed by being
discussed.

### G1. Two runs agree

The training run must be reproduced from the same seed and the same corpus
digest, with the split, feature list, threshold, `threshold_objective` and
metric values matching. Timestamps and log ordering may differ; nothing else
may. Any other difference is a determinism defect and stops here.

### G2. The evaluation report exists and is complete

`evaluation.json` must carry, at minimum:

* `headline.validation` and `headline.test` as separate blocks at the same
  threshold;
* the full metric set in both, with `nan` rather than `0.0` where a metric was
  not computable;
* `per_subtype.evaluation_pool.by_subtype` covering the non-Win32 pool;
* `challenge.all_formats_unfiltered` **and** `challenge.detected_win32_only`;
* `three_model_comparison.identity_digest` and the three arms scored through it;
* `claims_not_made` including "no winner is declared".

### G3. The sidecar verifies

`stamp_win32_sidecar` exits 0, which means `verify()` returned no problems:

* `supported_format` and `target_analyzer` agree;
* `trained_subtypes == ["win32"]`;
* `ModelCapability.from_sidecar` reads back PE-scoped;
* `can_score(WIN32)` is `True` and `can_score(WIN64)` is `False`;
* `provenance.evaluation_subtypes` covers `trained_subtypes`, so
  `unevaluated_claims()` is empty;
* `is_active` and `auto_activate` are `false`.

### G4. Production state is provably untouched

* `models/xgboost_v1.0.json` (and the other two) still declare
  `supported_pe_subtypes` absent — `TestProductionSidecarsAreUntouched` asserts
  it against every `models/*.json`.
* `is_active` on every production sidecar is unchanged.
* No row was added to or altered in the production database.
* The test suite passes, including the routing tests that require the
  production models to keep yielding `NO_PE_CAPABILITY`.

### G5. A human decides, and records the decision

Activation is a registry operation performed by a person after reading the
metrics, not by a script after reading a threshold. The record must state which
numbers were read and which threshold is being shipped.

### G6. There is a rollback

A named procedure that returns ML to unconditional abstention on PE uploads,
with the step written down *before* the change rather than during an incident.

---

## 5. Evidence that would strengthen the case

Not gates — the sprint does not require them — but the things that would turn
"a model that reproduces" into "a model that can be trusted on new files":

* **Threshold stability.** The validation-selected threshold should be
  re-derived on a later window and should land close to the one being shipped.
  A threshold that moves substantially between adjacent windows is a symptom of
  a decision boundary sitting on noise.
* **Calibration held up on test.** Brier and ECE on the test partition close to
  their validation values, not merely good in isolation. Divergence means the
  operating point does not travel.
* **The false-negative rate on the challenge set.** The challenge set is
  AV-evasive and all-malicious, so it is the one place where "does it still
  find malware that is trying not to be found" gets a direct answer. It is
  reported PE-filtered so that non-PE failures are not attributed to it.
* **Per-subtype refusal behaviour re-checked against a real upload path.**
  The routing tests use synthetic features; an end-to-end check through the
  dashboard that a Win64 file still abstains is a different and stronger
  observation.
* **The incumbent comparison read as a regression risk.** If the candidate
  scores materially worse than `xgboost_v1.0` on identical samples at their
  respective fixed thresholds, activation is the wrong direction regardless of
  how the candidate scores in isolation.

---

## 6. What activation must not become

* **Not a promotion by drift.** `is_active` should not become true because
  someone edited a sidecar while looking at it.
* **Not a pooled claim.** "Supports PE" is not what this model does. It
  supports Win32 PE. The sidecar says so in two fields, and any change that
  collapses those into one has lost information.
* **Not a coverage claim by measurement.** Being *scored* on the evaluation
  pool (Win64, .NET, unknown, unreadable) is a coverage measurement. It is
  recorded as `provenance.coverage_measured_subtypes`, explicitly separate from
  `provenance.evaluation_subtypes`, precisely so that it cannot be read as a
  capability claim.
* **Not a downgrade of what is already known.** The static analyzer's findings
  stand whether or not ML answers.

---

## 7. If activation happens

1. Record which gates G1–G6 were evidenced and where the evidence lives.
2. Record the exact threshold and the artifact SHA-256 being promoted.
3. Set `is_active` through the registry, not by editing the file.
4. Re-run `tests/unit/test_ml/test_pe_sprint5.py` **and** the production-sidecar
   tests afterwards — the second group is the one that fails if the change
   reached further than intended.
5. Re-run the routing verification so the four outcomes are observed again with
   the activated model present.
6. Leave the rollback from G6 within reach.

---

## 8. If activation does not happen

Nothing is lost. The sprint's deliverables — a frozen curated corpus with
digests, a measured near-duplicate audit, two baselines on one split, a
per-subtype evaluation, a declared capability and a routing path that abstains
correctly — all stand as evidence regardless. An abstaining model with a
measured scope is a better outcome than an activated model with an unmeasured
one.

---

## See also

* `docs/ml/PE_EVALUATION_PROTOCOL.md` — the rules the numbers were produced under
* `docs/ml/WIN32_MODEL_EVALUATION.md` — the numbers themselves
* `docs/ml/PE_SPRINT_5_REPORT.md` — the run and its verdict
* `docs/ml/PE_SAFE_ROUTING.md` — the routing design this feeds
