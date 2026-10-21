# End-to-end detection benchmark protocol

**Status:** framework shipped in this sprint (`malguard/eval/`), with no
benchmark run published against real data — the protocol exists so a
deterministic regression gate can be built per format, and so that when one
is, its numbers cannot drift into fabrications.

**What this layer is:** the *end-to-end verdict* benchmark. It takes a fixed
manifest of labelled analysis cases plus their captured verdict records and
produces confusion-matrix metrics + coverage statistics that a later change
must reproduce exactly (or justify). It is deliberately separate from the
ML split-level harness (`scripts/evaluation`, protocol in
`docs/ml/EVALUATION_PROTOCOL.md`), which measures model discrimination on
hash-verified corpus splits. The two must never be merged into one number:
an end-to-end figure includes refusals, wrapper failures and routing rules
the model never sees.

---

## 1. Manifest format (version `1.0.0`)

```json
{
  "manifest_version": "1.0.0",
  "cases": [
    {
      "case_id": "uniquely-named-case",
      "analysis_ref": "captured/result-0001.json",
      "label": "malicious",
      "synthetic": true
    }
  ]
}
```

Enforced at load time (`malguard/eval/manifest.py::validate_manifest`):

* `manifest_version` must be exactly `1.0.0`; a bump requires updating the
  module and its tests on purpose (an unrelated manifest cannot sneak a new
  interpretation past old code).
* `label` is `malicious` or `benign` only — the two states for which ground
  truth can be *measured*. There is no "suspicious" ground truth.
* `synthetic` must be declared explicitly. Any in-repo curated or generated
  case is `true`. A `false` case (real evidence) **must** carry
  `label_evidence` naming the measured source of its label, e.g.
  `"ember2024 pdf *_test.jsonl official label"`. A hand-guessed label is
  refused — sampling unlabelled real files as ground truth is outside the
  evaluation rules.
* Captured records are read with `verdict_of_captured_record`, which accepts
  only the four verdict states (`malicious` / `benign` / `inconclusive` /
  `failed`); anything else is refused ("refusing to classify it as a
  negative").

## 2. Metric rules (`malguard/eval/metrics.py`)

Coupling (`bench_summary`) applies the verdict contract unchanged:

| Observed verdict | Counted as |
| --- | --- |
| `malicious` | predicted positive |
| `benign` | predicted negative |
| `inconclusive` | **unresolved** (coverage), never TN |
| `failed` | **unresolved** (coverage), never TN |

* **Undefined denominators → `None`** (`null` in JSON). precision with no
  predicted positives, recall with no labelled positives, FPR with no true
  negatives, accuracy/F1 on an empty resolution — each reports `None`, never
  a confident `0.0`/`1.0`. A zero-recall that *is* defined (labelled
  positives exist, none hit) stays a real `0.0`; the distinction is the
  point.
* **Coverage**: `resolved / total`, published beside every metric set;
  `unresolved` carries per-reason counts so the report can show that a
  coverage drop was refusals, not misses.
* **No format mixing**: one manifest per analyzer family. A "universal
  score" computed across PE/PDF/script cases would average away exactly the
  differences a regression gate exists to catch.

## 3. Regression-gate procedure (deterministic)

1. Freeze a manifest per analyzer family; pin it next to the captured
   analysis records (JSON with `verdict`, `status`, `ml_error` and the
   fields a diagnosis needs).
2. Run `bench_summary` and record its `summary()` output byte-comparable.
3. Gate: every changed metric is either explained by an intentional,
   documented change (then update the manifest/report with the reason) or
   the change is a regression. Because the computation is a pure function
   of the captures, this gate never depends on timing, network or machine
   state.
4. Any real-evidence manifest case keeps its `label_evidence` in the pinned
   copy, so a later reviewer can verify the label instead of trusting it.

## 4. What this sprint did NOT do

* No benchmark run was published on any real corpus; all shipped examples
  (`DEMO_SYNTHETIC_MANIFEST`) are declared synthetic.
* No real-world detection-rate claim is made by or for this layer. The only
  measured model-level figures in the repo remain the class-A held-out
  split metrics (`docs/audit/evidence/m3/heldout_split_metrics.json`,
  protocol `docs/ml/EVALUATION_PROTOCOL.md`), and their calibration remains
  unmeasured (see `docs/ml/CALIBRATION_STATUS.md`).
* The framework measures; it does not itself adjudicate *which* verdicts are
  acceptable. Setting targets (e.g. "coverage must be ≥ X") is a per-format
  decision for the team, recorded per manifest when one is frozen.

## 5. M9.1 addendum (2026-10): summary context and readiness

Two verified gaps were closed additively (`malguard/eval/metrics.py`):
`bench_summary` now refuses a repeated `case_id` (previously enforced only at
manifest load, so directly-built records could double-count), and
`summary()` publishes `level` (always `"end-to-end"`), the `contract`
(observed/resolved states, label vocabulary) and caller-supplied
`provenance` verbatim — record `manifest_version`, `evaluation_scope`, the
dataset declaration and the label-provenance summary there when freezing a
run. The full readiness/governance report with the prerequisites for a
real-world run (captured records, label authorization, runner, per-format
targets) is `docs/evaluation/BENCHMARK_READINESS.md`. No benchmark run has
been published and no real-world performance claim is made.
