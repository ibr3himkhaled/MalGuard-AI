# Benchmark readiness and evaluation governance (M9.1 WS3)

**Date:** 2026-10-22
**Scope:** audit of `malguard/eval/` (end-to-end verdict benchmark) and
`scripts/evaluation/` (model-level split harness) for duplicate
responsibilities, semantic mismatches and reproducibility gaps; the readiness
prerequisites for a future real-world run. Tests use synthetic examples only:
**no held-out dataset was accessed during M9.1** and no end-to-end benchmark
run was executed against any real data.

---

## 1. Integrity findings (verified live on this HEAD)

The existing `tests/unit/test_eval/test_benchmark_framework.py` (16 tests)
already pinned the load-bearing semantics: undefined-denominator metrics are
`None` never `0.0`; `inconclusive`/`failed` are unresolved (coverage), never
true negatives; captured verdicts are validated against the four-state
contract; manifest version pinning, duplicate-`case_id` refusal, explicit
`synthetic` declaration and mandatory `label_evidence` for real cases.

The M9.1 audit found two real gaps and closed them with the narrowest change
(in `malguard/eval/metrics.py`, additive, no existing call site affected —
verified: `bench_summary`/`validate_manifest` have no production callers
outside the eval package and its tests):

* **A duplicated case double-counted.** `case_id` uniqueness was enforced at
  manifest-load time only. Records built directly (bypassing
  `validate_manifest`) could repeat an identifier and inflate confusion cells
  with evidence they do not contain. `bench_summary` now refuses a repeated
  `case_id` with the same semantics the manifest layer uses.
* **A frozen summary was not self-describing.** `summary()` published counts
  and metrics without stating the verdict contract it was computed under,
  the measurement level, or any reproducibility context. It now always
  publishes `level` (always `"end-to-end"` — this layer never publishes a
  model-level figure), `contract` (observed states, resolved states, label
  vocabulary), and echoes caller-supplied `provenance` verbatim (e.g.
  `manifest_version`, `evaluation_scope`, dataset declaration, label
  provenance). Nothing is invented here — absent provenance stays an empty
  dict — so the summary can never fabricate a claim about the data.

Checked and found already correct (no change made): verdict/label
vocabularies (`CaseRecord`, `verdict_of_captured_record`), the separation of
accuracy over resolved cells while coverage accounts unresolved mass, F1's
zero/zero refusal, FPR's "no negatives → None", the "no universal format
mixing" rule, and `AnalysisResult.verdict` remaining the single source of
verdict semantics.

## 2. Duplicate-responsibility audit

| Concern | `malguard/eval` | `scripts/evaluation` | Verdict |
| --- | --- | --- | --- |
| Input states | end-to-end *verdicts* (4 states) | model *predictions* on hash-verified split rows | separate by design; never merge into one number |
| Denominator honesty | `None` on empty denominators | same rule (`EVALUATION_PROTOCOL.md`) | consistent, no drift |
| Split integrity | not applicable (cases, not splits) | SHA-256 + `split_digest` pinning | disjoint responsibilities |
| Manifest/case validation | this layer owns it | n/a | no second implementation exists |

No module duplicates another's responsibility; both re-use the undefined-
metric convention rather than re-implementing it. **No second evaluation
framework was created in M9.1.**

## 3. Prerequisites for a trustworthy real-world run

1. **Captured verdict records.** `malguard/eval` ships the *coupling*, not a
   runner: nothing loads `analysis_ref` — captured end-to-end analysis
   records (verdict, status, `ml_error`) must be produced and stored first,
   outside the production request path.
2. **A frozen per-format manifest (version `1.0.0`).** One manifest per
   analyzer family; every real case must carry a reviewable `label_evidence`
   naming the measured source of its label.
3. **Label authorization.** The only mechanized labeled sources in the repo
   are the class-A held-out splits, whose documented authorized use is the
   model-level split harness (`docs/ml/EVALUATION_PROTOCOL.md`). Flowing
   those labels into end-to-end benchmark cases is a **new** use of the
   evidence and requires its own documented protocol authorization before
   any run; until then, real-evidence manifests cannot be built honestly.
4. **A runner (not yet existing)** that fills `provenance` when calling
   `bench_summary` — at minimum `manifest_version` (the `MANIFEST_VERSION`
   constant), `evaluation_scope` (the analyzer family), whether the dataset
   is synthetic, and the label-provenance summary — and freezes the
   byte-comparable `summary()` output beside the manifest (protocol §3).
5. **Targets are a team decision.** Coverage floors or metric thresholds are
   per-format policy choices recorded with the manifest when frozen (protocol
   §4); nothing in the framework adjudicates acceptable values.

## 4. Status statement

* End-to-end detection performance on real-world data **remains unmeasured**.
  All M9.1 benchmark work is synthetic unit-level validation; no accuracy,
  precision, recall, coverage or other figure produced here may be read as a
  real-world detection claim.
* The only measured model-level figures in the repository remain the class-A
  held-out split metrics
  (`docs/audit/evidence/m3/heldout_split_metrics.json`,
  `docs/audit/evidence/m9/*_evaluation.json`), reviewed in M9.1 at
  documentation/metadata level only.
* Calibration status is unchanged (`docs/ml/CALIBRATION_STATUS.md`).
