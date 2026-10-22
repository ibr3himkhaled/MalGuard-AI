# Pre-Evaluation Plan and Checklist (M9.3 WS-D)

**Status:** a *pre*-evaluation design. The experiment it governs is **not
authorized** yet; numbers are deliberately not invented — acceptance targets
are to be set by the project owner with the evidence named below. Nothing be
selected here changes production behavior.

---

## 1. Governance baseline (WS-A; verified against current repository HEAD `bec2e0d`)

* **Authorized dataset uses.** The only mechanized real-data evaluation the
  repository authorizes is the class-A split harness
  (`scripts/evaluation/`, `docs/ml/EVALUATION_PROTOCOL.md`,
  `docs/ml/METRIC_PROVENANCE.md`): model-level metrics on hash-verified
  held-out split rows, digest-pinned, `None` for undefined denominators.
* **Split semantics.** The in-repo corpora hold prepared *row* splits
  (APK 416k train + 96k test; PDF 104k train + 24k test; every row appears
  twice → each test split is half that many distinct samples). There is no
  raw-sample corpus; the derived/derivative problem is therefore currently a
  paper exercise (see `docs/datasets/DATASET_INVENTORY.md` §3 and the M9.2
  authorization document's classification).
* **Held-out restrictions.** Class-A split labels are authorized for split
  reproduction only; the M9.1 readiness report already recorded that flowing
  split labels into end-to-end benchmark cases needs its own authorization.
* **Provenance/label requirements.** Benchmark manifests require
  `label_evidence` for real cases and explicit `synthetic` declaration
  (`docs/evaluation/DETECTION_BENCHMARK_PROTOCOL.md` §1); per-case readiness
  evidence is enforced upstream by `malguard/eval/readiness.py` (M9.3).
* **Manifest formats/version rules.** Bench manifest pinned at `1.0.0`;
  readiness contract pinned at `1.0.0` (version mismatches refuse whole sets).
* **Runner capabilities.** The benchmark layer couples labeled cases with
  captured verdict records and produces honest coverage/metrics
  (`malguard/eval/metrics.py`); there is no run executor, no production
  database write path, and no benchmark execution inside production requests —
  all intentional.
* **Missing prerequisites** (unresolved dependencies, from M9.2 WS-A §4):
  1. authorized raw-sample labeled corpus with per-case provenance;
  2. documented labeling rule for malformed derivatives
     (`docs/evaluation/LABELING_AND_DERIVATIVE_POLICY.md` is the proposal);
  3. validation/final split separation for gate development;
  4. approved protocol amendment authorizing all of it.

## 2. Data roles and leakage prevention

| Role | Contents | May tune? | May report? |
| --- | --- | --- | --- |
| Development | feature-row corpora / structural-protocol development / fixture design | yes | no — never as evidence |
| Policy-development (validation) | authorized raw samples + derivatives, labeled under the amendment; refusal-gate tuning happens **only** here | yes | no — reported as work-in-progress only |
| Final held-out evaluation | untouched until the policy + acceptance criteria are frozen | **no** | yes — the only reportable seat |

Leakage controls, each mechanically checkable:

1. **Family-grouped splits:** original files and all their derivatives share
   the source family's split (enforced by the readiness gate when the parent
   is present). Split assignment is the dataset owner's declared metadata,
   never computed.
2. **Role freeze:** the policy and acceptance criteria (below, §4) are frozen
   and recorded before any final-evaluation case is opened. The planning
   artifacts (this document + the readiness contract version) are part of the
   frozen evidence.
3. **Version identifiers recorded at run time:** readiness contract version,
   labeling-protocol version, benchmark manifest version, model artifact
   digest, evaluation-protocol version, code revision — all into the
   `bench_summary` provenance, none into production stores.
4. **Duplicates/near-duplicates:** source families are grouped (above); the
   known 2.0 row-multiplication of the existing corpora is deduplicated to
   sample counting wherever counts matter (`DATASET_INVENTORY.md` §3).

## 3. Accounting invariants (never violated)

* refused / failed / inconclusive cases are unresolved, never clean
  true negatives (pinned in the benchmark framework tests);
* unlabeled cases never enter supervised metrics (readiness gate refuses the
  purpose);
* excluded and unresolved cases stay visible with reasons (readiness gate
  requires `resolution_reason`);
* synthetic results are never reported as real-world performance
  (pinned in tests; provenance carries `dataset=synthetic`).

## 4. Planned measurement lanes

| # | Lane | Consumes | Metric honesty notes |
| --- | --- | --- | --- |
| 1 | Structural-validation coverage | all authorized cases | resolved counts by structural category; `unknown` stays unresolved with a reason |
| 2 | Inference coverage | all cases that enter the pipeline | resolved/unresolved split from the four-state verdict contract |
| 3 | Refusal rate | all cases | refusal = `inconclusive`/`failed`, by reason; **not** clean negatives |
| 4 | Unresolved/failure rate | all cases | per-reason counts (coverage carries them) |
| 5 | Prediction distribution (cases reaching inference) | reached-inference subset | raw predictions at their threshold; confidence reported as raw output, **never** as calibrated probability |
| 6 | FP/FN rates | labeled class-A/B/D cases only, under the amendment | computed only where defensible labels + protocol exist; otherwise the metric is `None`/undefined with the reason |
| 7 | False-refusal impact on structurally valid inputs | labeled valid cases | the gate-dev cost; uses the validation split, never tuned on final results |
| 8 | Per-format/per-structural-category breakdowns | where counts support it | small strata report counts, not rates (undefined-denominator honesty applies) |

**No numeric acceptance targets are set here.** Selecting targets for lanes
1–8 is a project-owner decision requiring: the authorized corpus sizes
(power for the intended CI width), the owner's risk statement for
false-refusal tradeoffs, and the amended protocol naming the metric
definitions. The precondition checklist below is pass/fail; targets are not.

## 5. Pre-evaluation checklist (all items must pass before any real-data experiment)

- [ ] **P1** — an authorized raw-sample labeled corpus exists on disk with a
  documented source identifier and per-case provenance (unresolved
  dependency: no such corpus currently exists in or outside this repo).
- [ ] **P2** — the labeling rule for malformed derivatives is approved and
  adopted from the proposal (`LABELING_AND_DERIVATIVE_POLICY.md`), naming the
  relabeling authority and the multi-source disagreement resolution.
- [ ] **P3** — split-role assignment exists (owner-declared metadata) with
  final-evaluation cases untouched by all development/tuning work.
- [ ] **P4** — a developer-usable protocol document defines per-format
  structural validation (including the pdf/apk "valid vs incomplete"
  distinction the pipeline currently lacks), with `structural_evidence`
  conventions the readiness gate can accept.
- [ ] **P5** — a frozen reference-capture runner exists: produces captured
  verdict records (`analysis_ref` targets) outside the production path;
  writes results nowhere in production stores.
- [ ] **P6** — the approved protocol amendment names the authorizations for
  sample access, derivative generation, label flow and evaluation mechanics,
  and updates the affected documents
  (`FABRICATED_VECTOR_EVALUATION_AUTHORIZATION.md` §4 prerequisites 3–4).
- [ ] **P7** — version identifiers (readiness contract, labeling protocol,
  bench manifest, model artifact digest, protocol, code revision) recorded in
  the frozen plan.
- [ ] **P8** — the acceptance criteria set (targets, per lane, per format)
  are approved and frozen **before** final-evaluation data is opened.
- [ ] **P9** — the readiness-gate suite passes against the planned record
  shapes (`tests/unit/test_eval/test_readiness_validation.py`), and the
  benchmark framework's existing honesty tests remain green.
- [ ] **P10** — rollback/abort criteria defined (what stops the experiment;
  how results are quarantined if authorization is contradicted mid-run).

Failure of any item means the experiment does not start; there is no
"partial" run.

## 6. Explicit resource statement

The proposed experiment **cannot** be performed with current repository
resources: there is no raw-sample corpus (P1), no approved labeling rule for
derivatives (P2), and no protocol amendment (P6). Until those exist, the
only supported activities are the synthetic characterization suites (M9.1/
M9.2), the readiness gate and its tests, and documentation — exactly the
work this sprint delivered.
