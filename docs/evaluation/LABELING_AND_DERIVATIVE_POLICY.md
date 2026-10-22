# Labeling and Derivative-Handling Protocol (M9.3 WS-C)

**Status:** **PROPOSED — not approved.** No document in this repository
authorizes any of the labeling actions described below; adopting this
protocol requires a project-owner/protocol amendment (see
`docs/evaluation/PRE_EVALUATION_PLAN.md`, checklist item P6). Until then it
is the design the readiness gate anticipates — its vocabulary is already
enforced in `malguard/eval/readiness.py`, and nothing about this document
grants adders permission to label, transform or evaluate anything.

**Core principle:** structural validity and maliciousness are **separate
dimensions**. They must never be collapsed into one binary label; every
recorded case separates them (contract fields `structural_status` vs
`ground_truth` vs `resolution`/`purpose`).

---

## 1. The five case categories

| Class | Definition | Ground truth may be held? | Who establishes it |
| --- | --- | --- | --- |
| **A. Original sample** | a file whose label and provenance are documented in the authorized source dataset | yes — via `authorized_dataset_label`, evidence = the dataset's own label record + authorization ref | dataset owner (label), dataset provenance (evidence) |
| **B. Structurally valid sample** | passes the format's documented validation criteria (to be defined per format; e.g. a PE that `PEAnalyzer.validate`-grade parsing accepts — a layer that does *not* exist for pdf/apk yet) | only what its *own* provenance grants; structural validity alone establishes nothing about maliciousness or benignness | the structural evidence documents the validator; the label, if any, comes from the label dimension |
| **C. Structurally invalid sample** | fails the format's documented validation criteria | **no automatic label**: invalidity is not maliciousness and not benignness | structural evidence documents the failure; ground truth stays `unlabeled` unless independently and explicitly relabeled |
| **D. Derived/corrupted sample** | transformed content/structure of another case (`parent_case_id` + `transformation` mandatory) | **never inherited**: the effective default is `unlabeled`; a label exists only via `relabeled_after_transform` with its own evidence | the relabeling authority named in the policy amendment |
| **E. Unknown/ambiguous** | label, provenance, structural status or transformation semantics cannot be established adequately | no — `ground_truth=unlabeled`, `resolution=unresolved` with a reason | n/a; recorded so it stays visible |

## 2. Who or what may assign a label

* an **official dataset label** (class A only), quoted with its authorization
  reference;
* an **independent measured label** from an authority the amendment names
  (e.g. multi-engine consensus is *not* automatically in scope — it must be
  named and approved there);
* an **explicit post-transform relabeling** (class D only), performed by the
  relabeling authority designated by the same amendment, by first
  establishing the *parent's* state under the transformation semantics the
  amendment defines — the parent's label is input evidence, not the outcome.
* No member of the evaluation runner, the characterization suite, or the
  model itself may assign labels. A model prediction, a refusal, or a
  structural state is never label evidence.

## 3. Structural validity — how it is established

* Per the *format's documented protocol* (this repository does not yet have
  one for PDF/APK — see the readiness question 1 in
  `docs/evaluation/REFUSAL_GATE_DECISION_MEMO.md`).
* The method used must be `structural_evidence` — naming validator, rule or
  procedure, not the observation of a signature; a file signature counts as
  detection evidence only (`structural_status=signature_only` needs no
  structural evidence precisely because nothing analytic is claimed).
* `parseable_but_incomplete` vs `structurally_valid` is a distinct
  distinction the current pipeline cannot draw for pdf/apk; until format
  protocols exist, honest statuses are `unknown`/`empty`/`signature_only`/
  `pre_extraction_refusal`.

## 4. Transformations and derivatives

* every derivative records `parent_case_id` and `transformation` (semantic,
  content-free description: "body truncated at 64 bytes", never bytes);
* derived and parent land in the **same split role** (the readiness gate
  enforces it when the parent is present) — unless an approved protocol
  explicitly provides otherwise;
* where the transformation semantics are ambiguous (does a truncation
  preserve the file's identity as a sample?), the case is class E and
  unresolved, not silently invented.

## 5. Disagreement and unresolved states

* label disagreement between evidence sources is recorded in
  `label_provenance` (both bases, with the disagreement named) and resolved
  only by the authority the amendment designates; until resolved the case is
  `unlabeled`/`unresolved` with a reason;
* `resolution=unresolved`/`excluded` always carries `resolution_reason`.

## 6. What each category may feed

| Purpose | A | B | C | D | E |
| --- | --- | --- | --- | --- | --- |
| supervised metrics (precision/recall/… over end-to-end verdicts) | yes | only with its own label | **no** | only with an explicit relabeling | **no** |
| robustness/structural characterization only | yes | yes | yes | yes | yes |
| excluded from metrics | any, with a reason | | | | mandatory |

And the measurement lanes from the pre-evaluation plan
(`PRE_EVALUATION_PLAN.md`) map onto these classes: structural-validation
coverage and refusal-rate lanes may consume any class; prediction
distribution consumes cases that reach inference regardless of class;
false-positive/false-negative rates consume **only** labeled class-A/B/D cases
under the amendment; false-refusal impact consumes structurally valid class
B/A cases.

## 7. Worked micro-examples (metadata only; no sample contents)

1. *Original benign PDF from an authorized corpus* → class A;
   `ground_truth=benign`, `label_basis=authorized_dataset_label`,
   `structural_evidence` once a format validator exists; split role assigned
   by the owner.
2. *Class A source, body truncated to 32 bytes* → class D;
   `ground_truth=unlabeled`, `label_basis=none_declared`,
   `purpose=robustness_characterization_only`, same split as the parent.
3. *The same derivative, later explicitly relabeled "still the same file
   family" by the amendment authority* → class D with
   `label_basis=relabeled_after_transform`, its own `label_provenance`.
4. *A `%PDF`-magic garbage upload created in-repo* → synthetic;
   `structural_status=signature_only` or `structurally_malformed` with
   evidence; `ground_truth=unlabeled`; never a supervised case (its "label"
   exists only as a declared synthetic claim — see
   `tests/unit/test_eval/test_benchmark_framework.py::test_a_malformed_input_case_is_representable_without_claimed_ground_truth`).
5. *A sample whose source dataset lists conflicting labels* → class E;
   unresolved with reason; excluded from metrics until the authority resolves
   it.
