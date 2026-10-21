# Fabricated-Vector Evaluation: Authorization and Data Scope (M9.2 WS-A)

**Date:** 2026-10-22
**Question:** which evaluation data may be used, under the repository's
documented rules, to measure how often structurally invalid PDF/APK inputs
reach model inference and what the resulting predictions look like?

This document records the classification and the decision; it authorizes
nothing by itself. Authorization comes from the documents cited below, and
anything not listed here as permitted is outside this sprint.

---

## 1. Resource classification (metadata-only inspection; no restricted contents processed)

| Class | Resource | Status for this experiment |
| --- | --- | --- |
| **Synthetic fixtures (permitted)** | in-repo synthetic byte sequences; `artifacts/m9_2/fixtures/cases/*` (tracked static fixtures) | permitted for unit-level characterization without any further authorization; already used the same way by the M9.1 routing-validation tests |
| **Development/training data** | `ember2024_apk` (416k train rows), `ember2024_pdf` (104k train rows), `flat/*.dat` vectorised copies | authorized for *training-pipeline* work per `docs/datasets/DATASET_COMPATIBILITY.md` §2. **Shape barrier:** these are pre-extracted feature rows (JSONL/vectorised `.dat`), not raw files — malformed-input *variants* cannot be derived from them, and they cannot be run through the byte extractor at all |
| **Held-out/test data (restricted)** | `ember2024_apk/test` (96k rows = 48k distinct), `ember2024_pdf/test` (24k rows = 12k distinct), split digests in `docs/ml/EVALUATION_PROTOCOL.md` | authorized mechanized use is **only** the documented model-level split harness (`scripts/evaluation`, class-A rules in `docs/ml/METRIC_PROVENANCE.md`). No new experiment on them is authorized. M9.1's readiness report already records that flowing split labels into end-to-end benchmark cases needs its own documented protocol authorization |
| **Unclear permissions** | none found | the two populated collections' roles are explicit; the eight missing corpora are absent locally and nothing is claimed about them |

Key structural fact, from `docs/datasets/DATASET_INVENTORY.md` (§3) and the
acquisition reports (`docs/ml/DOCUMENT_PDF_DATA_ACQUISITION_REPORT.md`,
`docs/ml/DOCUMENT_BENIGN_PDF_ACQUISITION_REPORT.md`): **no raw PDF/APK sample
is stored anywhere in this repository.** Every authorized labeled resource is
a row of the trained feature contract.

## 2. The labeling problem (why corruption derivatives are not simply "still labeled")

A corrupted (structurally invalid) derivative of a labeled sample does not
inherit the original label: the label describes the original file's semantic
class, and structural corruption can change the analysis target into
"garbage with a signature", which has no ground truth in any existing
protocol. No documented labeling rule exists for malformed derivatives, and
inventing one (e.g. "corruption ~ class preserved") would need its own
authorization and evidence before any metric derived from it became quotable.

## 3. The permitted experiment

Under the documents above, the M9.2 evaluation scope is:

1. **Synthetic characterization (WS-B)** of the extraction/routing/scoring
   stages with in-repo fixtures and synthetic bytes — permitted, executed.
2. **Framework-representation tests (WS-D)** using the shipped benchmark
   semantics — permitted, executed.
3. **A decision memo (WS-E)** that reports synthetic findings as synthetic,
   states what would need to be measured on authorized data, and proposes no
   production change — permitted, delivered.

## 4. What is blocked, and the exact prerequisites

A real-data scoring evaluation of structurally invalid inputs (WS-C main
path) is **not authorized and not currently possible**. The blocking gaps,
in dependency order:

1. **An authorized raw-sample labeled corpus** (PDF and/or APK), whose
   documented protocol covers this use. Current split labels apply to
   feature rows only and only through the split harness.
2. **A documented labeling rule for malformed derivatives** — what, if
   anything, a corrupted derivative of a labeled sample means for
   ground truth. Without it, any derived "rate" would be a manufactured
   metric.
3. **Split-role discipline:** a policy-selection (validation) role distinct
   from the final evaluation split, so any future refusal gate is not
   developed on the same rows it is reported against
   (`EVALUATION_PROTOCOL`'s digest-bound split discipline extends to this).
4. **A documented protocol amendment** authorizing (a)–(3), per the M9.1
   readiness report's prerequisite list.

Until those exist, the honest statement is the one in
`docs/ml/FABRICATED_VECTOR_CHARACTERIZATION.md` and the M9.1 report: the
fabricated-vector path is demonstrated with synthetic fixtures; its
real-world false-verdict rate is unmeasured.
