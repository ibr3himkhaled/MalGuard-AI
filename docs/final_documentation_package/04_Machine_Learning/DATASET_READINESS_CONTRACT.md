# Dataset-Readiness Contract (M9.3 WS-B)

**Contract version:** `1.0.0`
**Status:** the *contract* and its enforcement hook are shipped; the
evaluation they authorize is **not** — nothing here grants permission to run
a real-data experiment. This document defines what an evaluation case must
declare *before* it may enter an authorized evaluation
(`docs/evaluation/PRE_EVALUATION_PLAN.md`) and what the repository's
readiness gate refuses otherwise. Enforcement lives in
`malguard/eval/readiness.py` (`validate_readiness` / `validate_dataset_case`),
which fails closed on every violation listed in §5.

**Relation to existing schemas:** this is an upstream, additive composition —
the end-to-end benchmark manifest (`malguard/eval/manifest.py`, version
`1.0.0`) remains the only verdict-benchmark schema, and the readiness gate
hands eligible cases to it via `to_labeled_case` rather than defining a
competing case schema. No benchmark manifest format changed.

---

## 1. Case metadata

| Field | Type | Class (§2) | Meaning |
| --- | --- | --- | --- |
| `case_id` | str | Mandatory | stable, unique across the whole record set; never re-used after exclusion |
| `file_format` | str | Mandatory | the declared family (`pdf`, `apk`, `pe`, …), independent of structural trust |
| `synthetic` | bool | Mandatory | in-repo/generated/malformed fixtures are always synthetic |
| `raw_sample_available` | bool | Mandatory | whether the case's raw bytes actually exist in an authorized store |
| `structural_status` | enum | Mandatory (default `unknown`) | `unknown`/`empty`/`signature_only`/`truncated`/`structurally_malformed`/`parseable_but_incomplete`/`structurally_valid`/`pre_extraction_refusal` — never inferred (§3) |
| `structural_evidence` | str | Conditional | mandatory for any analytic state (truncated/malformed/incomplete/valid); must name the validator or rule; a detector signature match is **not** structural evidence |
| `origin_source` | str | Conditional | the authorized dataset/source identifier; mandatory for real cases |
| `authorization_ref` | str | Conditional | the document that authorizes this case's use; mandatory for real cases; missing ≠ implicit permission |
| `ground_truth` | enum | Mandatory (default `unlabeled`) | `malicious`/`benign`/`unlabeled` — the malware-class dimension only |
| `label_basis` | enum | Conditional | `measured_independent`/`authorized_dataset_label`/`relabeled_after_transform`/`none_declared` — mandatory (non-`none_declared`) whenever a label is held; no `inherited` basis exists |
| `label_provenance` | str | Conditional | who measured/assigned the label and how; mandatory whenever a label is held |
| `derived` | bool | Mandatory | original vs derived |
| `parent_case_id` | str | Conditional | mandatory for derived cases |
| `transformation` | str | Conditional | transformation history; mandatory for derived cases (a short semantic description — never sample contents) |
| `split_role` | enum | Conditional | `development`/`policy_development`/`final_evaluation`; mandatory for real cases; a derivative must match its parent's role |
| `purpose` | enum | Mandatory | `supervised_metrics` (requires a ground-truth label) / `robustness_characterization_only` / `excluded_from_metrics` |
| `resolution` | enum | Mandatory (default `unresolved`) | `included`/`excluded`/`unresolved` — the weak default is deliberate |
| `resolution_reason` | str | Conditional | mandatory for `excluded`/`unresolved`; accounting never drops a case silently |
| `analysis_ref` | str | Conditional | captured verdict-record reference; required only at the bridge into the benchmark layer |
| `evaluator_version`, `protocol_version` | str | Optional | recorded per case when known; normally carried by the run-level provenance instead |

## 2. The five metadata classes

1. **Mandatory before a case can enter an evaluation:** `case_id`,
   `file_format`, `synthetic`, `raw_sample_available`, `structural_status`,
   `ground_truth`, `derived`, `purpose`, `resolution` (+ conditionals below).
2. **Optional:** `evaluator_version`, `protocol_version`, `analysis_ref`
   (until the bridge), `split_role` for synthetic cases only.
3. **Supplied by an authorized dataset owner (never derivable in-repo):**
   `origin_source`, `authorization_ref`, `ground_truth` beyond the local
   registries, `label_basis`, `label_provenance`, `split_role`,
   and the permission for derivative creation.
4. **Safely runner-derivable:** `analysis_ref` at capture time; the *count*
   of extracted keys, coverage and structural *states observed during
   analysis* are run-time facts recorded by the runner — they annotate the
   case, they never retroactively upgrade `structural_status` claims.
5. **Must never be inferred automatically:** `structural_status` (a
   signature is not validity), `ground_truth`/`label_basis`/`label_provenance`
   (a source label never propagates to a corrupted derivative),
   `authorization_ref` (absence is not permission), `split_role` (the owner's
   lifecycle decision), `purpose`.

## 3. Fail-closed behavior (enforced)

| Failure | Behavior |
| --- | --- |
| missing/blank `authorization_ref` on a real case | refused — "a missing authorization reference is not implicit permission" |
| unknown `structural_status` vocabulary or an analytic state without `structural_evidence` | refused — declaring only `signature_only` (no analytic claim) is the honest alternative |
| labeled case without `label_basis`/`label_provenance` | refused |
| derived case without `parent_case_id`/`transformation` | refused |
| derived case claiming a label on any basis other than explicit post-transform relabeling | refused — `ground_truth` must fall back to `unlabeled` |
| duplicate `case_id` in the record set | whole set refused |
| readiness version mismatch | whole set refused |
| derivative's `split_role` contradicting a present parent's | refused (variants stay with their family's split) |
| `purpose=supervised_metrics` on an `unlabeled` case | refused |
| `excluded`/`unresolved` without `resolution_reason` | refused |
| real case without a declared `split_role` | refused |

Bridge (`to_labeled_case`) refusal set: resolution ≠ `included`; label not
`malicious`/`benign`; `analysis_ref` missing. Everything else stays in the
upstream readiness accounting — precisely so unresolved, refused and
characterization-only cases can never be silently converted into supervised
metrics.

## 4. Prohibitions on persistence

Readiness manifests record metadata and references only: case IDs, source
identifiers, document references and short semantic descriptions. Never store
sample contents, derived payloads, credentials, keys, or identifying
information beyond the case ID and the source reference — the provenance must
be re-checkable from references, not reproducible from the manifest itself.

## 5. Versioning

`READINESS_CONTRACT_VERSION` is `1.0.0`, checked explicitly like the
benchmark manifest's `manifest_version`; a bump requires updating the module
and its tests on purpose. The labeling protocol
(`docs/evaluation/LABELING_AND_DERIVATIVE_POLICY.md`) is *proposed* and
separately versioned; this contract's semantics depend on it and must move
with it if it is ever amended.
