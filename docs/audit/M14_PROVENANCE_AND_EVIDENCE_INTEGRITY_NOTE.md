# M14 Feature Provenance & Evidence Integrity — Architecture Note (reference)

**Milestone:** M14 — End-to-End Feature Provenance & Evidence Integrity Marathon
**Date:** 2026-10-22. Companion completion report:
`docs/audit/M14_COMPLETION_REPORT.md`.

This note describes *what the code now says* about provenance, evidence and
integrity. It is a description of implemented behaviour, verified by the
tests named in each section — not a design proposal.

The M14 rule observed throughout:

> **Provenance records where a value came from. It never changes a value,
> never changes an ordering, and never changes a verdict.**

---

## 1. Provenance semantics

### 1.1 The ten origin classes

M14 fixes the vocabulary the M13 collectors implied but never stated. A
feature's *value* and a feature's *origin* are different facts, and the
provenance layer records only the second.

| # | origin class | meaning | how it is established |
| --- | --- | --- | --- |
| 1 | **observed** | the value was measured from the input | the extraction read the source and wrote the value |
| 2 | **derived** | the value was computed from observed input | a count, a sum, a ratio over observed data |
| 3 | **policy-default** | the value was assigned by an explicit policy fill | the extractor recorded the name at the fill site |
| 4 | **contract-filled** | the value was zero-filled by the contract machinery | the contract layer returned the name it filled |
| 5 | **observed zero** | the measured value is the number zero | measured, and therefore *not* a default |
| 6 | **empty container** | the container exists and is empty | observed emptiness, *not* "everything inside was defaulted" |
| 7 | **uncoercible** | a value is present but cannot be coerced | routed through the documented fallback; origin stays a measurement attempt |
| 8 | **omitted** | the feature was not produced at all | absent from the vector; never padded silently |
| 9 | **unknown** | the origin cannot be established | the honest default: absence of provenance is *not* evidence of anything |
| 10 | **excluded from the vector** | the value exists only in diagnostic evidence | recorded in diagnostics/evidence, never in the model input |

The rules that follow from the table, each pinned by a test:

* **Zero is not proof of defaulting.** An observed zero and a policy-filled
  zero are numerically identical; only the provenance record tells them
  apart. (`test_provenance_semantics.py`,
  `test_feature_provenance.py::test_genuine_observed_zero_is_not_a_default`)
* **An empty container is not proof that its contents were defaulted.**
  (`test_feature_provenance.py::test_absent_container_defaults_are_recorded_but_empty_container_is_observed`)
* **A failed coercion is not proof of a policy default.** A present value
  that cannot be coerced routes through the documented fallback; the
  origin remains a measurement attempt.
  (`test_feature_provenance.py::test_present_but_uncoercible_is_not_recorded_as_default`)
* **A feature's name is never evidence of its origin.** No classifier in
  this codebase inspects a name to guess where a value came from.
* **An unknown origin stays unknown.** Where the extraction cannot
  establish an origin, nothing is recorded. Classes 9 and 1–8 are never
  interchanged.

### 1.2 Where each class is established today

| class | established by | recorded as |
| --- | --- | --- |
| 1, 2, 5, 6 | the analyzer's own writes | (not recorded — the default, "measured") |
| 3 | the extractor's fallback-initialization sites | `default_value_names` |
| 4 | the PE contract's documented zero-fill | `contract_default_value_names` |
| 7 | `safe_float`'s documented fallback | (not recorded — a measurement attempt) |
| 8 | the contract's required/optional key sets | `defaulted_names`, `unavailable_names` |
| 9 | no producer records it | absence of the name in the lists |
| 10 | the diagnostics layer | `feature_diagnostics` (never the model input) |

### 1.3 The record

`malguard/validation/extraction.py` — `ExtractionRecord` — is the
provenance record. It carries **names and counts only**: never a value,
never a vector, never file content. The M14 additions are the two bounded
lists the M13 collectors already produced (`default_value_names`,
`contract_default_value_names`) and the bounds that keep deserialization
work finite.

| field | meaning | bound |
| --- | --- | --- |
| `observed_names` | every name the extraction produced | ≤ `MAX_LISTED_NAMES` (4096) |
| `defaulted_names` | required contract keys the extraction did not produce | ≤ 4096 |
| `unavailable_names` | optional contract keys the extraction did not produce | ≤ 4096 |
| `extra_names` | produced names outside the declared contract | ≤ 4096 |
| `default_value_names` | produced names whose value came from a policy fill | ≤ 4096 |
| `contract_default_value_names` | produced names the contract zero-filled | ≤ 4096 |

Every list is sorted and deduplicated by construction, and the two
provenance lists must be subsets of `observed_names` — provenance for a
value the record says does not exist is refused, not stored.

---

## 2. Analyzer coverage

### 2.1 The verified inventory

The inventory is **executable**, not prose:
`tests/unit/test_analyzers/test_provenance_inventory.py` holds one entry
per analyzer, each with its extraction entry point, its collector
capability, and a concrete reason. The test asserts that the inventory and
the analyzer router agree exactly — a new analyzer cannot be added without
an inventory entry.

| analyzer | extraction entry point | collectors | coverage |
| --- | --- | --- | --- |
| `pdf` | `extract_pdf_features` + universal flatten | policy-defaults | universal layer (M13) |
| `apk` | `extract_apk_features` + universal flatten | policy-defaults | universal layer (M13) |
| `pe` | `extract_pe_features` + universal + PE contract | policy-defaults | universal layer **and** the PE contract's zero-fill (M13) |
| `script` | `extract_script_features` | policy-defaults | **M14**: fallback-initialization sites |
| `archive` | `extract_archive_features` | policy-defaults | **M14**: a scan that never enumerated |
| `elf` | `inspect_elf_file` → projection | unknown-origin | summary-degradation model; no name-level policy fill exists |
| `rtf` | `inspect_rtf_file` → projection | unknown-origin | token-scan summary; degradation is value-visible |
| `ooxml` | `inspect_package` → projection | unknown-origin | summary-degradation model |
| `odf` | `inspect_odf_package` → projection | unknown-origin | summary-degradation model |
| `legacy_office` | `inspect_cfb_file` → projection | unknown-origin | summary-degradation model |
| `msi` | `inspect_msi_file` → projection | unknown-origin | per-table honesty keys live inside the vector itself |

**Coverage before M14:** 3 of 11 analyzers recorded provenance (the
universal-contract three); 8 accepted and ignored the collectors.

**Coverage after M14:** 5 of 11 record provenance. The remaining 6 report
their origin honestly as *unknown* — and the inventory records *why* for
each, which is a specific architectural reason rather than an omission:

* they project a bounded inspection summary into the vector;
* every degradation those summaries can express (unreadable package,
  truncated window, undetermined header) is already a **value-visible**
  field of the vector (`package_readable`, `window_truncated`,
  `section_table_undetermined`, the MSI `*_attempted`/`*_status` keys);
* there is therefore no name whose value is a *policy fill* that could be
  classified — the honest answer is "measured", and the degradation
  channel is already in the data.

Classifying those six would require inventing a classification the
extraction cannot support, which is exactly what M14 forbids.

### 2.2 The two M14 analyzers in detail

**`script`** (`malguard/analyzers/script/features.py`): the extractor
initializes every key with a documented fallback and recomputes only the
names its scan reaches. M14 records, at the fill site, the names whose
values remained at that initialization: a failed read (everything except
a successfully measured `file_size`), a failed `stat` (`file_size`), a
scan branch the script family's extension never reaches (the PowerShell
booleans for a `.bat` file), and names no branch writes at all
(`dangerous_function_count`, a reserve name).

**`archive`** (`malguard/analyzers/archive/features.py`): the extractor
initializes every key and then enumerates the container. M14 records the
names that stayed at their initialization because the scan never
enumerated — a parse failure, a missing optional scanner module (`.rar`
without `rarfile`), or the archive-depth cap refusing the scan before it
began. An archive that *did* enumerate and found nothing suspicious has
observed zeros, and those are not classified.

Both analyzers record the origin **at the boundary where the value
becomes known**, not by inspecting values afterwards.

### 2.3 The compatibility invariant

For every analyzer, with and without collectors:

```
analyzer.extract_features(path) == analyzer.extract_features(path, defaults_out=…, contract_defaults_out=…)
```

is asserted with exact dict equality. The M14 harness extends this to the
whole path — analyzer → worker frame → executor → save → inference — in
`tests/unit/test_execution/test_vector_identity_pipeline.py`.

---

## 3. End-to-end evidence flow

```
upload accepted  →  durable row (analysis_store.create)
        ↓
executor._analyze
        ↓  pool → worker.run_job
        │      ├─ analyzer.extract_features(path, defaults_out, contract_defaults_out)
        │      ├─ structural validation evidence
        │      └─ extraction provenance envelope (names + counts only)
        ↓  stage frames (feature_extraction)
        ↓
inference (the single InferenceService.predict seam)
        ↓
risk engine → explainer
        ↓
feature diagnostics (names + counts; never values)
        ↓
evidence envelope (structural | extraction | diagnostics | inference | risk | verdict)
        ↓
decision trace (≤ 64 events, ≤ 300 chars per detail)
        ↓
consistency check (read-only, ≤ 20 findings, ≤ 300 chars per detail)
        ↓
AnalysisResult → analysis_store.save → durable row + in-memory overlay
        ↓
AnalysisResponse (optional pass-through payloads) → dashboard
```

### 3.1 The handoff contract

`worker.run_job` allocates **fresh** collectors per run and passes them
into the analyzer; the analyzer's return value is the frame's `features`
verbatim. The provenance travels beside the vector in the extraction
envelope, never inside it. The worker frame carries no feature value that
the analyzer did not produce.

### 3.2 Execution identity

The durable analysis identifier is the only identity the architecture has:
there is no separate execution identifier, and no DB migration was
authorised or needed. The invariants the architecture *can* satisfy, and
which M14 now tests:

* a second execution of an id **replaces** the first execution's evidence
  wholesale (the overlay entry is replaced, never merged);
* a terminal record is **immutable**: the store refuses to overwrite a
  failed record with a completed one (`InvalidTransition`), so a retry is a
  new analysis id by construction;
* concurrent executions of different ids keep their own evidence;
* evidence bound to a different analysis identifier is reported by the
  consistency checker (`stale_trace`, `stale_evidence`).

### 3.3 What the checker can and cannot see

The checker compares records, not executions. Two consequences, stated
plainly because they bound what the M14 findings can prove:

* it detects an envelope or trace **bound to another analysis id**;
* it detects an envelope whose observed names and the result's feature
  names disagree (`extraction_features_unaccounted`, a warning).

It **cannot** detect same-analyzer cross-execution contamination by name
alone: two executions of the same analyzer produce the same *name set*, so
a name comparison cannot tell them apart. The architecture prevents that
case by construction (fresh trace per execution, wholesale overlay
replacement), and M14 tests the prevention rather than the detection.

---

## 4. Integrity invariants and finding meanings

`malguard/evidence/consistency.py` — read-only, deterministic, bounded by
`MAX_FINDINGS = 20` and `MAX_DETAIL = 300`, never able to change a verdict,
a score, a status or inference eligibility. Details carry counts and field
names only: no feature value, no file content, no secret.

### 4.1 The M13 findings (unchanged)

| code | severity | meaning |
| --- | --- | --- |
| `status_unknown` | violation | the result's status is not a known outcome |
| `maliciousness_without_model` | violation | a malware/benign split asserted with no inference result |
| `inference_outcome_missing` | violation | a completed analysis has neither a result nor an error |
| `failed_with_inference` | violation | a failed analysis carries an inference result |
| `failed_with_features` | violation | a failed analysis carries a feature dict |
| `score_without_features` | violation | a positive score with no features behind it |
| `stale_trace` | violation | the trace belongs to a different analysis |
| `stale_evidence` | violation | the envelope belongs to a different analysis |
| `evidence_section_divergence` | violation | a section differs from the result's own record |
| `extraction_overstated` | violation | "complete" claimed while policy-filled/missing keys are recorded |
| `verdict_event_mismatch` | violation | the trace's verdict disagrees with the result's |
| `ml_completed_without_result` | violation | the trace claims a prediction the result lacks |
| `failed_analysis_recorded_completed` | violation | a failure event on a completed record |
| `trace_absent_for_completed` | warning | a completed analysis carries no trace |
| `evidence_absent_for_completed` | warning | a completed analysis carries no envelope |
| `completed_without_features` | warning | a completed analysis with an empty vector |
| `structural_not_validated` | warning | completed while structural validation stood degraded |
| `diagnostics_failed` | warning | diagnostics generation failed; the outcome is unaffected |
| `ml_withheld_static_only` | warning | inference withheld; the score is static-only |
| `extraction_policy_fills` | warning | some model-input values were policy fills |
| `trace_truncated` / `trace_unreadable` / `evidence_unreadable` | warning | the record is incomplete or unreadable |
| `stale_evidence`/`stale_trace` (unsupported version) | warning | the record's version is not this build's |

### 4.2 The M14 findings

| code | severity | invariant | why it is actionable |
| --- | --- | --- | --- |
| `extraction_count_mismatch` | violation | every recorded count equals the length of the list it counts | a count that disagrees with its list means the record cannot be read as an accurate account of the extraction |
| `duplicate_provenance_names` | violation | a provenance list never repeats a name | a repeated entry cannot be counted, ordered or reconciled with the vector |
| `provenance_outside_observed` | violation | a policy-filled name is also among the observed names | provenance for a value the record says does not exist is not evidence |
| `extraction_features_unaccounted` | warning | the envelope's observed names and the vector describe one extraction | one of the two records is not from this analysis |
| `provenance_list_overflow` | warning | the inspection bound holds | the tail of an oversized list was not checked by this pass |

### 4.3 Required vs. optional

The distinction is explicit in the severities:

* a **violation** is a contradiction between two records of the *same*
  fact. It cannot be produced by an honest partial execution.
* a **warning** marks missing evidence, a documented degradation, or an
  under-reporting. It is what an operator may want to see, not a
  contract surprise.

A finding is never emitted merely because an optional field is absent:
`extraction_features_unaccounted` is skipped when the feature vector is
empty (a legacy record whose vector was not persisted cannot be
compared), and `provenance_outside_observed` requires an actual claim.

---

## 5. Serialization and backward compatibility

### 5.1 The version gate

M14 added `malguard/common/versions.py`:

```python
version_supported(data, key, expected) -> bool
```

A payload that declares **no** version is accepted (a legacy record from
before the field existed). A payload that declares the **expected**
version is accepted. A payload that declares **any other** version is
**refused** by the reader.

Before M14 the readers accepted any version string, and the consistency
report even re-stamped an unknown version with the current one — a silent
reinterpretation. Now the refusal is the documented degradation path: the
consistency checker emits `trace_unreadable` / `evidence_unreadable`, and
the analysis outcome is untouched.

Applied to: the extraction envelope (`envelope_version`), the evidence
envelope (`evidence_version`), the decision trace (`trace_version`), the
feature diagnostics (`diagnostics_version`) and the consistency report
(`consistency_version`).

**No contract version was re-stamped.** The meanings of existing fields
are unchanged; the gate only refuses records from a contract this build
does not know.

### 5.2 The compatibility matrix

`tests/unit/test_evidence/test_serialization_matrix.py` exercises every
boundary against: a current round trip, a legacy record, an unknown
optional field, a malformed field type, an oversized list, duplicate
provenance names, an inconsistent count, an unsupported version, a
truncated record and a nested structure beyond the bounds.

The rule the matrix pins: **invalid evidence never silently becomes
trustworthy evidence.** A record that cannot be validated is refused
(`None`) or degraded in a documented way. Where a count is *derived* on
output rather than trusted on input (the extraction record), the matrix
asserts the derived value instead — an inconsistent input count cannot
survive into the record.

### 5.3 Additive changes

| change | compatibility |
| --- | --- |
| `EvaluationRunConfig.model_artifact_digest` (optional, default `""`) | additive; existing fields keep their meaning; the run-config version stays `1.0.0` |
| `ExtractionRecord` bounds (`MAX_LISTED_NAMES`) | a record above the bound is refused; real records are far below it |
| the four new consistency findings | new codes; no existing code was renamed or re-severitied |

---

## 6. Persistence boundaries

Verified by `tests/unit/test_execution/test_persistence_boundary.py`.

| artifact | durable (DB column) | in-memory only | survives a restart | survives serialization |
| --- | --- | --- | --- | --- |
| detection result (prediction, confidence, model) | yes | — | yes | yes |
| risk assessment + findings | yes | — | yes | yes |
| verdict / status / error | yes | — | yes | yes |
| extraction provenance | no | yes (overlay) | **no** | yes |
| structural validation | no | yes (overlay) | **no** | yes |
| feature diagnostics | no | yes (overlay) | **no** | yes |
| decision trace | no | yes (overlay) | **no** | yes |
| evidence envelope | no | yes (overlay) | **no** | yes |
| consistency report | no | yes (overlay) | **no** | yes |
| feature vector | no | not even in the overlay | **no** | — |

The overlay is FIFO-bounded at `MAX_OVERLAY_RESULTS = 256` entries, and an
entry is **replaced** wholesale, never merged: a result without
observability fields cannot inherit them from an earlier run, and an empty
payload removes the stale entry rather than letting it resurface.

**No DB migration was applied.** The schema is unchanged, and
`test_execution_scoped_versus_durable_history` asserts that none of the
observability fields is a column on any durable model.

---

## 7. Privacy and resource bounds

### 7.1 Data minimisation

* provenance records carry **names and counts only**;
* diagnostics carry names, counts and labelled heuristics — never the
  vector;
* findings carry counts and field names — never a value, never a path;
* the evidence envelope references its sections; it does not copy them;
* no manifest stores sample content.

### 7.2 Bounds

| bound | value | where |
| --- | --- | --- |
| findings per report | 20 | `MAX_FINDINGS` |
| detail length | 300 chars | `MAX_DETAIL` |
| names inspected per provenance list | 4096 | `MAX_INSPECTED_NAMES` |
| names accepted per extraction record | 4096 | `MAX_LISTED_NAMES` |
| trace events | 64 | `MAX_TRACE_EVENTS` |
| diagnostics names per issue | 20 | `MAX_LISTED_NAMES` |
| overlay entries | 256 | `MAX_OVERLAY_RESULTS` |
| run-config notes | 2000 chars | `MAX_NOTES` |

Truncation is **explicit and observable**: the checker reports
`provenance_list_overflow` when a list exceeds the inspection bound, the
trace reports its own `truncated` flag, the diagnostics summarize by
count, and the overlay's FIFO eviction is bounded by construction. No
evidence is silently dropped to meet a limit.

### 7.3 Performance

The M14 micro-benchmark (`test_resource_safety_m14.py`) measures a
consistency pass over a *saturated* trace (64 events), a 4096-entry
provenance list and a 231-name vector: best of 3 timings of 50 passes,
in-process, synthetic. The assertion is deliberately loose (well under any
interactive latency budget) so ordinary machine variation cannot fail it.

This is a **local synthetic measurement**, not a production throughput
guarantee. The measured figures (best of 3 × 50 passes, in-process):

| input | per-pass cost |
| --- | --- |
| saturated 64-event trace (the M13 benchmark's shape) | **0.110 ms** |
| saturated trace + 4096-entry provenance list + 4096-feature vector (the bounded worst case) | **0.822 ms** |

The first row is the same order of magnitude as the M13 figure
(≈0.134 ms/pass): the M14 checker does strictly more work per pass (five
extra checks plus bounded inspection) and stays within the same order.
The second row shows what the bounds buy — the cost cannot grow without
limit with a hostile payload.

---

## 8. Evaluation-readiness limitations

`malguard/eval/authorization.py` reports, from repository records alone,
**which prerequisites are met and which are missing** for a proposed
evaluation. It cannot authorize anything:

* `authorized` is a constant `False`;
* the two possible states are `prerequisites_missing` and
  `prerequisites_met_pending_approval` — neither means authorized;
* the external approval is a *reported* presence, never a verified one;
* no token, approval record or authorization path exists in this codebase.

The eleven prerequisites are named in the module docstring: the real-data
corpus, the authorization reference, the origin source, the label
provenance, the structural evidence, the split role, the absence of label
contradictions, the absence of content duplicates, the model artifact
digest, the split digest and the external approval.

**Current status from repository state:** the M14 evaluation-readiness
work is plumbing and governance. The evaluation itself remains
**unauthorized**, and the specific missing prerequisites are the ones
`docs/evaluation/PRE_EVALUATION_PLAN.md` §1 already names: an authorized
raw-sample labeled corpus with per-case provenance, a documented labeling
rule for malformed derivatives, validation/final split separation, and an
approved protocol amendment. M14 adds the *mechanized* way to see that
list, not the approvals themselves.

---

## 9. API and dashboard surfaces

The API response passes the producer's payloads through untouched (the M11
contract) and exposes **no feature vector** and no feature value.

The dashboard shapes the same payloads for rendering
(`malguard/dashboard/observability.py`) because the template reads them by
attribute path, and a record whose shape it did not expect raised
`UndefinedError` — a 500 on the page whose job is to show what was
recorded. Shaping invents nothing: an unrecorded section stays
unrecorded, a missing list stays empty, a non-mapping payload becomes
`None` so its panel is skipped.

The consistency panel renders findings in their own block, labelled as
observations about the recorded history that do not change the verdict.

---

## 10. What M14 deliberately did not do

* **No detection behavior changed.** No model artifact, feature contract,
  threshold, weight, verdict policy or extraction semantic was touched.
* **The M10 refusal gate stays disabled.** `evaluate_structural_gate` is
  referenced by no production code path.
* **No evaluation was run**, no model was retrained, no threshold was
  tuned, and no effectiveness claim is made anywhere.
* **No database migration was applied** and no protected database was
  modified.
* **The six summary-projection analyzers were not given fabricated
  provenance.** Their origin stays unknown, with a stated reason.
