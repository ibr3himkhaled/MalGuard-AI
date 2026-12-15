# M13 Consistency & Provenance Architecture Note (reference)

**Milestone:** M13 — Detection Pipeline Intelligence & Reliability Marathon
**Date:** 2026-10-22. Companion completion report:
`docs/audit/M13_COMPLETION_REPORT.md`.

This note maps *where* the new layers sit and what they can and cannot do.
The M13 rule observed throughout: **diagnostics describe the recorded
history; they never feed the decision.**

---

## 1. The three M13 layers

```
analyzer.extract_features(path, defaults_out=…, contract_defaults_out=…)
        │  (vector bit-identical with or without the collectors)
        ▼
ExtractionRecord ── + default_value_names / contract_default_value_names
        │             (M10 envelope, additive optional fields)
        ▼
AnalysisResult ──── + consistency_report
        │             (M13 WS-B cross-stage checker, read-only)
        ▼
AnalysisResponse ── + consistency_report (optional pass-through field)
```

### 1.1 Origin collectors (WS-C) — `malguard/ml/universal_features.py`

`flatten_features(raw, *, defaults_out=None)` gained a bounded,
additive collector: `_scout()` and `_scout_absent()` are thin wrappers over
`source.get(key, default)` that *also* record the feature **name** when the
raw key is absent. Semantics (all verified bit-identical with
`defaults_out=None`):

| raw key state        | produced value           | recorded as default? |
| -------------------- | ------------------------ | -------------------- |
| present, coercible   | measured value           | no                   |
| present, genuine 0.0 | 0.0                      | no (observed zero)   |
| present, empty list  | container-derived 0      | no (observed empty)  |
| present, uncoercible | documented stable string fallback | no (unknown origin, kept honest) |
| absent               | policy default           | **yes**              |

`required_feature_keys()` is untouched; the training scraper-equivalence
test (`test_universal_features.py`, statement-for-statement) passes.

Threading: `BaseAnalyzer.extract_features` gained optional keyword-only
`defaults_out` / `contract_defaults_out`. Three analyzers produce
provenance (pdf, apk, pe); eight accept-and-ignore (archive, legacy_office,
script, elf, ooxml, rtf, msi, odf) with an honest comment — their names'
origin is **unknown, not fabricated**. The PE analyzer additionally records
the PE contract's documented zero-fill (`extract_pe_contract_features`
already returned `zero_filled`; it was simply being discarded).

### 1.2 Envelope extension (WS-C) — `malguard/validation/extraction.py`

`ExtractionRecord` gained two additive optional name lists:

* `default_value_names` — produced names whose value came from a policy
  default inside the extraction (universal layer);
* `contract_default_value_names` — names the PE contract could not derive
  and zero-filled per its documented contract.

Invariants added: sorted + deduplicated; **must be a subset of
`observed_names`** (provenance for a value that does not exist would be a
lie). Status arithmetic: a default-filled *required* contract key bounds
the record at `PARTIAL` (`COMPLETE` would overstate what was measured);
`PARTIAL` now accepts these fields as qualifying evidence. `as_dict` adds
the two lists plus counts; `from_dict` tolerates legacy payloads
(missing keys → empty). Envelope version stays `"1"` (additive optional).

### 1.3 Consistency engine (WS-B) — `malguard/evidence/consistency.py`

`CONSISTENCY_VERSION = "1"`, `MAX_FINDINGS = 20`, `MAX_DETAIL = 300`.
`check_consistency(result, analysis_id=None)` is read-only and returns a
`ConsistencyReport` (`findings`, `findings_truncated`,
`checked_at_stage_state`).

Severity semantics:

* `violation` — a recorded contradiction between two stage records
  (e.g. `maliciousness_without_model`, `failed_with_features`,
  `stale_trace`, `stale_evidence`, `evidence_section_divergence`,
  `extraction_overstated`, `verdict_event_mismatch`,
  `ml_completed_without_result`, `ml_governance_divergence`,
  `ml_prediction_divergence`, `ml_prediction_status_mismatch`,
  `model_input_contract_divergence`).
* `warning` — a documented degradation or missing record
  (`ml_withheld_static_only`, `structural_not_validated`,
  `trace_absent_for_completed`, `evidence_absent_for_completed`,
  `trace_truncated`, `extraction_policy_fills`, `diagnostics_failed`).

Known asymmetry honoured from M11: an `ANALYSIS/FAILED` trace event whose
details carry `error_kind` on a *completed* result is a violation; the
envelope-construction failure event (no `error_kind`, explicitly
"the analysis itself is unaffected") is not.

Executor wiring: `AnalysisExecutor._attach_consistency` runs the pass
after result construction, before `analysis_store.save`, wrapped in a
catch-all that logs and skips — a consistency crash can never fail the
analysis. `AnalysisResult.consistency_report` is in-memory-only,
overlay-transported (`_OVERLAY_FIELDS` extended), no DB migration.

## 2. Failure-classification chain (WS-D)

`_require_features` raises the new `_WorkerRejection` (a `RuntimeError`
carrying `worker_error_kind`) instead of a bare `RuntimeError`; the trace's
terminal `ANALYSIS/FAILED` event now records the supervising stage's own
classification (`missing_upload`, `unsupported`, `analyzer_error`, pool
kinds `timeout`/`memory`/`crash`/`unavailable`) instead of the opaque
`RuntimeError` the M11 tests pinned. `WORKER_DISPATCH` completed events
carry `error_kind` when the worker rejected the job. The analyzer-level
`validate_pe()` LIEF skip (dead in the production path; the production
validator is `malguard/validation/pe.py`, already honest) now logs a
warning instead of swallowing the dependency error.

## 3. Evaluation readiness utilities (WS-G) — `malguard/eval/`

All verified against **declared-synthetic toy manifests only**; nothing
here runs an evaluation:

* `UnknownLabelError(ValueError)` — typed, carries `case_id` + `label`.
* `manifest_digest(cases)` — stable SHA-256 over the validated case set
  (order-independent). Identity, not authorisation.
* `duplicate_analysis_refs(cases)` → `DuplicateReport` — derived-duplicate
  case groups over `analysis_ref`; label disagreements are reported as
  contradictions, never silently resolved.
* `malguard/eval/run_config.py` — `EvaluationRunConfig` /
  `build_run_config(...)`: versioned, self-digested configuration capture
  (manifest digest, counts, model name/version, honest `split_digest=None`,
  duplicate reality). Empty manifest or unnamed model refuse to pin.

## 4. What M13 deliberately does NOT do

* No verdict rules, thresholds, risk weights or model changes — model
  digests re-verified byte-identical (lightgbm `71cea658…`,
  random_forest `9925e613…`, xgboost `a763c06f…`).
* No inference input change: the collectors never touch the vector; the
  merge order (PE contract wins shared names) is unchanged.
* No gate activation: `evaluate_structural_gate` has no production
  callers (M10 dry-run posture preserved; source-scanned).
* No new truth claims: findings describe records; warnings name absent
  records; the run config is configuration, not effectiveness.
* No DB migration: the report rides the M12 in-memory overlay.
