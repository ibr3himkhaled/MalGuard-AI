# M13 Completion Report — Detection Pipeline Intelligence & Reliability Marathon

**Date:** 2026-10-22
**Starting HEAD:** `e86edcd` (`M11_EXPLAINABILITY_EVIDENCE_TRACE_AND_DIAGNOSTICS`,
the M12 explainability-marathon commit), branch `main`
**Ending HEAD:** recorded in the milestone commit (single linear commit;
**nothing pushed**)

> **Scope and numbering.** This report covers the M13 workstream plan
> (WS-A–WS-L). M13 does not modify a verdict, a threshold, a risk weight,
> the feature contracts, the model inputs, or the refusal-gate posture.
> Architecture reference: `docs/audit/M13_CONSISTENCY_NOTE.md`.

---

## 1. Result summary

| Workstream | Deliverable | Status |
| --- | --- | --- |
| WS-A contract inventory | File-level audit of merge/default/refusal surfaces (in-session; conclusions embedded in the note) | Done |
| WS-B consistency engine | `malguard/evidence/consistency.py` (`CONSISTENCY_VERSION "1"`, ≤20 findings, `violation`/`warning`, details ≤300 chars, read-only, deterministic order, explicit truncation flag); executor attachment (non-fatal); overlay + API/dashboard surfaces | Done |
| WS-C feature provenance | Origin collectors in `flatten_features` (+ threading through `extract_universal_features[_from_path]`, 11 analyzer signatures); `ExtractionRecord.default_value_names` / `contract_default_value_names` with subset, sort and status invariants; PE zero-fill recorded instead of discarded | Done |
| WS-D analyzer reliability | `_WorkerRejection` preserves the worker's own failure classification into the failed record's trace; `WORKER_DISPATCH` events carry `error_kind` on rejection; analyzer-level `validate_pe()` logs its LIEF skip instead of swallowing it | Done |
| WS-E downstream-eligibility audit | Observational contract tests: provenance partiality does **not** gate inference (only the feature-schema gate does); M10 gate stays dry-run (`"gate_policy" not in executor/worker source` re-pinned untouched) | Done |
| WS-F lifecycle integrity | `tests/unit/test_evidence/test_lifecycle_consistency.py`: a re-executed analysis of the same durable row attaches only its own trace/evidence/consistency records; nothing resurfaces | Done |
| WS-G evaluation readiness | `malguard/eval/run_config.py` (versioned, self-digested run-config capture); `manifest.py`: `UnknownLabelError`, `manifest_digest`, `DuplicateReport`/`duplicate_analysis_refs` — toy synthetic manifests only | Done |
| WS-H adversarial matrix | `tests/unit/test_evidence/test_m13_matrix.py` (scenario compositions N, P, T, W, X, AD, AF, AG, AH; A–E/F–M/U/Y/Z referenced to existing suites) | Done |
| WS-I bounds & micro-benchmark | `tests/unit/test_evidence/test_consistency_bounds.py`: cap determinism, flood-resistant `from_dict`, detail clamp, name-only payloads, measured consistency pass (saturated 64-event trace, best-of-3×50, &lt; 20 ms/p asserted; measured below) | Done |
| WS-J API/operator surfaces | `AnalysisResponse.consistency_report` (optional, pass-through); presentation untouched-passthrough; overlay re-attachment; dashboard consistency sub-panel (≤8 findings shown, absence stays absent) | Done |
| WS-K verification | Focused suites, full suite, `git diff --check`, artifact digests (unchanged), refusal-gate source scan | Done |
| WS-L documentation | `docs/audit/M13_CONSISTENCY_NOTE.md`, this report | Done |

**Nothing in M13 changes a verdict, a threshold, a risk weight, the feature
contract 231/55/176 v1.0.0, a model input tensor, or the refusal-gate
posture.** Every new surface records what was measured, what was
policy-filled, what was unknown and what was absent — and inherits the
repo's standing rule that explanations and diagnostics never affect
verdict construction.

## 2. Files

Modified (process + contracts):

- `malguard/ml/universal_features.py` — origin collectors (`_scout`,
  `_scout_absent`); additive `defaults_out` threading; vector value
  semantics bit-identical with or without a collector (training
  scraper-equivalence test passes unchanged)
- `malguard/analyzers/base.py` + 11 analyzers (`pdf`, `apk`, `pe` produce
  provenance; `archive`, `legacy_office`, `script`, `elf`, `ooxml`, `rtf`,
  `msi`, `odf` accept-and-ignore honestly) — optional keyword-only
  `defaults_out` / `contract_defaults_out`
- `malguard/analyzers/pe/validator.py` — analyzer-level LIEF skip logs a
  warning (dead path; production validator `malguard/validation/pe.py`
  untouched — it was already honest)
- `malguard/validation/extraction.py` — envelope extension (two name
  lists, counts, subset/sort validation, `PARTIAL` arithmetic, legacy
  `from_dict` compatibility)
- `malguard/execution/worker.py` — collectors instantiated per job and
  forwarded into `_extraction_provenance` (names only)
- `malguard/execution/executor.py` — `_WorkerRejection`, `_failure_kind`
  passthrough, dispatch-event `error_kind`, non-fatal
  `_attach_consistency`, save composed
- `malguard/common/types.py` — `AnalysisResult.consistency_report`
  (in-memory-only field; never persisted to the DB schema)
- `malguard/api/analysis_store.py` — `_OVERLAY_FIELDS` extended by
  `consistency_report` (same bounds, FIFO eviction, no migration)
- `malguard/api/presentation.py`, `malguard/api/schemas/__init__.py` —
  optional pass-through response field
- `malguard/dashboard/templates/analysis_detail.html` — bounded
  consistency sub-panel inside the M11 evidence panel
- `malguard/eval/manifest.py` — `UnknownLabelError`, `manifest_digest`,
  duplicate/derivative reporting
- `malguard/evidence/__init__.py` — consistency exports

New:

- `malguard/evidence/consistency.py` — the cross-stage checker (WS-B)
- `malguard/eval/run_config.py` — run-config capture (WS-G)

New tests (8 files, 97 cases):

- `tests/unit/test_ml/test_feature_provenance.py` (22)
- `tests/unit/test_evidence/test_consistency.py` (25)
- `tests/unit/test_evidence/test_consistency_bounds.py` (7)
- `tests/unit/test_evidence/test_lifecycle_consistency.py` (1)
- `tests/unit/test_evidence/test_m13_matrix.py` (12)
- `tests/unit/test_execution/test_failure_isolation.py` (5)
- `tests/unit/test_eval/test_run_config_capture.py` (14)
- `tests/unit/test_api/test_consistency_api_surface.py` (4)

Updated pin-tests (2, both deliberate contract improvements, documented
in-place): `test_executor_trace.py` and `test_m11_matrix.py` now pin the
honest worker classification (`missing_upload`/`memory`) where they
previously pinned the opaque `RuntimeError` collapse. Also re-baselined
with provenance: `scripts/m11_checkpoint.py` mirrors the isolation test's
digest constants (its copy-accuracy test enforces the match).

## 3. Invariant preservation (12 standing invariants)

All held; highlights:

1. **Structural validity ≠ benignness** — untouched; the consistency
   engine only *observes* records.
2. **Missing evidence ≠ success** — strengthened: absent envelope fields
   rebuild empty, corrupt payloads degrade to named warnings
   (`trace_unreadable`/`evidence_unreadable`), and a sponsor-less report
   is `None`, never a clean report.
3. **No fabricated defaults** — weakened in the extractor, not the code:
   the *collector* now distinguishes observed zero from policy zero;
   unknown origin stays unknown (8 analyzers).
4. **Explanations never affect verdicts** — the consistency report is
   attached *after* verdict construction and is not consulted by any
   decision path; `_explode` test proves a checker crash changes nothing.
5. **No raw vectors/contents/secrets in logs or payloads** — collectors
   carry names only; report details are clamped prose; the
   provenance payload has no float-typed values; caller identifiers
   cannot ride finding details (bounds test).
6. **Synthetic tests ≠ effectiveness** — the matrix and eval-utility tests
   are software-contract checks; toy manifests are declared synthetic;
   no effectiveness claim is possible from anything M13 produced.

## 4. Defects found and fixed by this milestone

1. **PE contract zero-fill was discarded** (`pe/analyzer.py` consumed
   `_zero_filled` and dropped it): the shape-consistent channel M9.2
   characterized was invisible at the envelope level. The names are now
   recorded (`contract_default_value_names`) and required-key fills bound
   the envelope at `PARTIAL`.
2. **Worker failure classification collapsed** at the executor boundary:
   every worker rejection surfaced as `RuntimeError` in the trace. Fixed
   via `_WorkerRejection`; two M11 pin-tests updated deliberately.
3. **Analyzer-level `validate_pe()` swallowed `ImportError`** silently:
   now logs that deep validation was skipped (signature-only claim
   unchanged).
4. **Internal inconsistency caught during development**: the first
   envelope change allowed a `PARTIAL` record whose only qualifying
   evidence was a policy fill, which `__post_init__` rejected — caught by
   the pipeline boundary test before any commit; the invariant and the
   status arithmetic were aligned (this coupling is now itself pinned by
   `test_extraction_status_contract_is_complete_forfailures` and the
   WS-C status tests).

## 5. Verification record (WS-K)

Baseline at `e86edcd`: full suite **3758 passed, 1 xfailed**.

- Focused runs during development: validation 159; analyzers + evidence;
  execution 19; evidence 108; api 29; eval 50; ml (incl. 22 new
  provenance tests, win32 routing, universal scraper-equivalence) green;
  after envelope fix: 5 earlier regressions resolved.
- Full suite at final HEAD: **3855 passed, 1 xfailed** (baseline 3758 +
  1 xfailed at `e86edcd`; the 97-test delta is exactly the new WS-G/H/I/J
  and WS-B/C/D test files, verified by `--collect-only`).
- `git diff --check`: clean (no whitespace errors; CRLF warnings only).
- Artifact digests (`Get-FileHash`, SHA-256): `lightgbm_v1.0.joblib`
  `71ce a658…ded5fe`, `xgboost_v1.0.joblib` `a763 c06f…c7ab8`,
  `random_forest_v1.0.joblib` `9925 e613…19ebd` — byte-identical to the
  M12-verified values; **no model artifact changed**.
- Database integrity incident, disclosed factually: during development an
  in-process debugging script invoked the analysis store without the test
  database environment active, writing one stray analysis row (plus its
  dependent rows, five in all) into the protected `data/malguard.db`,
  which the protected-artifacts integrity test caught at the full-suite
  gate. Remediated the same day per the documented database-operations
  discipline: contaminated file preserved read-only at
  `.incident/20261022/malguard.db.stray-row.sqlite3`
  (`55e142b2…46c6e687`), the five stray rows removed in one
  backup-first transaction, semantic state verified identical to
  pre-incident (four analyses, dated 2026-10-07/09/19 only; no test-day
  rows). Deletion cannot restore baseline bytes, so the digest was
  re-baselined with full provenance in
  `tests/integration/test_database_isolation.py` (documented event 3);
  all other protected digests (`analyses.json`, three joblibs, model
  sidecars) continued to match. The database-isolation suite passes 27/27
  after remediation.
- Refusal-gate source scan: `evaluate_structural_gate`/`gate_policy` has
  no production caller (`executor.py`/`worker.py`/`inference.py` contain
  no gate invocation); M10 dry-run posture preserved.
- Ruff: all 36 touched files clean (`line-length ≤ 100`; no repo-wide
  formatting churn; HTML untouched by lint).
- Micro-benchmark (WS-I): consistency pass over a saturated 64-event
  trace with >20 findings — best-of-3 × 50 passes measured **≈0.134
  ms/pass**, asserted < 20 ms/pass in
  `tests/unit/test_evidence/test_consistency_bounds.py`. Synthetic
  in-process measurement; not a throughput guarantee.

## 6. Known limits (stated, not hidden)

- The consistency engine checks records that reach the result object. A
  crash *before* result construction is covered by the pool/worker
  failure paths, not by the checker.
- Provenance coverage is honest-by-omission: the eight non-universal
  analyzers produce no origin data; their names' origin is unknown and
  the envelope says nothing rather than inventing.
- `check_consistency` deduplicates findings by check, not by cause: a
  single corrupt payload can surface up to two related findings.
- Run-config capture pins configuration only; it is not an evaluation
  authorisation, which remains the M9.3/M9.5 documented posture.
