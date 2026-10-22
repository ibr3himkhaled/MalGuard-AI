# M11 Explainability Marathon Completion Report — Evidence-Aware Analysis & Decision Traceability

**Date:** 2026-10-22
**Starting HEAD:** `87c0c9f` (`M10_5_COMPLETION_REPORT`), branch `main`
**Ending HEAD:** recorded in the milestone commit (single linear commit; **nothing pushed**)

> **Scope and numbering.** This report covers the *explainability marathon*
> delivered under the M11 workstream plan (WS-A…WS-L). The repository already
> carries an earlier M11 milestone (deployment/migration infrastructure,
> `M11_COMPLETION_REPORT.md`) and its M11.1 follow-up; that tracked file was
> **not** modified. The marathon's documents use the distinct filenames
> `M11_ARCHITECTURE_NOTE.md` (§ reference for the implementation map) and
> `M11_EXPLAINABILITY_COMPLETION_REPORT.md` (this file). Approval of the
> marathon is separate from the closed M11/M11.1 infra work.

---

## 1. Result summary

| Workstream | Deliverable | Status |
| --- | --- | --- |
| WS-A architecture note | `docs/audit/M11_ARCHITECTURE_NOTE.md` (92 lines) | Done |
| WS-B evidence envelope | `malguard/evidence/{envelope,__init__}.py` (`EVIDENCE_VERSION "1"`, 6 sections, explicit `recorded` flags) | Done |
| WS-C decision trace | `malguard/evidence/trace.py` (`TRACE_VERSION "1"`, 10 stage-typed kinds incl. `withheld`/`unavailable`/`not_run`, cap 64 events, detail clamp 300 chars, explicit truncation marker) | Done |
| WS-D worker reliability | `malguard/execution/worker.py` failure-frame classification (`missing_upload`/`unsupported`/`analyzer_error`); tracebacks demoted to debug-only logs | Done |
| WS-E feature diagnostics | `malguard/evidence/diagnostics.py` (`DIAGNOSTICS_VERSION "1"`, names/counts only, lists ≤ 20 names, `failed_diagnostics` explicit failure marker) | Done |
| WS-F risk explanation | `malguard/risk/explainer.py` additive `explain_struct()` (`RISK_EXPLANATION_VERSION "1"`, ≤ 20 factors, derived warnings); engine untouched; prose `explain()` byte-identical (git diff: 0 removed lines) | Done |
| WS-G stage-frame retention | `malguard/execution/pool.py` passes observed stage frames through on failure outcomes so the trace keeps evidence observed before a kill | Done |
| WS-H API/UI surfaces | `AnalysisResponse` gains three optional fields (`evidence`, `decision_trace`, `feature_diagnostics`); presentation passes payloads through untouched; store gains a bounded in-memory overlay so payloads survive a save/read-back round-trip; dashboard detail page gains a bounded "Evidence & diagnostics" panel | Done |
| WS-I regression matrix | `tests/unit/test_evidence/test_m11_matrix.py` (7 cross-boundary scenarios) | Done |
| WS-J bounds & benchmarks | `tests/unit/test_evidence/test_bounds_and_perf.py` (overlay FIFO bound + serialisation envelope + measured micro-benchmarks) | Done |
| WS-K documentation | This report; `M11_ARCHITECTURE_NOTE.md` updated with the numbering note | Done |
| WS-L verification | Full suite, undiff whitespace check, refusal-gate source scan, artifact digests, lint, linear commit | Done |

**Nothing in M11 changes a verdict, a threshold, a risk weight, the feature
contract, or the refusal-gate posture.** Every new payload is observability
and states its absence explicitly (`recorded: false`, `not_run`, `withheld`,
`unavailable`, `diagnostics_failed`) rather than synthesizing success-shaped
defaults.

## 2. Files

Modified (10):

- `malguard/api/analysis_store.py` — bounded in-memory observability overlay
  (`MAX_OVERLAY_RESULTS = 256`, FIFO `OrderedDict`; absence is never
  resurrected; no DB migration performed)
- `malguard/api/presentation.py` — passes the three payloads through untouched
- `malguard/api/schemas/__init__.py` — three optional `AnalysisResponse` fields
  (docstring-pinned: optional, never verdict-affecting)
- `malguard/common/types.py` — `AnalysisResult` gains trailing optional
  `feature_diagnostics` / `analysis_trace` / `analysis_evidence`
- `malguard/dashboard/templates/analysis_detail.html` — bounded panel
  (statuses/counts only; 8 warnings max, 12 trace events shown with a
  "… and N more" line; absent evidence renders "not recorded")
- `malguard/execution/executor.py` — trace recording, evidence assembly in a
  separate non-fatal try, diagnostics in a non-fatal try, honest terminal
  failure payloads; `_record_skipped_stages` skips stages already recorded
- `malguard/execution/pool.py`, `malguard/execution/worker.py` — WS-D/G
- `malguard/risk/explainer.py` — additive `explain_struct()` only
- `tests/integration/test_m4_isolation.py` — missing-upload case now also
  asserts `error_kind == "missing_upload"` (characterisation extension, with
  comment)

Added:

- `malguard/evidence/` (`__init__.py`, `trace.py`, `envelope.py`,
  `diagnostics.py`)
- `tests/unit/test_evidence/` (`conftest.py` shared doubles/fixtures,
  `test_trace.py`, `test_envelope.py`, `test_feature_diagnostics.py`,
  `test_executor_trace.py`, `test_m11_matrix.py`, `test_bounds_and_perf.py`,
  `__init__.py`)
- `tests/unit/test_risk_explanations_m11.py`
- `tests/unit/test_api/test_evidence_api_surface.py`
- `docs/audit/M11_ARCHITECTURE_NOTE.md`, this report

## 3. Test verification (commands as run)

All commands were run as
`.\.venv\Scripts\python.exe -m pytest <paths> -q -p no:randomly`.

| Suite | Result |
| --- | --- |
| `tests/unit/test_evidence/` | 79 passed (17 trace, 12 envelope, 22 diagnostics, 14 executor integration, 7 matrix, 7 bounds/benchmarks) |
| `tests/unit/test_api/` | 25 passed (incl. 7 new WS-H API-surface tests) |
| `tests/unit/test_risk_explanations_m11.py` | 13 passed (WS-F golden equivalence pinned from the unchanged engine) |
| `tests/unit/test_execution/` + `test_validation/` + `integration/test_worker_protocol.py` | 186 passed |
| `integration/test_m4_isolation.py` + `test_m6_explainability.py` + `test_worker_protocol.py` | 83 passed |
| **Full suite** | see § 8 (baseline at `87c0c9f`: 3659 passed, 1 xfailed) |

**Synthetic-versus-effectiveness distinction (mandatory statement):** every
M11 test is a *software-contract* test against synthetic inputs, stubbed pools
and stubbed inference. No real samples were analysed, no labelled data was
used, and these results support **no** claim about detection accuracy, recall,
or real-world effectiveness. Effectiveness evidence remains governed by the
M9.5 gap analysis.

## 4. Bounds (hard contracts, test-pinned)

- Trace: ≤ 64 events; per-event detail values clamped to ≤ 300 chars; cap
  behaviour is explicit (evict-oldest + single `TRUNCATED` marker at index 0;
  terminal events evict one non-marker event rather than being dropped
  silently; `from_dict` trusts only the explicit `truncated` flag).
- Diagnostics: name/issue lists ≤ 20 entries per class; no raw values are
  recorded — only names, counts, shares and versioned flags.
- Evidence envelope: sections are `dict | None`; `None` is "not recorded",
  never success-shaped; `state_of()` raises on unknown section names.
- Overlay: ≤ 256 analyses' payloads (FIFO eviction, one entry dropped for
  payload-less saves; entries keyed by `analysis_id` so stale entries cannot
  resurface); measured worst case remains single-digit MB.
- Dashboard: 8 warnings, 12 trace events rendered max.

## 5. Micro-benchmarks (measured, contextual, not SLAs)

Machine: Windows 10 (win32), Python 3.12.0, 12th Gen Intel Core i5-12400F,
15.8 GB RAM, warm process, medians of 50–100 `time.perf_counter` runs with one
warm-up call (source: `test_bounds_and_perf.py`, run 2026-10-22).

| Probe | Measured median |
| --- | --- |
| `diagnose_features` over a full 231-key contract vector | ≈ 0.024 ms/call |
| Evidence envelope build + `as_dict` (structural + 60-name extraction payload) | ≈ 0.006 ms/call |
| 64-event trace serialisation (`as_dict` over capped event list) | ≈ 0.050 ms/call |

**Limitations, stated plainly:** `time.perf_counter` micro-benchmarks exclude
I/O, subprocess dispatch and the full worker pipeline; they measure only the
CPU-bound serialisation/diagnostics overhead added by M11 on synthetic data.
CPU-frequency scaling, Windows scheduler granularity (~15.6 ms) and allocator
state make sub-millisecond medians indicative, not reproducible guarantees.
The timing assertions in the test file are orders-of-magnitude regression
guards, not performance claims. These numbers say nothing about analysis
throughput or detection quality.

## 6. Protected-contract evidence

| Contract | Evidence |
| --- | --- |
| Model artifacts | SHA256 verified unchanged: `lightgbm_v1.0.joblib` = `71cea658cb6f8758…`, `random_forest_v1.0.joblib` = `9925e613ed71f1e0…`, `xgboost_v1.0.joblib` = `a763c06f3bc03798…` |
| Feature contract 231/55/176 v1.0.0 | `UNIVERSAL_SCHEMA` untouched; evidence tests pin the 231-key count; diagnostics treat a wholly-zero vector (≥ 0.999 zero share) as the only degenerate case, because ordinary contract vectors legitimately land at ≈ 0.99 |
| Risk weights/thresholds/verdicts | Engine byte-untouched (git diff `malguard/risk/engine.py`: none); WS-F golden tests pin exact engine outputs ({}→0.0, entropy 7.5→15.0, `suspicious_api_count` 10→25.0, `has_iex`→20.0, entropy+model(0.9)→42.0, cap→100.0 `critical`, benign prediction never lowers the static score) |
| Verdict policy | Trace/evidence/diagnostics written *after* the verdict; crash tests pin that an envelope or diagnostics failure cannot change a completed analysis's status or verdict |
| Refusal gate (M10 WS-F dry run) | Source scan re-run: no production module under `malguard/execution/`, `malguard/ml/` or `malguard/api/` imports `gate_policy` / `evaluate_structural_gate`; the module's own docstring pins "deliberately NOT wired into the production pipeline"; activation remains the outstanding decision in `docs/evaluation/REFUSAL_GATE_DECISION_MEMO.md` |

## 7. Privacy / leakage review

- New surfaces carry **names, counts, statuses and versions only**: no feature
  vectors, no file contents, no internal filesystem paths (executor leak test
  pins that input values never appear in trace, evidence or diagnostics).
- The bound lives at the producer; presentation passes payloads through
  unchanged (pinned exactly), so serialization can widen nothing.
- Tracebacks from workers appear at debug log level only, never in results or
  surfaces.

## 8. Full-suite verification (WS-L) and lint

Recorded in the final factual report: full suite result, `git diff --check`
whitespace result, and per-file lint status. Ruff on every M11-touched file:
**clean** (repo-wide totals include pre-existing issues outside this
milestone's scope; HTML templates were not passed to ruff).

## 9. Outstanding decisions (documented, not silently taken)

1. **DB persistence of the observability payloads** is deliberately deferred:
   the three new `AnalysisResult` fields are in-memory-only (as M10's
   provenance fields already were), surfaced through the bounded store
   overlay. A schema migration would authorise durable persistence later;
   until then, payloads survive only within the serving process and are lost
   on restart — surfaced honestly as absence, never invented.
2. **Refusal-gate production activation** remains the pre-existing open
   decision (unchanged by M11).
3. Benchmark ceilings in `test_bounds_and_perf.py` are regression guards;
   revisiting them on different hardware is expected, not a deviation.
