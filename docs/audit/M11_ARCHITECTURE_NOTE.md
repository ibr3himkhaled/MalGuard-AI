# M11 Architecture Note — Evidence-Aware Analysis & Decision Traceability

Internal implementation map for the M11 *explainability marathon* workstreams
(WS-A…WS-L). Written from the code, before and during implementation; the
completion report (`M11_EXPLAINABILITY_COMPLETION_REPORT.md`) records what
actually shipped. Nothing in this note is a behavior change.

> **Numbering note.** The repository already contains an earlier M11 milestone
> (migration/deployment infrastructure, see `M11_COMPLETION_REPORT.md` and
> `M11_1_COMPLETION_REPORT.md`). This note and the marathon's report use the
> distinct filename `M11_EXPLAINABILITY_COMPLETION_REPORT.md` so nothing
> tracked is overwritten; the marathon's completion report must be approved
> separately from the closed M11.1 infra work.

## 1. What already exists and is reused

| Capability | Where | Status |
| --- | --- | --- |
| Structural-validation contract (5 statuses, enforced invariants, bounded evidence, `CONTRACT_VERSION "1.0.0"`) | `malguard/validation/result.py` | Reused as-is |
| PDF/APK/PE structural validators | `malguard/validation/{pdf,apk,pe}.py` | Reused as-is |
| Extraction provenance envelope (`ENVELOPE_VERSION "1"`, names-only, disjoint name sets) | `malguard/validation/extraction.py` | Reused as-is |
| Dry-run refusal gate (NOT wired into production; pinned by source-scan tests) | `malguard/validation/gate_policy.py` | Reused as-is; activation stays outstanding |
| Worker attaches `structural` + `extraction` dicts to successful result frames | `malguard/execution/worker.py` | Reused; M11 extends failure frames |
| Pool decodes them into `WorkerOutcome.structural/.extraction` | `malguard/execution/pool.py` | Extended (see §3) |
| Executor passes them into in-memory `AnalysisResult` fields | `malguard/execution/executor.py`, `malguard/common/types.py` | Extended |
| Single presentation builder for API + dashboard + report (`build_analysis_response`) | `malguard/api/presentation.py` | Extended, back-compat preserving |
| Single inference path (`InferenceService`), PE subtype routing with explicit refusal types | `malguard/ml/inference.py` | Observed; not modified |
| Risk engine with structured `RiskFinding` contributions + `score_basis` + confidence/model identity | `malguard/risk/engine.py` | Not modified (protected arithmetic) |
| Text risk explainer | `malguard/risk/explainer.py` | Extended additively |
| Feature-schema gate (`check_feature_schema`: missing/uncoercible/nonfinite/zero-filled) | `malguard/ml/schema.py` | Reused as the base of the diagnostics layer |
| Verdict policy (`AnalysisResult.verdict`, `is_scored`) | `malguard/common/types.py` | Not modified |
| Append-only audit events with request correlation | `malguard/db/models/audit_event.py` | Not modified |
| Lifecycle statuses + DB CHECK constraints | `malguard/common/constants.py`, `malguard/db/models/analysis.py` | Not modified |

## 2. Gaps found (and what M11 does about them)

1. **No canonical evidence object.** `AnalysisResult` carries two free-floating
   dicts (`structural_validation`, `extraction_provenance`); inference and risk
   facts are scattered across seven optional fields. Nothing says "not
   recorded" uniformly, and nothing versions the *envelope* as a whole.
   → M11 adds `malguard/evidence/` (envelope + trace + feature diagnostics),
   serialized into three new optional in-memory `AnalysisResult` fields.
2. **No decision trace.** Stage progress exists only as ephemeral SSE strings
   (`{"event": "stage", "stage": ...}`) that are dropped when the analysis
   finishes. There is no per-analysis record of which stages ran, were
   skipped, refused or failed and why. → M11 adds a versioned, bounded,
   deterministic `DecisionTrace` built by the executor from facts it actually
   observes (worker outcome, inference return/refusal, risk result, verdict).
3. **Analyzer failure granularity.** Any analyzer exception in the worker is a
   generic `ok=False` frame with `error_kind="analysis"`; the worker's
   `traceback` field is dropped by the pool, and stage frames observed before
   the failure are discarded on failure outcomes (timeout/crash/analysis
   error). Evidence is lost at exactly the failure boundary that most needs
   it. → M11: worker classifies failures (`missing_upload` / `unsupported` /
   `analyzer_error`), pool retains observed stages and the internal
   traceback detail on `WorkerOutcome` (internal diagnostics only, never
   user-facing); regression tests pin the fix.
4. **No feature-quality diagnostics.** The schema gate answers
   "can the model consume this vector", not "what does this extraction look
   like". Nothing inspects zero-groups, extreme magnitudes, string values or
   contract-version drift — and nothing may, because raw vectors are never
   summarized anywhere. → M11 adds a bounded diagnostics layer that observes
   names/counts only, reuses `_is_coercible`/`_is_finite` semantics via
   `check_feature_schema`, and is explicitly **not** an enforcement gate.
5. **Risk explanation is prose-only.** The engine already emits structured
   contributions; only a text renderer consumes them. → M11 adds a structured,
   versioned explainer for trace/envelope consumption; the engine's
   arithmetic, thresholds and output are untouched and pinned by golden
   regression tests.

## 3. Compatibility-sensitive boundaries identified

* `AnalysisResponse` schema — every M11 addition must be optional/default
  `None`; existing clients must see zero differences.
* `build_analysis_response` is called by API, dashboard, and report — one
  builder, so additions propagate safely; its existing fields must not change.
* `WorkerOutcome` field additions must be defaults so pool-internal failure
  constructors stay constructible unchanged.
* `AnalysisResult` additions must be trailing optional fields (dataclass
  positional order is protected).
* Full-suite characterization suites (M6 explainability, M8 provenance, M9
  reproducibility/registry guards, M10 gates) pin the existing surfaces.
* Model artifacts, feature contract 231/55/176 v1.0.0, risk weights/thresholds,
  verdict policy, and M10 gate activation state are protected; M11 observes
  them, never modifies them.

## 4. Data available at each pipeline stage

| Stage | Producer | Facts available |
| --- | --- | --- |
| Submission/classification | `routes/analyze._accept_upload` → `file_type_detector` | `file_type`, size, sha256 (reason for classification lives only in the API request; not carried in `AnalysisJob` — the trace records the routed type as observed, and does not invent the detector's rationale) |
| Feature extraction | worker `analyzer.extract_features` | features dict; on failure: exception class (M11-classified), bounded traceback (internal) |
| Structural validation | worker M10 validators | full `StructuralValidationResult` |
| Extraction provenance | worker M10 envelope | full `ExtractionRecord` |
| Pool handoff | `pool.run_job` | ok/error/error_kind/elapsed/pid, observed stage frames, structural+extraction dicts |
| Inference | `executor._predict` | `MLResult` (prediction, confidence, model identity, schema ids) or `ml_error` refusal/failure string |
| Risk | `risk_engine.compute` | score, level, breakdown with per-factor contributions, `score_basis`, model confidence identity |
| Verdict | `AnalysisResult.verdict` + `AnalysisStatus` | authoritative four-state outcome |

## 5. Limitations recorded up front

* The trace is built in the API process from the worker *outcome*; the worker
  itself does not stream a timeline (its existing stage frames are retained
  verbatim as observed facts).
* Detection rationale at submission is not currently carried into the job
  contract; the trace records the routed type and never fabricates the
  detector's reasoning.
* The refusal gate remains a dry-run (`docs/evaluation/REFUSAL_GATE_DECISION_MEMO.md`
  controls activation); M11 adds zero enforcement.
* Evidence components stay in-memory on `AnalysisResult` (no DB migration) —
  same outstanding decision as M10, documented in the M11 completion report.
