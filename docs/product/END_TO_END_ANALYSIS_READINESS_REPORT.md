# End-to-End MalGuard Analysis Flow Readiness

**Date:** 2026-10-07
**Review baseline (code under review):** `4c90e1b197a00eec5d429454498d00120b71b560`
**Sprint change set (fix + focused tests):** `80ab0084d417a1dec8c959a19dec908779ae6deb`
**Final decision:** `END_TO_END_READY`

This report records the actual, verified behaviour of the live upload → result
flow. Everything below was observed by running the real application paths
through the API test client with the deployed model registry present. No
training, no dataset work, no candidate activation and no redesign was done.

---

## 1. Actual production flow

The path a file takes today, traced from the code:

1. **Upload** — `POST /api/v1/analyze/upload`
   (`malguard/api/routes/analyze.py`). `_accept_upload` streams the body in
   1 MiB chunks (`_read_upload_capped`) so an oversized body is refused before
   it is materialised; then `sanitize_upload`
   (`malguard/security/upload_sanitizer.py`) applies, in order:
   - `validate_filename_safe` — path-traversal guard,
   - `validate_file_extension` — whitelist `ALL_EXTENSIONS` (pe/msi/script/
     archive/pdf/apk); anything else is `FileTypeNotSupported` → HTTP 422,
   - `validate_file_size` — cap `max_upload_bytes` (200 MB default) → HTTP 413.
2. **Persist + detect** — `_persist` SHA-256-hashes the upload, stores it under
   `upload_path` with a hashed name and runs
   `file_type_detector.detect_from_bytes`. Detection is extension-first with
   magic fallback (`MZ`→pe, `%PDF`→pdf, `PK`/`Rar!`/`7z`/gzip→archive).
3. **Bookkeeping** — `analysis_store.create` writes a durable row immediately,
   `task_queue.create_task` registers the task, `analysis_executor.reserve`
   claims a bounded slot (2 concurrent + 8 queued), and `launch` starts the job.
4. **Execution** — `AnalysisExecutor._analyze`
   (`malguard/execution/executor.py`):
   - a supervised worker subprocess (`malguard.execution.worker` +
     `malguard.execution.pool`) runs `analyzer.extract_features(path)`; the
     worker never infers and never touches history,
   - `_predict` sends the features to the single `InferenceService.predict`:
     PE uploads are routed with `target_analyzer="pe"` (subtype decision via
     `route_pe` over `discover()`d sidecars), everything else resolves the
     `universal` compatibility record,
   - `_pe_subtype` recomputes the PE subtype for display even when ML refused,
   - `_score` runs `risk_engine.compute(features, ml_result)` and
     `risk_explainer.explain(...)`,
   - `analysis_store.save` writes detection result + risk assessment + findings
     in one transaction.
5. **Result / detail / history** — `GET /api/v1/analyze/{id}` and
   `GET /dashboard/analysis/{id}` both assemble through the single
   `build_analysis_response` presentation contract; history is
   `GET /api/v1/analyze` via `analysis_store.history_page`.

There was **no blocking architectural issue** in this path; the flow was
traced as-is.

## 2. Representative test matrix

All files are **static inputs only** — nothing is ever executed. The samples
are minimal synthetic bytes exercising the real parsers:

| Sample | Extension / bytes | Reaches analysis? |
|---|---|---|
| PE (valid Win32 PE32) | `realistic.exe`, structurally valid | yes |
| PE (malformed) | `broken.exe`, `MZ` + zeros | yes |
| APK | `sample.apk`, `PK\x03\x04` header | yes |
| PowerShell | `evil.ps1`, `Invoke-Expression ...` | yes |
| PDF | `sample.pdf`, `%PDF-1.4` header | yes |
| Archive | `clean.zip`, real zip | yes |
| ELF | `sample.elf`, `\x7fELF` magic | **no** — 422 at upload |
| Document | `report.docx`, zip container | **no** — 422 at upload |
| Unknown | `mystery.xyz` | **no** — 422 at upload |
| Oversized | > configured cap | **no** — 413 at upload |

## 3. Expected vs actual behaviour

| A. Active production model | **Verified.** APK and PDF uploads are scored end to end by the active
`xgboost v1.0` (universal). Observed: `model_name=xgboost`, `model_version=1.0`,
`schema_id` present, confidence in [0,1], verdict `benign` on the samples. |
|---|---|
| B. Experimental candidate, inactive | **Verified.** A valid Win32 PE is routed to `win32_candidate v0.1.0`
(experimental, `is_active=false`) and **never invoked**. `ml_prediction`,
`ml_confidence`, `model_name` are all `None`; `ml_error` is the gate refusal
(`ML classification was withheld … win32_candidate v0.1.0; is_active=false`),
`pe_subtype=win32`, verdict `inconclusive`, static risk scored. |
| C. No ML capability | **Verified.** Script and archive uploads complete `inconclusive` with the
compatibility refusal in `ml_error` (“was not trained on 'script'/'archive'
files”); static findings and `is_scored=true` remain. |
| D. Unknown type | **Verified.** Unknown extension → HTTP 422
`file_type_not_supported`, no analysis record, no crash. |
| E. Schema/model mismatch | **Verified by the existing suites** (`FeatureSchemaMismatch` → `ml_error`).
In addition, malformed PE with partial features refuses via
`PESubtypeIndeterminate` — no probability is fabricated. |
| F. Malformed file | **Verified.** `broken.exe` completes `inconclusive` with a preserved reason;
the server then serves the next upload normally. No 500, no wedged worker. |

## 4. ML capability behaviour

- Exactly one inference path (`InferenceService.predict` → `MLEngine.predict`).
- **PE never scores through the inactive path.** Routing selects the
  measured-capability candidate; invocation is gated on `is_active`
  (`malguard/ml/inference.py`). The gate refusal subclasses
  `UnsupportedFileType`, so the executor maps it to `ml_result=None` +
  `ml_error` and the risk engine falls back to static indicators.
- **Non-PE** types resolve the `universal` contract: `pe`/`apk`/`pdf`
  supported, `script`/`archive` refused with the training-population reason.
- **ELF and documents** have no `FileType`/analyzer, so they never reach ML;
  their experimental sidecars were already documented as undiscoverable /
  non-servable in the capability registry sprint.
- A scored prediction always carries model identity, version, `schema_id` and
  confidence; a refusal carries `ml_error` and nothing else.

## 5. Risk behaviour

`risk_engine.compute` behaves as follows, verified across the matrix:

- **ML result exists** — static indicators plus **one bounded model signal**
  (≤ 30 points, fixed `MEDIUM` severity, scaled by confidence, never reducing
  or re-scaled by the static total).
- **ML result unavailable** — the score is the static indicator sum only; the
  `score_basis` states “static analysis indicators only”, and `is_scored`
  stays `true` so a static score is never hidden or confused with zero.
- **Only static findings** — same as above; verdict remains `inconclusive`.
- **Analyzer inconclusive** — risk is still computed from whatever was
  extracted; the basis names the absence of a model prediction.
- **Unsupported input** — refuses at upload (413/422); there is no analysis
  row to mislabel.

## 6. UI/result honesty

The detail page (`malguard/dashboard/templates/analysis_detail.html`) is
derived from the backend state:

- `Model score:` is only rendered when `ml_confidence` is not `None` — a gated
  PE result shows **no** score line.
- Model identity renders `xgboost v1.0` or `none`; experimental model
  capabilities render “Experimental capability — not production-active.”
- Inconclusive results render “No model verdict for this file.” plus the
  `ml_error` reason and “no probability was produced”.
- Risk factors are labelled **model output** vs **observed**; a failed
  analysis does not render a risk decomposition.
- Neither the API JSON nor either page ever prints “AI detected malware”.

**Critical fix in this sprint:** the detail page crashed with a 500 on any
scored analysis whose SHAP local explanation had been computed (`_explanation_state`
called `.get('reason')` on a pydantic schema object). This was the one
concrete UI inconsistency found; it is fixed in `80ab0084d417a1dec8c959a19dec908779ae6deb` and asserted by the
new focused suite.

## 7. History/detail behaviour

`analysis_store.save` persists, in one transaction, everything the detail page
and history need. Verified through the API:

- filename, detected type, status, verdict, `pe_subtype`
- risk score + level + basis + findings breakdown
- ML status: `ml_available`, `model_name`/`model_version` when scored,
  `ml_error` when refused
- `started_at` / `completed_at`, SHA-256, `detail_url`

No new persistence features were needed.

## 8. Error handling

| Failure | Outcome |
|---|---|
| Oversized file | 413 `file_too_large`, before any row/file is written |
| Unsupported file | 422 `file_type_not_supported`, no row |
| Malformed file | completed `inconclusive` with the reason preserved; no crash |
| Extraction failure | worker reports `ok=False` → job `failed` with an error string (hard-failure path exercised by the worker-protocol suite; the shipped analyzers degrade instead of raising) |
| Inference unavailable | `ml_result=None` + `ml_error`; static risk stands |
| Inactive candidate | gate refusal; never invoked |
| Unexpected analyzer exception | worker `try/except` → `ok=False` → `failed`; API unaffected |

No stack trace reaches a normal user: refusals and failures surface as message
fields, and tracebacks go only to worker logs.

## 9. Focused test results

New suite `tests/integration/test_end_to_end_flow.py` — **12 tests, 12 passed**:

- upload → completion round trip; unsupported extensions rejected with no row;
  oversized 413 with no row; malformed PE survives and server stays healthy
- archive and script static fallback; APK and PDF production inference;
  inactive PE candidate blocked; ML-state internal consistency
- history exposes detection/ML/timestamps; detail pages render backend state
  without fabrication (this suite is what surfaced the E2E-1 500).

Neighbouring suites re-run after the fix — **48 passed**:
`test_result_detail_honesty.py`, `test_history_rendering.py`, and the two
capability-presentation tests in `test_capability_routing.py`.

Ruff: clean on both touched Python files.

## 10. Remaining blockers

- **None.** The only critical issue found (`E2E-1`, detail-page 500 on scored
  results) is fixed, tested and committed.

Non-blocking observations recorded for future sprints:

- Detection is extension-first for whitelisted extensions (magic fallback for
  the rest); a spoofed extension is classified by extension. Documented
  behaviour; changing to content-led detection is a design change, not a fix.
- ELF/document support needs new `FileType` branches and analyzers before any
  upload of those formats can be analyzed (they are currently rejected safely).
- Activating a PE subtype candidate requires in-repo evaluation reproduction +
  activation regression tests.
- Pre-existing unrelated startup-log formatting defect in
  `malguard/api/server.py` was observed during tracing and left untouched.

## 11. Final decision

**`END_TO_END_READY`**

Upload works, detection works, capability resolution works, production
inference works where an active model exists (APK/PDF), inactive candidates
stay blocked (PE), fallbacks are honest, the risk result is coherent, history
and detail are usable and honest, the representative matrix passes, and the
one critical issue found was fixed within the sprint.