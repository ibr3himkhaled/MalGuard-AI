# Analysis State Consistency Fix

**Analysis under audit:** `867618d7-7b5f-46de-a55b-2ae189a2ce86`
**File:** `system-optimization.bat`
**SHA-256:** `6e6c27fb068b41e3250b0c14b7d6dd46ea3faba486591717b84bcd14f445fd44`
**Companion audit:** `docs/reports/ANALYSIS_METADATA_AND_COVERAGE_AUDIT.md`

Scope: language metadata, completion-state semantics and evidence-coverage
semantics. PowerShell-only ML eligibility, model registry, thresholds and risk
weights were not touched. No submitted script is executed by any test or by the
verification fixture; deobfuscation is a bounded static decode.

---

## 1. Before / after state semantics

| Dimension | Before | After |
|---|---|---|
| Primary script language | Not exposed by the API; only `deobfuscation.detected_language = powershell` was visible next to ML routing `batch`, with no explanation | Top-level `language_metadata.primary_language = batch` (stored from the content classifier on new records; derived and marked `legacy_ml_routing_metadata` on historical records) |
| Embedded interpreter | Not recorded; presence of the word `powershell` was conflated with file language | `language_metadata.embedded_interpreters` — verified command-position invocations only. The audited file yields `["powershell"]` (six `powershell -Command` calls); comments, `echo`, strings and assigned text do not count |
| Decoded content language | Not recorded; the `powershell` decoder ran on `enabledelayedexpansion` and its 24 unusable bytes were implicitly attributed to PowerShell | `language_metadata.decoded_content_language` is assigned only for usable decoded text. Unusable bytes leave it `null` with reason `decoded_bytes_not_usable_text`; Base64 decoding is recorded as a byte-level observation, not successful script deobfuscation |
| Deobfuscation `detected_language` | Displayed as the file's language in dashboard/PDF | Semantic narrowed to the decoder-table selection; persisted historical value is left unchanged and labelled `deobfuscation_detected_language` with an explicit meaning string |
| Workflow status | `completed` shown beside `analysis_complete: false` without naming the dimensions | `completion.workflow_status = completed` with its own meaning string, kept independent from extraction/structure/ML/engines |
| Structural validation | `validated`, `complete: true` | `completion.structural_validation = validated`, independent of extraction completeness |
| Static extraction | `partial` | `completion.static_extraction = partial` + `static_extraction_reason` naming policy-filled/not-measured features when available |
| ML status | `unsupported_language`, error text | `completion.ml_status = unsupported_language`, `completion.ml_coverage = withheld_unsupported_language`, classified as a compatibility state, not an inference failure |
| Engine execution | `engine_execution: full` on `>= 0.8` ratio, aliased as `evidence_coverage: full` with scope unstated | `engine_execution = full` iff **all** applicable and configured engines completed (`completed == configured_total`, ratio `1.0`). Explicit `engine_execution_ratio`, `engines_completed`, `engines_configured_total`, `engines_total`, `engines_excluded` + counts, `engine_states`, and `engine_execution_meaning`. A 4-of-5 run is now `partial`, not `full` |
| Overall evidence completeness | Absent | `completion.overall_evidence_completeness` + `overall_evidence_completeness_basis`. `complete` requires full engine execution, complete extraction, validated structure **and** an executed model; withheld ML still yields `partial`, never `failed` or `complete` |
| `analysis_complete` | `false` (engine full + extraction complete + structural validated) | Unchanged definition, documented in `analysis_complete_meaning`; for the audited record still `false` because extraction is partial |
| Risk score / verdict | `35.3` / `medium` / `Inconclusive`, basis "static analysis indicators only; no model prediction was available" | Unchanged, including `Encoded Payload +15.0`, `Obfuscation Indicators +2.3`, `Dangerous Cmdlets +18.0` |

For the audited record, after the fix:

```
language.primary_language                batch (source: legacy_ml_routing_metadata)
language.embedded_interpreters           null (not recorded for this historical row)
language.deobfuscation_detected_language powershell (decoder-table selection, not file language)
language.decoded_content_language        null (decoded_bytes_not_usable_text)
completion.workflow_status               completed
completion.structural_validation         validated
completion.static_extraction             partial (policy-filled: dangerous_function_count, has_download, has_exec, has_iex)
completion.ml_status                     unsupported_language
completion.ml_coverage                   withheld_unsupported_language
completion.engine_execution              full (3/3 applicable and configured)
completion.engines_total                 6
completion.engines_excluded              unsupported_input: 1, not_applicable: 1, not_configured: 1
completion.overall_evidence_completeness partial
completion.analysis_complete             false
```

---

## 2. Modified fields and definitions

### New `malguard/common/analysis_state.py` (single vocabulary)

Shared by API presentation, dashboard and PDF report:

* `build_language_metadata(result)` — returns primary language (stored or derived
  from `ml_governance.inference.detected_language`), source tag, embedded
  interpreters, decoded-content language and reason, and the legacy
  deobfuscation field with its meaning string.
* `build_completion(result, ml_status)` — returns all completion dimensions,
  engine counts/ratio/excluded counts/meaning, overall completeness and basis.
* `ml_inference_status(result)` — moved from `api/presentation.py` so every
  renderer classifies structured ML status identically.
* `ml_coverage_state(status)` — maps ML status to `executed`,
  `withheld_unsupported_language`, `withheld`, `unavailable`, `not_run`,
  `unknown`.

### `malguard/analyzers/deobfuscation`

* `engine.py`: `.bat` and `.cmd` added to `_SCRIPT_LANG_BY_EXT`; extension-less
  files use the content-first `detect_script_type`, not the old substring
  heuristic. A separate decoder selection is computed: primary language decoder
  when one exists, otherwise the first verified embedded interpreter. Batch
  therefore still gets the PowerShell decoder for a verified embedded
  PowerShell invocation without becoming PowerShell.
* `models.py` (`DeobfuscationResult`): new fields with defaults:
  * `primary_language: str | None = None` (alias of `detected_language`; API
    output includes both)
  * `embedded_interpreters: list[str] | None = None` (`None` = not recorded,
    `[]` = scan ran and found none)
  * `decoder_language: str | None = None`
  * `decoded_content_language: str | None = None`
  * `decoded_content_language_reason: str = "no_decode"` (also
    `decoded_bytes_not_usable_text`, `usable_decoded_text`,
    `usable_decoded_text_language_unknown`)
  * `detected_language` now carries the primary content language.
* `malguard/analyzers/script/features.py`: `detect_embedded_interpreters(text,
  primary_language)`. Only command-position invocations on non-comment,
  non-`echo`, non-`set` lines in a Batch file are reported.

### `malguard/common/types.py`

`AnalysisResult.language_metadata: dict[str, Any] | None = None` (default
`None` for historical records; presentation derives without writing back).

### `malguard/security_intelligence`

* `risk_engine.py` `_determine_coverage` now accepts `ml_inference_status` and
  returns the added keys listed in §1. `full` requires
  `completed == configured_total` (ratio `1.0`); `configured_total == 0` yields
  `none`, ratio `0.0`. Excluded states are `unsupported_input`,
  `not_applicable`, `not_configured`, `disabled` — never counted as completed
  or failed. `ml_coverage`, `overall_evidence_completeness(_basis)`,
  `analysis_complete_meaning`, `engine_execution_ratio`,
  `engines_excluded_counts`, `engine_execution_meaning` are added.
  `evidence_coverage` remains an internal alias of engine execution only.
* `pipeline.py` / `execution/executor.py`: pass `ml_inference_status` to the
  risk engine and construct `language_metadata` from the static deobfuscation
  result and feature-classifier evidence.

### API schema (`malguard/api/schemas/__init__.py`)

New optional top-level `AnalysisResponse` models `LanguageMetadata` and
`CompletionSummary`, populated by `build_analysis_response`. Validators reject:

* `engine_execution == "full"` with `engines_completed != engines_configured_total`;
* `overall_evidence_completeness == "complete"` unless extraction is complete,
  structure validated, engine execution full and ML executed;
* a workflow that is `failed`/`queued`/`processing` with complete overall evidence;
* `primary_language` listed in its own `embedded_interpreters`;
* `decoded_content_language` without reason `usable_decoded_text`.

### Consistency checks (`malguard/evidence/consistency.py`)

Added violations:
`language_primary_mismatch` (`language_metadata.primary_language` vs
`ml_governance.inference.detected_language`),
`decoded_language_without_usable_text`, and
`coverage_completion_contradiction` (`engine_execution == "full"` with
`engines_completed != engines_configured_total`).

---

## 3. Persistence and serialization

* `malguard/api/analysis_store.py`: `language_metadata` added to
  `OBSERVABILITY_FIELDS`, so it is stored in the observability payload beside
  `deobfuscation`. No schema migration is needed (observability is a JSON
  payload).
* Historical records are **not** rewritten. `build_language_metadata` reads the
  legacy `deobfuscation` and `ml_governance` values to present a primary
  language, tagging its source as `legacy_ml_routing_metadata` and leaving
  `embedded_interpreters = null` ("not recorded"). The stored
  `deobfuscation.detected_language = powershell` stays untouched.
* New coverage keys are derived from existing counts when an older record lacks
  them (`engine_execution_ratio` from completed/configured, `engines_excluded`
  counts from the excluded map, `ml_coverage` from the ML status). Missing facts
  remain `unknown`, never `complete`.
* Decision trace is unchanged in shape; the executor already persisted
  `inference_status` and `detected_language` in the `ml_prediction` event, and
  the end-to-end test now asserts it.

Documented defaults for new fields:

| Field | Default | Meaning |
|---|---|---|
| `AnalysisResult.language_metadata` | `None` | Not recorded (legacy); presentation derives primary language only |
| `DeobfuscationResult.primary_language` | `None` (falls back to `detected_language`) | Primary content language |
| `embedded_interpreters` | `None` | Scan not recorded (`[]` = scan ran, none found) |
| `decoder_language` | `None` | No decoder table selected |
| `decoded_content_language` | `None` | No usable decoded text classified |
| `decoded_content_language_reason` | `"no_decode"` | No decode occurred |
| `language_metadata.primary_language_source` | `"not_recorded"` | No language fact available |
| `completion.*` new keys | Derived from stored counts; absent facts `"unknown"` | Never invented |

---

## 4. Frontend presentation changes

* `frontend/src/lib/types.ts`: `LanguageMetadata`, `CompletionSummary`, and
  optional `language_metadata` / `completion` on `AnalysisResult`.
* `IdentityPanel`: shows **Language** (primary language, marked "(derived from
  stored routing metadata)" for legacy rows), **Embedded interpreter** when
  recorded, **Decoded content** only when usable text was classified, and
  **Deobfuscation language** labelled "(decoder selection, not the file
  language)" only when it differs from the primary language. No language row is
  shown when the API supplied none.
* `AnalysisCoveragePanel`: in addition to the existing evidence rows, renders
  the named completion dimensions: workflow, named extraction with reason, ML
  coverage + status, engine execution as `full · 3 of 3 applicable and
  configured`, per-engine states (including
  `completed_with_findings`/`completed_no_findings`/`unsupported_input`/
  `not_applicable`/`not_configured`), excluded counts separately, overall
  evidence completeness, and analysis complete yes/no. The footnote states
  that excluded engines are never counted as failures. Existing panels remain
  unchanged for records without the new fields.
* `malguard/dashboard/templates/analysis_detail.html`: deobfuscation card now
  shows Primary language, Embedded interpreter, Decoded content language and
  labels `deob.detected_language` as "Deobfuscation language (decoder-table
  selection, not the file language)". Evidence & diagnostics adds a
  "Completion dimensions" list with numerator/denominator and excluded states.
* `malguard/report/generator.py`: new "Analysis Completion" PDF section built
  with the shared `build_completion`/`ml_inference_status`; deobfuscation
  section uses `build_language_metadata` and the same labelled wording.

---

## 5. Backward compatibility decisions

* No database migration; existing rows remain readable and unchanged.
* No existing field changed meaning silently: `detected_language` in
  deobfuscation is documented and presented as decoder selection; the old
  `evidence_coverage` value remains as an internal alias, while the API/UI use
  the new named dimensions.
* Legacy rows without language coverage show derived values with explicit
  provenance (`legacy_ml_routing_metadata`, `not_recorded`) instead of invented
  measurements.
* `SCRIPT_LANGUAGE_REFUSAL_STATUSES` remains importable from
  `malguard.api.presentation` (re-exported from the shared module).
* PowerShell-only ML capability and registry untouched; Batch refusal stays
  `unsupported_language`.

---

## 6. Regression tests and results

New file: `tests/unit/test_analysis_state_consistency.py` — 34 tests covering
scenarios 1–27 (language 1–7, completion 8–14, coverage 15–21, end-to-end
22–27, schema validators 24b–d, consistency 26a–d). Fixtures live in
`tests/fixtures/scripts/`:

* `system-optimization.bat` (exact byte copy of the audited file, SHA-256
  verified by test 22/23; never executed)
* `pure_batch.bat`
* `batch_with_powershell.bat`
* `pure_powershell.ps1`
* `batch_powershell_text_only.bat`
* `unknown_language.txt`

Frontend tests added in `frontend/src/pages/AnalysisDetail.partialEvidence.test.tsx`
for the completion dimensions, denominator/excluded rendering, and IdentityPanel
language separation.

Actual commands and results (run from repo root with
`C:\Users\Ibrahim\MalGuard\.venv\Scripts\python.exe`):

| Command | Result |
|---|---|
| `pytest tests/unit/test_analysis_state_consistency.py -q` | **34 passed** |
| `pytest tests/unit/test_deobfuscation tests/unit/test_security_intelligence tests/unit/test_execution tests/unit/test_api tests/unit/test_evidence tests/unit/test_analyzers tests/unit/test_report -q` | **1886 passed, 4 skipped, 1 failed** — the single failure is the pre-existing environment-dependent `test_bootstrap_reports_full_backend_derived_coverage` (`technically_available_routes 19 == 20`), reproduced before any edit; no local model artifact candidate is installed for the extra family |
| `pytest tests/unit/test_analysis_state_consistency.py tests/unit/test_report tests/unit/test_evidence tests/unit/test_api -q` (after the ML-status helper move) | **583 passed, 1 pre-existing failure** (same test) |
| `pytest tests/integration/test_result_detail_honesty.py tests/integration/test_frontend_analysis_detail.py tests/integration/test_frontend_ui_api.py tests/integration/test_honest_verdicts.py -q` | **38 passed** |
| `npm test -- --run` (frontend) | **82 passed** (14 files) |
| `npm run typecheck` | clean |
| `npm run lint` | clean |
| `python scripts/quality/check_python_ratchet.py --tool ruff --baseline docs/quality/ratchets/ruff_malguard.json --target malguard` | **new=0**, fixed=15 |
| `python scripts/quality/check_python_ratchet.py --tool mypy --baseline docs/quality/ratchets/mypy_malguard.json --target malguard` | new findings only in untouched `malguard/security/store.py` (`fcntl` constants absent on Windows); **no new findings in changed files** (0 in `analysis_state.py` after fix) |

Unresolved issue (pre-existing, out of scope):
`test_bootstrap_reports_full_backend_derived_coverage` fails in this local
environment because one local model artifact family is missing; unrelated to
this change. The Windows-only mypy `security/store.py` findings do not occur on
the Linux CI runner where `fcntl` exists.

No script under `tests/fixtures/scripts/` is executed by any test.

---

## 7. Example before / after analysis

Artifact: `docs/reports/ANALYSIS_STATE_FIX_FIXTURE.json` (controlled run of
`tests/fixtures/scripts/system-optimization.bat`, `executed: false`, static
feature extraction + static deobfuscation only, ML prediction replaced by the
service's real `unsupported_language` withholding path).

### 7.1 Audited stored record, presented after the fix

| Field | Before (persisted/API) | After (API/dashboard/PDF) |
|---|---|---|
| Primary language | absent; dashboard showed `Language: powershell` from deobfuscation | `batch` (source `legacy_ml_routing_metadata`) |
| Embedded interpreter | absent | `null` — not recorded for this historical row |
| Deobfuscation language | `powershell` presented as file language | `powershell` preserved, labelled decoder-table selection not file language |
| Deobfuscation status | `detected`, Base64, 24 bytes, `decoded_usable_text: false` | unchanged; decoded content language `null`, reason `decoded_bytes_not_usable_text` |
| Workflow completion | `completed` (unlabelled) | `completed` with meaning; independent dimension |
| Static extraction | `partial` | `partial` with reason: policy-filled `dangerous_function_count, has_download, has_exec, has_iex` |
| Structural validation | `validated`, complete | `validated` with meaning |
| ML withholding | `unsupported_language` in ml_governance + trace | `ml_status: unsupported_language`, `ml_coverage: withheld_unsupported_language` |
| Engine execution | `full`, 3/3 configured, 6 total, no ratio/scope string | `full`, 3/3 applicable and configured, ratio 1.0, excluded `unsupported_input: 1, not_applicable: 1, not_configured: 1` reported separately |
| Overall evidence completeness | absent | `partial` — basis: engine full (3/3); extraction partial; structure validated; ML withheld |
| `analysis_complete` | `false` | `false` with meaning (ML compatibility excluded from the flag) |
| Risk | 35.3 / medium / Inconclusive; Encoded Payload +15.0, Obfuscation Indicators +2.3, Dangerous Cmdlets +18.0; static-only basis | **unchanged** |

### 7.2 Controlled re-run of the Batch fixture (new-record path)

From `docs/reports/ANALYSIS_STATE_FIX_FIXTURE.json`:

```json
"language": {
  "primary_language": "batch",
  "primary_language_source": "script_content_classifier",
  "embedded_interpreters": ["powershell"],
  "deobfuscation_detected_language": "batch",
  "decoded": true,
  "decoded_usable_text": false,
  "decoded_size": 24,
  "decoded_content_language": null,
  "decoded_content_language_reason": "decoded_bytes_not_usable_text"
},
"completion": {
  "workflow_status": "completed",
  "structural_validation": "validated",
  "static_extraction": "partial",
  "static_extraction_reason": "feature groups not measured: dangerous_function_count, has_download, has_exec, has_iex",
  "ml_status": "unsupported_language",
  "ml_coverage": "withheld_unsupported_language",
  "engine_execution": "minimal",
  "engine_execution_ratio": 0.4,
  "engines_completed": 2,
  "engines_configured_total": 5,
  "engines_total": 6,
  "engines_excluded": {"not_configured": 1},
  "overall_evidence_completeness": "partial",
  "overall_evidence_completeness_basis": "engine execution minimal (2/5 applicable and configured); static extraction partial; structural validation validated; ML withheld_unsupported_language",
  "analysis_complete": false
},
"risk": {
  "score": 35.3,
  "level": "medium",
  "verdict": "inconclusive",
  "basis": "static analysis indicators only; no model prediction was available",
  "factors": {"Encoded Payload": 15.0, "Obfuscation Indicators": 2.3, "Dangerous Cmdlets": 18.0}
}
```

In this sandbox the controlled run's IoC/capa/ATT&CK enrichment dependencies
were unavailable (states `error` / `skipped_dependency_failed`), so the honest
new-record denominator is 2/5 completed and MISP is excluded as
`not_configured` — it is not shown as `full` or `100%`. The stored historical
record retains its own recorded engine results (3/3 applicable configured,
excluded as above); the fix does not rewrite them. Both are consistent with the
same definitions. The new-record path also shows the deobfuscation decoder
selection now being the primary language `batch` while the verified embedded
interpreter still selects the PowerShell decoder for the static decode.

---

## 8. Changed files

Backend:

* `malguard/common/analysis_state.py` (new)
* `malguard/analyzers/deobfuscation/engine.py`
* `malguard/analyzers/deobfuscation/models.py`
* `malguard/analyzers/script/features.py`
* `malguard/api/analysis_store.py`
* `malguard/api/presentation.py`
* `malguard/api/schemas/__init__.py`
* `malguard/common/types.py`
* `malguard/evidence/consistency.py`
* `malguard/execution/executor.py`
* `malguard/security_intelligence/pipeline.py`
* `malguard/security_intelligence/risk_engine.py`
* `malguard/dashboard/templates/analysis_detail.html`
* `malguard/report/generator.py`

Frontend:

* `frontend/src/lib/types.ts`
* `frontend/src/components/analysis/IdentityPanel.tsx`
* `frontend/src/pages/AnalysisDetail.tsx`
* `frontend/src/pages/AnalysisDetail.partialEvidence.test.tsx`

Tests and fixtures:

* `tests/unit/test_analysis_state_consistency.py` (new)
* `tests/fixtures/scripts/system-optimization.bat`
* `tests/fixtures/scripts/pure_batch.bat`
* `tests/fixtures/scripts/batch_with_powershell.bat`
* `tests/fixtures/scripts/pure_powershell.ps1`
* `tests/fixtures/scripts/batch_powershell_text_only.bat`
* `tests/fixtures/scripts/unknown_language.txt`

Reports and fixture attributes:

* `docs/reports/ANALYSIS_METADATA_AND_COVERAGE_AUDIT.md` (new)
* `docs/reports/ANALYSIS_STATE_CONSISTENCY_FIX.md` (this file)
* `docs/reports/ANALYSIS_STATE_FIX_FIXTURE.json` (new)
* `.gitattributes` — marks `tests/fixtures/scripts/*` as `-text` so the
  byte-exact Batch fixture keeps SHA-256
  `6e6c27fb068b41e3250b0c14b7d6dd46ea3faba486591717b84bcd14f445fd44` across
  checkouts and platforms

Not committed (pre-existing untracked, left untouched): `.planning/`,
`docs/reports/ROUTE_ALGORITHM_VERIFICATION_MANIFEST.json`,
`docs/superpowers/plans/2026-12-12-apk-central-route.md`.

---

## 9. Commit reference

Implementation commit: `febe3f7` —
`fix(analysis): separate language, completion and coverage semantics`.
A docs-only follow-up records this hash in the report itself.

Branch: `fix/script-ml-refusal-state` (working tree
`C:\Users\Ibrahim\MalGuard-apk-route`, based on `d859d55`).
