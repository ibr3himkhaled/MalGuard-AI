# Script ML State Fix

Follow-up to `SCRIPT_ML_ROUTING_AUDIT.md`. Scope: keep the PowerShell-only
route, stop losing the service's structured refusal state, and present one ML
state across the executor, persisted observability, API, dashboard and React UI.

## State model

| `ml_inference_status` | Meaning | UI label | Tone |
| --- | --- | --- | --- |
| `predicted` | A model produced a prediction | Scored | info |
| `unsupported_language` | Detected language is outside model coverage | Unsupported language | warning |
| `unknown_language` | No language could be identified | Unknown language | warning |
| `ambiguous_language` | Detection confidence too low | Ambiguous language | warning |
| `model_inactive` | Eligible input, selected model not active | Model inactive | warning |
| `withheld` | Deliberate abstention without a language reason | Withheld | warning |
| `inference_error` | Execution/load/read failure | Inference error | critical |
| `unavailable` | Route or identity unavailable | Inference unavailable | critical |
| `not_run` | Analysis never reached inference | Not run | neutral |
| `null` | Legacy record with no derivable state | Legacy fallback then `Not available` / `Inference error` | neutral / critical |

`withheld` and `inference_error` are different facts. A language refusal is
never an inference failure.

## Changes

### Service (`malguard/mobile/script_inference.py`, `src/mobile/script_inference.py`)

All five failure returns now set `inference_status = "inference_error"`:
unreadable file, feature-extraction failure, schema mismatch, load failure and
scoring failure. Previously those results kept the dataclass default
`"completed"` while `status` said `"inference_error"`.

The language gate itself is unchanged: `SCRIPT_AI_ELIGIBLE_LANGUAGES` remains
`{"powershell"}`, and no model is loaded before eligibility.

### Executor (`malguard/execution/executor.py`)

- `_predict_script(..., detail_out=None)` fills a caller-owned dict with
  `inference_status`, `detected_language`, `language_eligible` and a `reason`
  for route-level refusals (`no_selected_candidate`, `candidate_inactive`,
  `artifact_unavailable`, `service_error`, `identity_mismatch`).
- `_predict` and `_predict_impl` accept and forward `detail_out`; their return
  arity stays the existing 3-tuple.
- `_analyze` creates `ml_inference`, records the structural-validation refusal
  there, passes it to `_predict`, and merges it into both the trace event and
  `ml_governance["inference"]` (`_record_ml_outcome`, `_ml_governance`).
- The trace's prediction fields still override inference fields if a name ever
  collides; inference keys are merged first.
- Predicted script results now record `predicted` plus language details too,
  so the same field is populated on the success path.
- No route resolution, artifact selection or scoring logic changed.

### Persistence

`ml_governance` is already part of the observability payload
(`_OBSERVABILITY_FIELDS`), so the new `inference` block is persisted and
restored without a schema change or a migration. The stored record was not
rewritten.

### API (`malguard/api/presentation.py`, `malguard/api/schemas/__init__.py`)

New response field `ml_inference_status`, derived in this order:

1. `ml_result is not None` -> `predicted`
2. `ml_governance.inference.inference_status`
3. ML trace event `details.inference_status`
4. ML trace `kind`: `unavailable` -> `inference_error`; `not_run` -> `not_run`;
   `withheld` -> the fixed refusal token in its `ml_error`, else `withheld`
5. Fixed prefix `PowerShell AI inference skipped: <status>` in `ml_error`
   (legacy records only; only `unsupported_language`, `unknown_language`,
   `ambiguous_language`, `model_inactive` are accepted)

Arbitrary error prose returns `null`; the API never guesses a state from it.

### Dashboard (`malguard/dashboard/routes.py`)

The server-rendered detail page keeps showing the refusal sentence, but the
secondary note is now language-specific for
`SCRIPT_LANGUAGE_REFUSAL_STATUSES` instead of claiming the *format* is not
validated. Findings and risk text are unchanged.

### Frontend

- `frontend/src/lib/mlStatus.ts` (new): one pure mapper from
  `ml_inference_status` to label/tone/refusal. Legacy fallback still recognises
  `/validated domain/i` and otherwise labels a non-empty error as
  `Inference error`.
- `frontend/src/lib/types.ts`: `ml_inference_status?: string | null` on
  `AnalysisResult`.
- `frontend/src/components/analysis/MlStatusPanel.tsx`:
  - status comes from the structured field, not from `ml_error`;
  - language refusals get a PowerShell-coverage note instead of the generic
    "not validated for format" note;
  - `Feature diagnostics` replaces `Model input`; when no model executed it
    reads `not consumed by a model; extraction <status>`;
  - shows `type_mismatch_count` and its names;
  - prints `missing check not applicable (contract not recorded)` when
    `contract_id` is absent instead of a vacuous `0 missing`.
- `frontend/src/pages/Upload.tsx`: the automatic-decision panel uses the same
  mapper for its execution-status badge.

## Before / after examples

### Stored record `44240455-...` (legacy Batch refusal)

Before:

```json
{
  "ml_prediction": null,
  "ml_predicted_class": null,
  "ml_prediction_status": null,
  "model_name": null,
  "ml_error": "PowerShell AI inference skipped: unsupported_language (detected language: batch)",
  "risk_score": 35.3,
  "risk_level": "medium"
}
```

Frontend: badge `Inference error`, tone critical, raw error below it, note
`ML classification is not currently validated for this format/subtype.
Detected: SCRIPT.`, diagnostics row
`Model input: partial: 23 observed names, 4 policy-filled, 0 unexpected, 0 missing`.

After (no database change):

```json
{
  "ml_prediction": null,
  "ml_predicted_class": null,
  "ml_prediction_status": null,
  "model_name": null,
  "ml_inference_status": "unsupported_language",
  "ml_error": "PowerShell AI inference skipped: unsupported_language (detected language: batch)",
  "risk_score": 35.3,
  "risk_level": "medium"
}
```

Frontend: badge `Unsupported language`, tone warning, raw error below it,
note `The selected model is validated for PowerShell only; no model was run
for this script language. Static analysis and risk scoring are unaffected.`,
diagnostics row
`Feature diagnostics: not consumed by a model; extraction partial: 23 observed
names, 4 policy-filled, 0 unexpected, missing check not applicable (contract
not recorded), 3 type mismatches`.

Risk score, level, factors, verdict and findings are identical in both states.

### New Batch analysis (after the fix)

`ml_governance` gains:

```json
{
  "inference": {
    "inference_status": "unsupported_language",
    "detected_language": "batch",
    "language_eligible": false
  }
}
```

and the ML trace event details carry the same keys. The API returns
`ml_inference_status: "unsupported_language"` from governance, not from prose.

### PowerShell prediction

```json
{
  "ml_inference_status": "predicted",
  "model_name": "powershell_candidate",
  "model_version": "0.1.0",
  "ml_prediction_status": "advisory"
}
```

Trace/governance inference block:

```json
{
  "inference_status": "predicted",
  "detected_language": "powershell",
  "language_eligible": true
}
```

UI: `Scored`; enforcement stays report-only.

### Real inference failure

```json
{
  "ml_inference_status": "inference_error",
  "ml_error": "RuntimeError: worker unavailable"
}
```

UI: `Inference error`, critical. This is not softened into a refusal.

### Route-level refusals

| Condition | Executor outcome | Structured status |
| --- | --- | --- |
| No selected candidate | withheld | `withheld` + `no_selected_candidate` |
| Selected candidate inactive | withheld | `withheld` + `candidate_inactive` |
| Artifact missing | withheld | `withheld` + `artifact_unavailable` |
| Service raised | unavailable | `inference_error` + `service_error` |
| Loaded identity != selection | unavailable | `unavailable` + `identity_mismatch` |
| Structural validation refusal | withheld | `withheld` + `structural_validation` |

## Tests

New `tests/unit/test_ml/test_script_ml_state.py` (17 tests) covers:

- Batch refusal records `unsupported_language` and never calls `_ensure_loaded`
- unknown and ambiguous language
- unreadable-file `status` / `inference_status` agreement
- service exception -> `inference_error`, not `withheld`
- inactive candidate, no candidate, missing artifact -> `withheld`
- identity mismatch -> `unavailable`
- matching identity -> `predicted` detail
- API derivation from governance, trace, legacy fixed prefix, `not_run`,
  `unavailable`, generic prose and a real prediction

Updated:

- `tests/unit/test_api/test_api_contracts.py` now requires
  `ml_inference_status` in the Pydantic payload and the TS `AnalysisResult`.
- `tests/unit/test_api/test_analysis_store.py` round-trips a refused script's
  `ml_governance.inference` block through the database.
- `frontend/src/components/analysis/MlStatusPanel.test.tsx` now pins
  `Unsupported language`, `Withheld`, `Inference error`, the language-specific
  note, type mismatches, and "not consumed by a model" diagnostics.

Results:

- `pytest tests/unit/test_ml/test_script_ml_state.py` -> 17 passed
- `pytest tests/unit/test_api tests/unit/test_presentation_states.py
  tests/unit/test_ml/test_script_ml_state.py
  tests/unit/test_ml/test_script_language_routing.py
  tests/unit/test_ml/test_powershell_central_route.py` -> 295 passed, 4
  skipped, 1 failure unrelated to this change
  (`test_bootstrap_reports_full_backend_derived_coverage`: 19 vs 20
  technically available routes in this checkout).
- `pytest tests/unit/test_ml` -> 530 passed, 12 skipped, 5 failures from
  missing corpora/artifacts and one report-format assertion; none touch the
  changed paths.
- Frontend `npm test` -> 80 passed; `npm run typecheck` and `npm run lint`
  clean.

## Compatibility and limits

- No migration, no stored-record rewrite, no backfill. Legacy records are
  classified from their persisted trace/fixed-prefix message; a record with
  arbitrary prose remains `null` and the UI keeps its previous fallback.
- The PowerShell candidate still has no registered `ModelCapability`; the UI
  continues to say no capability record is available. Nothing was invented.
- `ml_inference_status` is advisory presentation state; it does not alter the
  verdict, risk score, enforcement or `ml_prediction`.
- Calling `_predict` / `_predict_script` without `detail_out` behaves exactly
  as before at the API level (same 3-tuple), so existing callers and tests are
  unaffected.

## Changed files

Backend:

- `malguard/execution/executor.py`
- `malguard/mobile/script_inference.py`
- `src/mobile/script_inference.py`
- `malguard/api/presentation.py`
- `malguard/api/schemas/__init__.py`
- `malguard/dashboard/routes.py`

Frontend:

- `frontend/src/lib/mlStatus.ts` (new)
- `frontend/src/lib/types.ts`
- `frontend/src/components/analysis/MlStatusPanel.tsx`
- `frontend/src/pages/Upload.tsx`

Tests:

- `tests/unit/test_ml/test_script_ml_state.py` (new)
- `tests/unit/test_api/test_api_contracts.py`
- `tests/unit/test_api/test_analysis_store.py`
- `frontend/src/components/analysis/MlStatusPanel.test.tsx`

Documentation:

- `docs/reports/SCRIPT_ML_ROUTING_AUDIT.md`
- `docs/reports/SCRIPT_ML_STATE_FIX.md`

No database migration, no model artifact change, no stored-record update.
