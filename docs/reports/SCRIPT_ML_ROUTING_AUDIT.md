# Script ML Routing Audit

Analysis record: `44240455-af94-4c45-903b-862412d6a710`
Upload: `system-optimization.bat` (10,786 bytes, SHA-256
`6e6c27fb068b41e3250b0c14b7d6dd46ea3faba486591717b84bcd14f445fd44`)

## Conclusion

The routing decision was correct. The Batch script was never sent to the
PowerShell-only model, no probability was fabricated, and the static findings
and risk score were preserved. The defect was in how that correct refusal was
carried and labelled:

1. the script service reported `unsupported_language` as a structured status;
2. the executor flattened it into `(None, prose, "withheld")`;
3. the API had no field for the status, so it exposed only `ml_error` prose;
4. the React panel treated any non-empty `ml_error` as `Inference error`.

An operator therefore saw an execution failure where the system had made a
deliberate compatibility decision. The decision trace (`kind: withheld`) was
the only surviving structured evidence.

A second defect was found in the same service: when a script could not be read
or its features could not be extracted, the result had
`status = "inference_error"` but left `inference_status` at its dataclass
default `"completed"`. Any structured consumer would have misreported a real
failure as a completed run.

## Evidence from the stored record

| Field | Stored value |
| --- | --- |
| File type / status | `script` / `completed` |
| System outcome | `inconclusive` |
| `ml_error` | `PowerShell AI inference skipped: unsupported_language (detected language: batch)` |
| `ml_governance` | `null` |
| `ml_selected_model` | `null` |
| ML trace event | `stage: ml_prediction`, `kind: withheld`, `summary: inference outcome: withheld`; details contain only `ml_error` |
| Risk | score `35.3`, level `medium`, basis `static analysis indicators only; no model prediction was available` |
| Risk factors | `Encoded Payload +15.0`, `Obfuscation Indicators +2.3`, `Dangerous Cmdlets +18.0` |

The record was written before `ml_governance.inference` existed, so
compatibility cannot come from rewriting the row. It has to come from the
persisted trace and the service's fixed-prefix message.

## Root cause

```
mobile/script_inference.ScriptInferenceService.analyze
    -> status="completed", inference_status="unsupported_language",
       detected_language="batch", language_eligible=False,
       prediction="Inconclusive", probability=None, no model load
execution/executor._predict_script
    -> returns (None, ml_error, "withheld")
       inference_status / detected_language / language_eligible dropped
api/presentation.build_analysis_response
    -> ml_prediction=None, ml_error=prose, no status field
frontend MlStatusPanel
    -> ml_error truthy => "Inference error"
```

Reproduction with a synthetic Batch upload confirmed the service never calls
`_ensure_loaded`, so the refusal is not a failed inference attempt. The only
information lost was the reason, between steps 2 and 3.

## Layer-by-layer findings

### 1. ML status

- **Correct:** the status is not a prediction, `probability` is `None`, and
  `prediction` is `Inconclusive`.
- **Wrong:** the UI maps it to `Inference error` (critical), because it has no
  structured state to distinguish refusal from failure.
- **Wrong:** a real service failure can carry
  `status="inference_error"` with `inference_status="completed"`.

### 2. Capability

- No capability record exists for `powershell_candidate` in the PE/APK
  registry; `model_capability` only resolves those registries. The panel
  correctly says `No model capability record is available for this model`.
- This is a gap in coverage metadata, not a reason to invent a record, and the
  refusal is not caused by it. The service's sidecar does declare
  `capability: "script_malware_classification"`, but that is a string, not a
  registered `ModelCapability`, and presenting it as one would overstate what
  was verified.

### 3. Feature diagnostics

Stored diagnostics: 23 observed names, 4 policy-filled
(`dangerous_function_count`, `has_download`, `has_exec`, `has_iex` from
`extractor_fallback`, value `0.0`), 0 unexpected, 0 missing-required, 3 type
mismatches (`dangerous_cmdlet_evidence`, `script_language`,
`script_language_evidence`), `model_input_status = "partial"`,
`contract_id = null`, `measured_count = null`, `expected_count = null`.

- These describe the *extraction* vector, not a model input: no model executed.
- The old panel labelled the row `Model input` and printed
  `partial: 23 observed names, 4 policy-filled, 0 unexpected, 0 missing`.
  That read as a model fed with partial input.
- The panel also omitted `type_mismatch_count`, although the record had three.
- `0 missing` was vacuous because no contract was recorded.

### 4. Risk

- The risk engine ran on static indicators and its score/factors are preserved.
- The basis text already says no model prediction was available.
- A language refusal must not alter the score, level, factors or verdict; it
  did not.

### 5. API

- `build_analysis_response` exposed `ml_prediction`,
  `ml_predicted_class`, `ml_prediction_status` and `ml_error`, but no field
  describing whether ML was refused, unavailable or never run.
- Consumers had to parse free text, which is not a contract.

### 6. Frontend

- `MlStatusPanel` used `ml_error` first and only recognised one abstention
  wording (`validated domain`).
- `Upload.tsx` showed `Inference error` for any `ml_error` at upload time.
- The generic note `ML classification is not currently validated for this
  format/subtype` was shown for script language refusals, contradicting the
  actual reason (language coverage, not file-format coverage).
- `ml_declined = not ml_result` conflates withheld with unavailable; labels
  must come from the structured state instead.

## What must not change

- No Batch/VBScript/Python/JavaScript model. `SCRIPT_AI_ELIGIBLE_LANGUAGES`
  stays `{"powershell"}`.
- No forced prediction, no fabricated probability, no capability record.
- Static findings, risk evidence, provenance and the stored record stay intact.
- Actual inference failures remain failures and must not be softened.

## Legacy compatibility

The stored row keeps `ml_governance = null` and its original trace. The API
derives `unsupported_language` from the service's fixed prefix
`PowerShell AI inference skipped: <status>` in the persisted trace/`ml_error`.
Only that fixed vocabulary is classified; arbitrary error prose is left
unclassified and the UI falls back to its legacy error label.
