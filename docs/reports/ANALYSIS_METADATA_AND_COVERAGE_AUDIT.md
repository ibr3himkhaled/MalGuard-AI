# Analysis Metadata, Completion State & Evidence Coverage Audit

**Analysis:** `867618d7-7b5f-46de-a55b-2ae189a2ce86`
**File:** `system-optimization.bat`
**SHA-256:** `6e6c27fb068b41e3250b0c14b7d6dd46ea3faba486591717b84bcd14f445fd44`
**Scope:** language metadata, completion-state semantics, evidence-coverage denominators. Risk score, thresholds, model registry and PowerShell-only ML eligibility are out of scope.

This audit was performed against the persisted record, the stored evidence envelope, the API payload and the source that produced them. The controlled source was recovered at `C:\Users\Ibrahim\Downloads\system-optimization.bat` (10,786 bytes, SHA-256 matches the record). It was never executed.

---

## 1. Executive summary

Three independent representation defects produced one apparently contradictory report. None of them is a scoring defect.

| # | Symptom | Root cause | Verdict |
|---|---|---|---|
| 1 | Deobfuscation says `detected_language: powershell` while the script is Batch | The deobfuscation extension table omits `.bat/.cmd`; the fallback is a substring heuristic that returns `powershell` whenever the text contains the word `powershell` | **Metadata bug**, not embedded-language detection |
| 2 | `status: completed`, `structural_validation: validated/complete`, `extraction: partial`, `analysis_complete: false` | These are five different dimensions; the report exposes them without naming the dimension each one answers | **Intentional distinction, under-specified** |
| 3 | `evidence_coverage: full`, `engine_execution: full`, `3/3 configured`, but `6` engines exist and extraction is partial | `evidence_coverage` is an alias of engine-execution coverage only. The denominator is correct for that dimension; the label does not name its scope | **Label/scope bug**, denominator itself is correct |

The static score `35.3`, level `medium`, factors `Encoded Payload +15.0`, `Obfuscation Indicators +2.3`, `Dangerous Cmdlets +18.0`, and verdict `Inconclusive` are correct for this evidence and are preserved unchanged.

---

## 2. Stored state (ground truth)

From the persisted record and API payload:

```
status                         completed
structural_validation          status=validated, complete=true, downstream_eligible=true
extraction_provenance          status=partial
feature_diagnostics            model_input_status=partial, 4 policy-filled names
ml_governance.inference        inference_status=unsupported_language,
                               detected_language=batch, language_eligible=false
ml_error                       PowerShell AI inference skipped: unsupported_language
                               (detected language: batch)
deobfuscation.detected_language powershell
deobfuscation.status            detected
deobfuscation.decoded           true
deobfuscation.decoded_usable_text false
deobfuscation.decoded_size      24
deobfuscation.techniques_applied ["base64"]
deobfuscation.extracted_strings_count 0
risk_result.score              35.3
risk_result.level              medium
breakdown                      Encoded Payload +15.0
                               Obfuscation Indicators +2.3
                               Dangerous Cmdlets +18.0
verdict                        inconclusive
score_basis                    static analysis indicators only;
                               no model prediction was available
extended_risk.evidence_coverage full
extended_risk.coverage.engine_execution full
extended_risk.coverage.engines_completed 3
extended_risk.coverage.engines_total 6
extended_risk.coverage.engines_configured_total 3
extended_risk.coverage.engines_excluded
                               capa=unsupported_input,
                               attck=not_applicable,
                               misp=not_configured
extended_risk.coverage.static_extraction partial
extended_risk.coverage.structural_validation validated
extended_risk.coverage.model_input partial
extended_risk.analysis_complete false
```

Engine states: YARA `completed_no_findings`, IOC `completed_with_findings`, Deobfuscator `completed_with_findings`, CAPA `unsupported_input`, ATT&CK `not_applicable`, MISP `not_configured`.

---

## 3. Language discrepancy: exact origin

### 3.1 The primary classifier is correct

`malguard/analyzers/script/features.py::extract_script_features` calls `_detect_language` (`features.py:306-318`), which calls `malguard/ml/script_features.py::detect_script_type`. That classifier is content-first and extension-last (`script_features.py:386-480`). For this file it returns:

```
("batch", 0.307692, "batch wrapper constructs present; embedded PowerShell markers 7/20")
```

The persisted ML decision uses the same classification: `ml_governance.inference.detected_language == "batch"` and the ML trace event records `detected_language=batch, language_eligible=false`. The `unsupported_language` refusal is therefore correct and intentional.

The `_BATCH_WRAPPER_RE` safeguard (`script_features.py:377-383`) is what keeps a `.bat` wrapper from becoming PowerShell: batch shell constructs plus embedded PowerShell markers keep the container language Batch.

### 3.2 The deobfuscation classifier is wrong

`malguard/analyzers/deobfuscation/engine.py`:

* `_SCRIPT_LANG_BY_EXT` (`engine.py:78-87`) lists `.ps1/.psm1/.psd1/.js/.jse/.vbs/.vbe/.wsf` but **not** `.bat` or `.cmd`.
* `_deobfuscate_script_file` (`engine.py:108-136`) therefore receives `lang = None` for a `.bat` upload.
* It falls back to `_detect_script_language` (`engine.py:138-146`):

```python
if "powershell" in lower or "-encodedcommand" in lower or "invoke-expression" in lower:
    return "powershell"
```

The source contains six verified `powershell -Command ...` invocations (lines 87, 119, 160, 191, 220, 257). The substring test therefore fires. The value is not derived from the source language, from a decoded payload, or from an embedded-invocation detector. It is a heuristic that confuses **the presence of an embedded command** with **the container language**.

### 3.3 The Base64 observation is also heuristic

`malguard/analyzers/deobfuscation/powershell.py`:

* `_BASE64_RE = r"\b([A-Za-z0-9+/]{16,}={0,2})\b"` (`powershell.py:12`) matches ordinary identifiers of at least 16 Base64-alphabet characters.
* The source contains `setlocal enabledelayedexpansion` (line 6). `enabledelayedexpansion` (22 characters) matches at `offset:140`.
* `_decode_generic_b64` decodes those characters to 24 bytes that pass the 0.85 printable check (`powershell.py:104-128`).
* `_is_usable_script_text` (`engine.py:63-75`) then rejects the result (printable ratio < 0.6), so `decoded_usable_text=false`, `status` stays `detected`, and `extracted_strings_count=0`.

This is a **byte-level decode of a false candidate**, not successful script deobfuscation. The stored record is honest about the output being unusable, but the metadata does not distinguish "no PowerShell content language" from "a PowerShell decoder was run on Batch text".

### 3.4 What the deobfuscation result actually means today

* `detected_language` currently means "the language whose decoder table was selected", but it is populated from the script-language heuristic.
* It is not the primary language of the submitted file.
* It is not the language of the decoded bytes. The decoded bytes are unusable and were never language-classified.
* No field records the primary language, a verified embedded interpreter, or a decoded-content language.

### 3.5 Correct interpretation for this analysis

* **Primary script language:** Batch (content classifier, also the ML routing decision).
* **Embedded interpreter:** PowerShell is genuinely invoked six times by the Batch wrapper. This is a real embedded-invocation signal and must be represented separately.
* **Decoded content language:** **none**. The only decode is a false Base64 candidate producing unusable bytes. No language may be assigned to it.
* **Legacy limitation:** the existing record stored `deobfuscation.detected_language=powershell`. Immutable evidence must not be rewritten. Presentation must label that value as a legacy deobfuscation-heuristic value, not as the primary language.

---

## 4. Completion-state semantics: exact definitions

The current schema mixes five independent dimensions. They can coexist legitimately.

| Dimension | Producer | Current value | Exact meaning |
|---|---|---|---|
| Workflow status | executor / `AnalysisStatus` | `completed` | The applicable processing pipeline terminated and the final state persisted. It does not claim every optional stage produced complete evidence. |
| Structural validation | worker validator → `structural_validation` | `validated`, `complete=true` | The submitted input passed the format's structural checks and is downstream-eligible. Independent of how many features were extracted. |
| Static extraction | worker `_extraction_provenance` → `extraction_provenance.status` | `partial` | Some applicable feature groups were not measured (here the Batch scan branch leaves PowerShell-only names at policy defaults). A completed workflow can legitimately have partial extraction. |
| ML status | script inference service → `ml_governance.inference` | `unsupported_language` | The selected model does not support the content-detected language. This is a compatibility refusal, not an execution failure and not a static-analysis failure. |
| Engine execution coverage | `ExtendedRiskEngine._determine_coverage` | `full`, 3/3 | Every **applicable and configured** engine completed. Excluded engines are named separately and are neither successes nor failures. |
| Overall analysis completeness | `ExtendedRiskEngine._determine_coverage` | `analysis_complete=false` | Engine execution full **and** static extraction complete **and** structural validation validated. It does not mention ML, and ML withholding does not lower it. |

`analysis_complete=false` is therefore correct: extraction is partial. It is not evidence that the workflow failed.

The report's failure is that it prints these values beside one another without saying which question each answers. A reader reasonably infers that `completed` and `analysis_complete=false` contradict each other.

### 4.1 Additional observations

* `model_input` is a copy of `static_extraction` when the status is `complete/partial/failed` (`risk_engine.py:473-477`). It names how complete the model's input vector is, not whether ML ran.
* `evidence_collection` only says whether any evidence rows exist (`risk_engine.py:465-468`).
* `risk_scoring` says whether the baseline alone or baseline + evidence produced the combined score; it is not a completion dimension.

---

## 5. Evidence-coverage calculation

`ExtendedRiskEngine._determine_coverage` (`risk_engine.py:390-508`):

1. `engine_states` = every engine in the format's `applicable_engines(file_type)` inventory, defaulting missing engines to `not_run`, plus any extra recorded status (`risk_engine.py:425-434`).
2. Excluded statuses: `unsupported_input`, `not_applicable`, `not_configured`, `disabled` (`risk_engine.py:419-424`). These are neither successes nor failures.
3. **Denominator** `engines_configured_total` = count of states not in the excluded set (`risk_engine.py:435-446`). For this script: YARA, IOC, Deobfuscator → **3**.
4. **Numerator** `engines_completed` = count of `completed_with_findings` + `completed_no_findings` in that denominator (`risk_engine.py:447-451`). For this script: **3**.
5. `engine_execution` = `full` when ratio `>= 0.8`, `partial` when `>= 0.5`, `minimal` when `> 0`, else `none` (`risk_engine.py:452-463`).
6. `evidence_coverage` is assigned that single value (`risk_engine.py:268`, `ExtendedRiskAssessment.evidence_coverage` at `risk_engine.py:83-85`).

Therefore:

* The **denominator is correct** for engine execution: `3/3 applicable and configured`.
* `engines_total=6` is the full inventory, not the denominator.
* `evidence_coverage=full` is only true of **engine execution**. It says nothing about static extraction (`partial`), structural validation (`validated`, a separate dimension), or ML (`unsupported_language`).
* The `engine_execution` label uses an 80% threshold. A 4/5 run would also be labelled `full`; that is a second instance of the same "scope hidden in a label" problem.

There is no per-dimension percentage, no explicit ratio, no meaning string, and no overall evidence-completeness value. The frontend renders raw engine status strings (`AnalysisDetail.tsx:736-814`) and the dashboard prints `Language: deob.detected_language` (`analysis_detail.html:708`).

---

## 6. Layer-by-layer state mismatches

| Layer | What it shows | Mismatch |
|---|---|---|
| Persisted record | primary language only through `ml_governance.inference.detected_language`; deob `detected_language=powershell` | No persisted primary/embedded/decoded language fields; the only language field in deobfuscation is ambiguous |
| Decision trace | `ml_prediction` event has `detected_language=batch` and the refusal reason | Correct, but no language identity for deobfuscation/decoded content |
| Risk metadata | `evidence_coverage=full`, `analysis_complete=false` | `full` scope not named; overall evidence completeness absent |
| API response schema | `AnalysisResponse` has no primary-language, completion or coverage top-level fields | Consumers must infer language from `deobfuscation` or ML fields and completion from risk internals |
| Frontend identity panel | no language row | Primary language not displayed at all |
| Frontend coverage panel | raw engine strings, extraction status, analysis status | No denominator, no excluded breakdown, no overall evidence completeness |
| Dashboard detail | `Language: deob.detected_language` in the deobfuscation card | Presents `powershell` as the file language |
| PDF report | `Detected language: <deob.detected_language>` | Same mislabel |
| Consistency report | warnings for ML withheld and policy fills only | No check for language contradictions or coverage/completion contradictions |

---

## 7. Relevant source references

* Primary language classifier: `malguard/ml/script_features.py:386-480`; call site `malguard/analyzers/script/features.py:306-318`.
* Deobfuscation language selection: `malguard/analyzers/deobfuscation/engine.py:78-146`.
* Base64 false-positive: `malguard/analyzers/deobfuscation/powershell.py:12,22,104-128`; usability gate `engine.py:63-75`; status logic `engine.py:435-478`.
* Deobfuscation result shape: `malguard/analyzers/deobfuscation/models.py:94-162`.
* Worker deobfuscation: `malguard/execution/worker.py:373-399`; executor fallback: `malguard/execution/executor.py:1113-1164`.
* Result assembly: `malguard/execution/executor.py:1054-1101`.
* Coverage: `malguard/security_intelligence/risk_engine.py:390-540`; engine inventory `malguard/security_intelligence/models.py`; status map `malguard/security_intelligence/pipeline.py:387-428`.
* API builder: `malguard/api/presentation.py:181-295`; schema `malguard/api/schemas/__init__.py:123-280`.
* Persistence: `malguard/api/analysis_store.py:94-128`.
* UI: `frontend/src/components/analysis/IdentityPanel.tsx`, `frontend/src/pages/AnalysisDetail.tsx:736-814`, `malguard/dashboard/templates/analysis_detail.html:693-787`, `malguard/report/generator.py:673-759`.

---

## 8. What must not change

* PowerShell-only ML eligibility and the `unsupported_language` refusal for Batch.
* Model registry, thresholds, risk weights and the static score `35.3` / `medium` / `Inconclusive`.
* Existing stored evidence, including the legacy `deobfuscation.detected_language=powershell` value.
* Engine-exclusion semantics: unsupported / not-applicable / not-configured are reported separately, never as completed inspections and never as failed executions.

---

## 9. Required corrections

1. Content-first primary language in deobfuscation; add `.bat/.cmd` to the container map and stop using the substring heuristic as a language classifier.
2. Persist and present three distinct language facts: primary language, verified embedded interpreter invocations, decoded-content language (only for usable decoded text).
3. Do not assign a language to unusable decoded bytes; expose the decode as a byte-level observation only.
4. Keep legacy `deobfuscation.detected_language` untouched in storage; normalize only at presentation and label it as legacy.
5. Keep workflow status, structural validation, static extraction, ML status, engine execution coverage and overall evidence completeness as separate named dimensions.
6. Add explicit numerator/denominator/ratio/meaning to engine coverage; make `full` mean exactly all applicable configured engines completed.
7. Add overall evidence completeness with its basis; never derive it from workflow status alone.
8. Add schema validation for contradictory known states.
9. Update API, dashboard, PDF and frontend to render the named dimensions, not raw ambiguous labels.
10. Add controlled-fixture regression tests for all 27 required scenarios. No submitted script is executed.
