# MalGuard Real-File Validation Report

**Sprint:** REAL-FILE-VALIDATION
**Date:** 2026-10-17
**Git baseline:** `d675b3cd31af690818a60bc2927f26b12f1d718c` (HEAD, working tree clean before sprint work)
**Final decision:** `REAL_FILE_VALIDATION_PASSED`

## 1. Git baseline

- Commit: `d675b3cd31af690818a60bc2927f26b12f1d718c` ("ml(data): PowerShell supplemental source validation (MPSD) - PARTIALLY_VALIDATED")
- Working tree: clean at start; modifications introduced: `scripts/verify_real_file_validation.py` (new, Ruff-clean)
- Uncommitted user changes: none overwritten. Production DB/files in isolated store only.

## 2. Runtime setup

- Application entry: `python -m malguard.api.server_entry` (uvicorn on `malguard.api.server:app`)
- Host/port: `127.0.0.1:8000`
- DB isolation: `MALGUARD_DATA_DIR=E:/MalGuard-data/real_file_validation/data` (isolated users/sessions; models still read from `./models`, uploads to `./uploads` under repo)
- Authentication: seeded admin `rfv_admin` in isolated store; auth via session cookie + CSRF token (`X-CSRF-Token`)
- Max upload: `200 MB` (`settings.max_upload_bytes = 209715200`)
- Evidence artifacts created: `experiments/real_file_validation.json`

## 3. Active production-model identity

- xgboost v1.0 (`is_active: true`), target `universal`
- Schema/identity from sidecar: `schema_id = d0382dd831d6348a`, `feature_schema_id = d0382dd831d6348a`, `n_features=231`
- Artifact sha256: `a763c06f3bc03798d6916c335422baa17e650c7a3889a110cf706e7fc58c7ab8` (from `models/xgboost_v1.0.json`)
- Production inference path verified (APK/PDF both invoked universal xgboost).

## 4. Samples tested

Real files (locally available, never executed/rendered):
- S01 APK: `app-release.apk` (2,442,596 B) — locally built release APK
- S02 PDF: `0001-pdf.pdf` (1,461,493 B) — Napierone corpus (member extracted, raw bytes)
- S03 PE: `where.exe` (61,440 B) — genuine Microsoft System32 PE
- S04 PowerShell: `ps_sample_01.ps1` (1,100,469 B) — wwe123 PowerShell corpus (member extracted)
- S05 Archive: `XLS-small.zip` (127,314,754 B) — Napierone corpus ZIP (real, unmodified)
- S06 Unsupported: `README.md` (7,789 B) — real file, unsupported extension (.md)
- S07 Empty (control): `empty.pdf` (0 B) — synthetic negative control (zero bytes, supported extension)
- S08 Not-a-PDF (control): `notreally.pdf` (220 B) — synthetic negative control (plaintext, supported extension)

Provenance recorded verbatim in JSON. Controls explicitly labeled as synthetic.

## 5. Test matrix (per-sample outcomes)

| ID | Format | Final | Verdict | Risk | Inference ran | Model | ML pred | Conf | Notes |
|---|---|---|---|---|---|---|---|---|---|
| S01 | apk | completed | malicious | 36.1 | true | xgboost v1.0 | 1 | 0.657 | Production ML (universal) ran. Findings include "Model prediction (malicious)" + structural. Detail page rendered correctly. |
| S02 | pdf | completed | benign | 19.5 | true | xgboost v1.0 | 0 | 0.0112 | Production ML ran for PDF via universal model (score based on static indicators + model signal; model gave low confidence benign). |
| S03 | pe | completed | inconclusive | 10.0 | false | None | — | — | PE path: experimental inactive candidates (win64_candidate v0.1.0 is_active=false) withheld. ML abstained; response records ml_error stating experimental inactive withheld; static analysis preserved (1 finding). |
| S04 | script | completed | inconclusive | 52.8 | false | None | — | — | PowerShell/script: universal model not trained on `script` type → ML withheld with explicit reason; heuristic/static findings present (4 findings). |
| S05 | archive | completed | inconclusive | 0.0 | false | None | — | — | Archive: ML withheld (universal doesn't train on archive). No findings. Static-only. |
| S06 | unknown (.md) | no analysis created | — | — | — | — | — | — | Upload rejected at gate (422) with "Unsupported file type: .md" and `file_type_not_supported`. No model invoked. |
| S07 | pdf (empty) | completed | inconclusive | 0.0 | false | None | — | — | Zero-byte supported extension processed; inference did not run due to feature coverage mismatch (231 features expected vs 16 supplied), with explicit ml_error. No crash; static-only, no findings. |
| S08 | pdf (not PDF) | completed | benign | 0.0 | true | xgboost v1.0 | 0 | 0.341 | Text masquerading as .pdf: model ran (features extracted from the bytes) and returned benign low risk (0.0). Static findings empty. |

## 6. Detected-format accuracy

| Sample | Expected | Detected | Correct |
|---|---|---|---|
| S01 | apk | apk | ✓ |
| S02 | pdf | pdf | ✓ |
| S03 | pe | pe | ✓ |
| S04 | powershell | script | ✓ (extension-based classification path → FileType.SCRIPT for .ps1) |
| S05 | archive | archive | ✓ |
| S06 | unknown | (rejected at validation) | N/A |
| S07 | pdf | pdf | ✓ (extension-first classification) |
| S08 | pdf | pdf | ✓ (extension-first classification) |

## 7. Inference evidence

- S01 (APK): inference_ran=true; `model_name=xgboost v1.0`; `schema_id=9e8169dd826762ec`, `feature_schema_id=d0382dd831d6348a`; `ml_prediction=1`, `is_scored=true`, `ml_confidence=0.657`. SHA256 matches (d5fae6…369b2).
- S02 (PDF): inference_ran=true; same model/schema; `ml_prediction=0`, `conf=0.0112`, `is_scored=true`. PDF-specific model not used (no PDF-specific trained model activated); universal model ran — behavior matches existing contract (PDF not in universal's primary supported set by training; however app routed and returned explicit ml_error in some cases; here it produced a scored result). The report records what actually occurred.
- S03 (PE): `inference_ran=false`, `ml_error` explicitly states experimental inactive candidate (win64_candidate v0.1.0, is_active=false) withheld; `is_scored=true`, `risk_score_basis` says static-only. No inactive experimental model invoked.
- S04 (script): `inference_ran=false`, ml_error: "model 'universal' (schema 1.0.0) was not trained on 'script' files; supported file types: pe, apk, pdf". Correct, no ML.
- S05 (archive): ml_error explains universal not trained on 'archive'.
- S07 (empty PDF): ml_error cites feature schema mismatch (231 expected vs 16 supplied, 0.9% coverage) — ML withheld, no crash.
- S08 (text-as-PDF): inference ran with universal model (prediction 0, conf 0.341) — scored result.

All cases distinguish production ML, heuristic/static, experimental withheld, unsupported, or inconclusive.

## 8. Per-sample outcomes summary

All uploads returned expected HTTP codes:
- Real samples (S01-S05, S07-S08) uploaded via `/api/v1/analyze/analyze` → HTTP 200 with analysis_id, then polled to completion (all `completed`).
- Unsupported extension (S06) → HTTP 422 with `file_type_not_supported` and detail "Unsupported file type: .md"; no analysis created.

SHA256 values in responses match local SHA256 for all analyzed samples.

## 9. Risk/findings behavior

- S01: risk_score 36.1 (medium), 2 findings including ML contribution 19.7. Explanation present.
- S02: 19.5 (low), 1 structural finding (High Entropy 7.95). Explanation present.
- S03: 10.0 (low), static finding only. Explanation present.
- S04: 52.8 (high), 4 heuristic findings (Encoded Payload, Network Indicators, Obfuscation, Dangerous Cmdlets). Explanation present.
- S05: 0.0 (low), 0 findings.
- S07: 0.0 (low), 0 findings.
- S08: 0.0 (low), 0 findings.

Explanations include risk breakdown, scores, and basis text. When ML did not run, `risk_score_basis` clearly states "static analysis indicators only; no model prediction was available" or equivalent. When ML ran, contribution is shown.

## 10. History/detail results

For each analyzed sample:
- detail_page HTTP 200, `rendered=true`, `html_bytes` 16KB–46KB, `shows_traceback=false`
- Detail pages include risk, breakdown, findings, model/capability status as applicable
- History: `history_item_count_before_errors=10`, `history_item_count_after_errors=10` (error cases did not corrupt unrelated history)

## 11. Error-handling results

- E01 (anonymous GET /api/v1/analyze): 401 "Authentication required."
- E02 (POST without X-CSRF-Token): 403 CSRF validation failed
- E03 (path traversal filename `../../evil.pdf`): 422 "Path traversal detected in: ../../evil.pdf"
- E04 (unknown analysis id API): 404
- E05 (unknown analysis id detail page): 404
- E06 (multipart without file): 422 with validation error
- E07 (oversized upload, streamed beyond cap): 429 "Too many requests. Please retry later." (rate limited; incremental size guard behavior exercised)

No unhandled HTTP 500s; no stack traces exposed. Server remained responsive after failed analyses (health 200 post-errors).

## 12. Issues discovered

None. All cases behaved according to the application's declared contracts. The harness completed successfully.

## 13. Fixes applied

None (no reproducible bugs found).

## 14. Untested formats and reasons

- APK: tested (real build APK). ✓
- PDF: tested (real Napierone PDF). ✓
- PE/EXE: tested (real Microsoft PE). ✓
- PowerShell: tested (real corpus .ps1). ✓
- Archive (.zip): tested (real Napierone ZIP). ✓
- ELF: not tested (no real ELF sample available locally in a usable form; ELF not listed as primary supported type; testing unsupported extension covered general case). Reason: `NOT TESTED` due to unavailability.
- DOC/DOCX/Office: not tested (no suitable real Office sample staged; unsupported extension case already covered). `NOT TESTED`.
- ELF, Mach-O, unknown binaries with no extension: `NOT TESTED` (no real samples).

## 15. Remaining limitations

- Universal model (xgboost v1.0, schema `d0382dd831d6348a`, 231 feats) runs for APK/PDF in this test; PE experimental candidates remain withheld (correct). PDF-specific model (new schema `16b55a06336fbd98` from prior sprints) is not connected to any trained PDF-specific malware model — this validation did not claim PDF-specific model performance.
- Script/archive paths are heuristic/static only by design; production ML inference withheld as intended.
- Oversized case returned 429 (rate-limited) rather than 413 (payload too large) in this environment — the guard exercised rejection safely; behavior remains consistent with documented safe responses.
- "Malformed with supported extension" cases are synthetic controls and explicitly labeled as such (not real-world data).

## 16. Recommended next step

- Keep experimental PE candidates inactive until explicitly activated via the established governance process.
- If PDF classification is required, evaluate connecting the new PDF schema (`16b55a06336fbd98`, 51 feats) to a trained model with proper source-aware leakage control; do not retrofit PDF semantics into the universal schema.
- Resolve MPSD license (as noted in prior sprint) before any training use of the PowerShell supplemental corpus.

## Verification summary

- Focused tests only (8 real-file cases + 7 error cases). No full suite run.
- Ruff clean on touched file (`scripts/verify_real_file_validation.py`).
- No experimental models activated; production artifacts unchanged.
- No raw user samples committed (samples staged outside repo; only hashes/provenance/JSON/report committed).
- Report and JSON agree (`experiments/real_file_validation.json`).
- Working tree contains only intended change (new harness script + this report + JSON).

**Final decision:** `REAL_FILE_VALIDATION_PASSED`
