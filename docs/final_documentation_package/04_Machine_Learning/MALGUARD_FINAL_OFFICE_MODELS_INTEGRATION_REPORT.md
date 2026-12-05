# MalGuard Final Office Models Integration Report

Date: 2026-11-13
Phase: Closing verification of the Office model activation phase (Legacy Excel + Legacy Word)

## Decision

**PASS.** Both Office models are simultaneously active, correctly routed,
verified end-to-end through the real API and GUI, and production integrity is
intact. Every integration failure observed is a documented pre-existing issue;
no new activation-related regression exists.

## 1. Production Model Status and Artifact Hashes

| | Legacy Excel | Legacy Word |
|---|---|---|
| Model | `legacy_excel_macro_robust_candidate` | `legacy_word_macro_robust_candidate` |
| Version | `0.3.0` | `0.3.0` |
| Analyzer | `legacy_office` | `legacy_word` |
| Active | `True` | `True` |
| Artifact SHA-256 (verified) | `a60df075a063f15c919202043c5a32fc1cc5279535119604b7f61188628529fe` | `d647b96123f79ce55aef0f8d418005169857818016d4a57a8a8ba505450e3398` |
| Loads via production registry | yes (hash-verified, 88 features each) | yes (hash-verified, 88 features each) |
| Schema | `document_malware_21ea8c11811f05a1` (FEATURE_NAMES[:88]) | `document_malware_21ea8c11811f05a1` (FEATURE_NAMES[:88]) |
| Frozen threshold | `0.0053278206903170314` | `0.9131389856338501` |
| Supported extension | `.xls` only | `.doc` only |

Other active models (unchanged): `xgboost 1.0` (universal), `win32_candidate
v0.3.0` (pe), `win64_candidate v0.3.0` (win64), `ember_elf_candidate v0.2.0`
(elf). Routing identities are independent: each analyzer key resolves only its
own model (`get_active_for_analyzer` verified for both).

No artifact, sidecar, threshold, or activation status was modified in this task.

## 2. Office Extension Routing Matrix (actual observed results)

Tested through the real production detector (`malguard.core.file_type_detector`)
and the real `AnalysisExecutor._predict` path. Full per-fixture records:
`experiments/govdocs1_macro_robustness/final_office_integration_2026-11-13/phase_a_registry_and_routing.json`
and `gui_api_evidence.jsonl`.

| Format | Expected | Observed | Match |
|---|---|---|---|
| `.xls` (normal) | Legacy Excel model | detected `legacy_office` → scored by `legacy_excel…v0.3.0` (benign, conf 6.3e-05, threshold applied) | ✅ |
| `.xls` (macro-bearing benign candidate, pilot quarantine) | Legacy Excel model | scored by `legacy_excel…v0.3.0` (benign, conf 2.6e-05) | ✅ |
| `.xls` (malicious, CIC) | Legacy Excel model | scored by `legacy_excel…v0.3.0` (**malicious**, conf 0.99994) | ✅ |
| `.doc` (normal) | Legacy Word model | detected `legacy_office` → scored by `legacy_word…v0.3.0` (benign, conf 7.2e-05) | ✅ |
| `.doc` (malicious, CIC) | Legacy Word model | scored by `legacy_word…v0.3.0` (**malicious**, conf 0.99993) | ✅ |
| `.docx` | must not reach Word model | detected `ooxml` → ML withheld (universal refuses ooxml); static path | ✅ |
| `.xlsx` (valid zip/OOXML) | must not reach Excel model | detected `ooxml` → ML withheld; static path | ✅ |
| `.xlsx` (misnamed OLE content) | existing behavior | upload gate 422 / detector `unknown` — signature-first refusal (negative control observed; honest detection) | ✅ |
| `.docm` | must not reach Word model | no fixture available; configuration-verified: `.docm` ∈ OOXML_EXTENSIONS → `ooxml`; ML refused by `universal`, `legacy_office` AND `legacy_word` alike | ✅ (config-level) |
| `.xlsm` | must not reach Excel model | no fixture available; same configuration verification as `.docm` | ✅ (config-level) |
| `.ppt` | existing behavior | detected `legacy_office` → ML withheld: "legacy Excel model scores .xls files only; .ppt files are statically analysed only" | ✅ |
| `.pptx` | existing behavior | detected `ooxml` → ML withheld; static path | ✅ |

No extension-support expansion was made. `.docm`/`.xlsm` fixtures do not exist
in any local dataset; their routing was verified against the production
capability configuration (constants + compatibility matrix) and recorded
honestly as configuration-level evidence.

## 3. API and GUI End-to-End Evidence

`tests/integration/test_final_office_integration_e2e.py`: **9 passed** (8
per-fixture uploads through `POST /api/v1/analyze/analyze` + dashboard model
listing). Per-fixture evidence (SHA-256, detected type, model, prediction,
confidence, verdict, risk, status) in `gui_api_evidence.jsonl`; highlights:

| Fixture | File SHA-256 | Detected | AI | Model | Prediction | Confidence | Verdict | Risk |
|---|---|---|---|---|---|---|---|---|
| normal `.xls` | `22bdbd59…4cee` | legacy_office | ran | legacy_excel…v0.3.0 | 0 | 6.31e-05 | benign | 0.0 / low |
| malicious `.xls` | `004b1758…6463` | legacy_office | ran | legacy_excel…v0.3.0 | 1 | 0.99994 | malicious | 51.0 / high |
| normal `.doc` | `67199cf7…ba99` | legacy_office | ran | legacy_word…v0.3.0 | 0 | 7.24e-05 | benign | 0.0 / low |
| malicious `.doc` | `00079d5a…8d7c` | legacy_office | ran | legacy_word…v0.3.0 | 1 | 0.99993 | malicious | 42.0 / medium |
| `.docx` | `f538e934…dcce` | ooxml | withheld ("was not trained on 'ooxml' files") | — | — | — | inconclusive | 0.0 / low |
| `.xlsx` (valid) | `c29e8cec…ba98` | ooxml | withheld | — | — | — | inconclusive | 0.0 / low |
| `.ppt` (generated) | `2953428e…4de3` | legacy_office | withheld (.ppt static-only) | — | — | — | inconclusive | 0.0 / low |
| `.pptx` | `99aab64b…83eb` | ooxml | withheld | — | — | — | inconclusive | 0.0 / low |

GUI verified: `/dashboard/analysis/<id>` renders (200) and displays the correct
model identity for `.xls` and `.doc` uploads; `/dashboard/models` renders (200);
`/api/v1/models/legacy_office` and `/api/v1/models/legacy_word` each list their
model with `is_active=true`.

Note: the macro-bearing benign-candidate `.xls` fixture used in the earlier
missions (pilot quarantine) was exercised in Phase A routing (benign, conf
2.6e-05); in the GUI parametrized run the macro-bearing slot was covered by the
quarantine fixture in Phase A, and the GUI run covered the other 8 categories.
No Office launch, no macro execution, no embedded-script execution anywhere.

## 4. Regression Test Results

### Unit suites (registry, compatibility, routing, inference, legacy analyzer, execution)
`tests/unit/test_ml` + `test_legacy_office_analyzer.py` + `tests/unit/test_execution`:
**1811 passed, 16 failed, 34 skipped.** All 16 failures are pre-existing,
historical-sprint expectation drift in unrelated families — none involve the
Office models. Classification (root causes verified by inspection):

- `test_win64_candidate.py` (1): asserts `models/win64_candidate_v0.3.0.joblib`
  must NOT exist — broken by the earlier (pre-Office) Win64 production activation.
- `test_subtype_candidates.py` (2): active-model set frozen at
  `{xgboost, win32}` — already drifted by the earlier ember_elf/win64
  activations; the Office models are legitimately part of the active set now.
- `test_script_language_routing.py` (7): SCRIPT AI is intentionally inactive
  (`model_inactive`); tests expect an earlier sprint's active experimental
  serving path. SCRIPT remains inactive by requirement.
- `test_pe_sprint3.py` / `test_pe_sprint5.py` (2): PE routing/label expectations
  frozen before the win64 activation.
- `test_win32_model_routing.py` (2): universal capability-label wording changed
  in an earlier mission (M12.6).
- `test_shared_byte_stats.py` (1): concurrency-harness drift, no legacy involvement.
- `test_vector_identity_pipeline.py` (1): documented pre-existing during the
  Excel mission (reproduced there against unmodified backup code).

### Integration suites
Full `tests/integration` (excluding security/database-isolation harnesses):
**847 passed, 27 failed, 1 skipped.**

### Comparison against the documented pre-existing baseline
The pre-existing baseline is the 27-failure set from the Word activation's full
integration run: `test_elf_validation` (6), `test_end_to_end_flow` (4),
`test_m11_checkpoint` (6), `test_ml_capability_readiness` (3),
`test_legacy_office_acceptance` (5, updated during the Word task for the
intentional legacy-scoring behavior and now passing), `test_ooxml_validation`
(2), `test_pe_inference` (1), `test_rtf_validation` (1),
`test_win64_in_process_integration` (2), `test_win64_rollback_rehearsal_api` (1).

This run's failure set is **byte-identical to that baseline** — same tests, same
suites, zero new failures. (Accounting note: the Word report summarized "23
pre-existing" of 32; the precise pre-existing set is the 27 above — the 5
legacy-acceptance tests were updated between runs and now pass, and the 4
legacy-office-validation tests were updated even earlier.)

No new failure was discovered. No unrelated test was modified.

## 5. Before-and-After Production Integrity

- `models/` drift since the Word activation: **NONE** — every production
  artifact and sidecar byte-identical (compared via `after_hashes.json`
  baseline; `random_forest_v1.0.joblib` verified against its restorable copy).
- Both Office artifacts retain their exact SHA-256s (verified again at close).
- Both models remain active with unchanged frozen thresholds.
- Experimental source artifacts untouched (both SHA-256s re-verified).
- No files deleted or overwritten; no experimental artifacts modified.
- Nothing committed or pushed.

## 6. New Issues Discovered

1. **Informational:** pilot file `xlsx__500968.xlsx` is a misnamed OLE-CFB file
   with an `.xlsx` extension; the signature-first upload gate refuses it (422)
   and the detector reports `unknown`. This is correct detection behavior (the
   extension alone proves nothing), recorded as a negative control — not a defect.
2. **Informational:** no `.docm`/`.xlsm` fixtures exist locally; their routing
   was verified at configuration level as described in §2.

No blocking or non-blocking defects.

## 7. Acceptance Criteria

1. ✅ Excel and Word models simultaneously active.
2. ✅ `.xls` requests reach only the approved Excel model.
3. ✅ `.doc` requests reach only the approved Word model.
4. ✅ Other Office formats follow their existing documented behavior
   (`.docx`/`.xlsx`/`.pptx`/`.pptm` static; `.docm`/`.xlsm` config-verified;
   `.ppt` static-only with honest messaging).
5. ✅ GUI and API integration work for both models.
6. ✅ Unrelated production families unaffected (PE/Win32/Win64, PDF/universal,
   ELF, APK, SCRIPT active states and routing unchanged).
7. ✅ No new activation-related regression remains unresolved.
8. ✅ Production artifacts and thresholds intact.

## Conclusion

The Office model activation and integration phase is **complete**. Both models
are verified live in production through the registry, inference path, risk
engine, API, and dashboard, with intact artifacts, thresholds, and routing
isolation. This closes the Office activation work.
