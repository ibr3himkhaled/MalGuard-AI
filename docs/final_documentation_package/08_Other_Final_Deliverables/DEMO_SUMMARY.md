# P5 Safe End-to-End Demonstration — Summary

- Run started: 2026-11-17T18:51:10.916748+00:00  |  finished: 2026-11-17T18:51:49.868960+00:00
- Command: `python -X utf8 experiments/final_release_demo/run_demo.py`
- Scenarios: 16  |  route matches: 16/16
- Pipeline: real FastAPI app → real upload validation/persistence → real worker/executor → real registry serving.
- All fixtures synthetic+inert or real benign files; nothing is ever executed.

| # | Scenario | Posted name | Detected type | PE subtype | Model (version) | ML outcome | Verdict | Route match |
|---|----------|-------------|---------------|------------|-----------------|------------|---------|-------------|
| 1 | win32_pe | demo_win32_native.exe | pe | win32 | win32_candidate (0.3.0) | predicted (p=0.6988164782524109) | malicious | ✓ |
| 2 | win64_pe | demo_win64_native.exe | pe | win64 | win64_candidate (0.3.0) | predicted (p=0.9871600866317749) | malicious | ✓ |
| 3 | dotnet_pe | demo_managed_dotnet.dll | pe | dotnet | dotnet_candidate (0.1.0) | predicted (p=6.211031810264741e-05) | benign | ✓ |
| 4 | legacy_doc | demo_legacy_word.doc | legacy_office | — | word_candidate (0.3.0) | predicted (p=0.07138822972774506) | benign | ✓ |
| 5 | docx_static_only | demo_ooxml_word.docx | ooxml | — | static-only / no model | withheld: PowerPoint OOXML model scores PresentationML packages only | inconclusive | ✓ |
| 6 | legacy_xls | demo_legacy_excel.xls | legacy_office | — | excel_candidate (0.3.0) | predicted (p=0.011718860527039045) | malicious | ✓ |
| 7 | xlsx_static_only | demo_ooxml_excel.xlsx | ooxml | — | static-only / no model | withheld: PowerPoint OOXML model scores PresentationML packages only | inconclusive | ✓ |
| 8 | legacy_ppt | demo_legacy_powerpoint.ppt | legacy_office | — | ppt_candidate (0.1.0) | predicted (p=0.006819442545245844) | benign | ✓ |
| 9 | pptx_ml | demo_ooxml_presentation.pptx | ooxml | — | pptx_candidate (0.6.0) | predicted (p=0.9923049998128217) | benign | ✓ |
| 10 | pptm_macro | demo_ooxml_macro_presentation.pptm | ooxml | — | pptx_candidate (0.6.0) | predicted (p=0.9961293473570265) | malicious | ✓ |
| 11 | elf | demo_elf_binary.elf | elf | — | elf_candidate (0.2.0) | predicted (p=0.48215755820274353) | benign | ✓ |
| 12 | apk | demo_android_app.apk | apk | — | apk_candidate_v0.3.0 (0.3.0) | predicted (p=0.02185546183574902) | benign | ✓ |
| 13 | script_genuine_ps1 | demo_powershell_genuine.ps1 | script | — | powershell_candidate_v0.1.0 (0.1.0) | predicted (p=0.015682745724916458) | benign | ✓ |
| 14 | script_js_as_ps1 | demo_javascript_saved_as_ps1.ps1 | script | — | static-only / no model | withheld: PowerShell AI inference skipped: unsupported_language (detected language: javasc | inconclusive | ✓ |
| 15 | script_bat_as_ps1 | demo_batch_saved_as_ps1.ps1 | script | — | static-only / no model | withheld: PowerShell AI inference skipped: ambiguous_language (detected language: batch) | inconclusive | ✓ |
| 16 | malformed_unsupported | demo_unsupported_input.pdf | — | — | — | refused HTTP 422 | — | ✓ |

## Reading the results honestly

- **static-only / withheld is not ML**: DOCX, XLSX, JS-as-.ps1 and Batch-as-.ps1 receive measured static evidence with the verdict remaining `inconclusive`.
- **Experimental models**: APK v0.3.0 and PowerShell v0.1.0 are served as experimental candidates with disclaimers; their independent real-world validation is incomplete.
- **No accuracy claim**: benign predictions on synthetic/benign fixtures say nothing about malware detection rates; see the documented validation reports for measured metrics.
- Full machine-readable detail: `demo_results.json`; per-fixture SHA-256 recorded under `fixtures/`.