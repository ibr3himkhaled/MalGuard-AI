# External Dataset Profile Final Report

**Date:** 2026-11-25  
**Command:** `cd D:\MalGuard; $env:MALGUARD_REQUIRE_DISPOSABLE_DB='1'; $env:MALGUARD_REQUIRE_DISPOSABLE_STORES='1'; $env:MALGUARD_ENV='development'; .venv\Scripts\python.exe -m pytest tests -q -ra -m requires_external_corpus -p no:cacheprovider --durations=20 --junitxml C:\Users\Ibrahim\AppData\Local\Temp\opencode\profile_corpus_after_markers.xml`  
**Duration:** 71.92s (0:01:11)  
**Exit:** 0

## Result

| Metric | Count |
|---|---:|
| Passed | 14 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 92 |
| Deselected | 5711 |

## Assessment

- No failures/errors. Missing external corpora produced explicit skip diagnostics (e.g. Govdocs1 E: volume absent, legacy office acceptance, MSI real-file acceptance, CIC Trap4Phish repro missing).
- No automatic downloads introduced. No dataset results fabricated.
- Existing evaluation protocol/label/sample-population behavior not modified.

## Caveats

- Many tests skip in this environment because external datasets/volumes are not mounted; this is expected and explicit.
