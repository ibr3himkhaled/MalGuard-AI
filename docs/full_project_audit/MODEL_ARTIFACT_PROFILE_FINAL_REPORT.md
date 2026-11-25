# Model Artifact Profile Final Report

**Date:** 2026-11-25  
**Command:** `cd D:\MalGuard; $env:MALGUARD_REQUIRE_DISPOSABLE_DB='1'; $env:MALGUARD_REQUIRE_DISPOSABLE_STORES='1'; $env:MALGUARD_ENV='development'; .venv\Scripts\python.exe -m pytest tests -q -ra -m requires_model_artifacts -p no:cacheprovider --durations=20 --junitxml C:\Users\Ibrahim\AppData\Local\Temp\opencode\profile_model_after_markers.xml`  
**Duration:** 431.47s (0:07:11)  
**Exit:** 0

## Result

| Metric | Count |
|---|---:|
| Passed | 528 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 281 |
| Deselected | 5008 |

## Assessment

- All collected model-artifact profile tests passed or skipped with explicit reasons.
- No failures/errors. No fake predictions substituted.
- Skips (281) were reasoned: artifact/model-specific inapplicable/missing, external/env missing samples/volumes, and other documented cases. No broad skip-to-green.
- Model paths/artifacts resolved in the configured local environment where present; tests requiring unavailable external samples/artifacts skipped explicitly.

## Caveats

- This profile run occurred after adding `requires_model_artifacts` markers to clean-checkout deployment-dependent tests. Those tests are correctly excluded from Core and should remain in this profile.
- GitHub Actions/Docker not verified.
