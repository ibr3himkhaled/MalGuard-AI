# Final Three-Profile Verification

**Date:** 2026-11-25

## Profile results

| Profile | Command (summary) | Result | Evidence |
|---|---|---:|---|
| Core CI (clean mirror) | `pytest tests -q -ra -m "not requires_model_artifacts and not requires_external_corpus" --cov=malguard --cov=config --cov-branch -p no:cacheprovider` | 4250 passed, 440 skipped, 630 deselected, 1 xfailed, 0 failed, 0 errors, 1643.44s, exit 0 | `clean_core_after_fix7.xml/log` |
| Model Artifact | `pytest tests -q -ra -m requires_model_artifacts -p no:cacheprovider` | 528 passed, 281 skipped, 0 failed, 0 errors, 431.47s, exit 0 | `profile_model_after_markers.xml/log` |
| External Corpus | `pytest tests -q -ra -m requires_external_corpus -p no:cacheprovider` | 14 passed, 92 skipped, 0 failed, 0 errors, 71.92s, exit 0 | `profile_corpus_after_markers.xml/log` |

## Frontend

- Staged/tracked: 68 files, all `A` in index; no `frontend/node_modules/dist/.env` tracked.
- Clean-mirror build: `npm ci` PASS, `npm run build` PASS.
- Repo frontend: `npm run typecheck` PASS, `npm run lint` PASS, `npm run test -- --run` PASS (5 files, 20 tests), `npm run build` PASS.

## Preserved invariants

- `test_file_type_validation::TestInferenceGate::test_active_universal_model_still_supports_apk_and_pdf` remains in Core CI (targeted: 1 passed).
- No ML feature/schema/model artifact/threshold/selection/enforcement behavior changed.
- M11 hashes/artifacts not modified; on-disk drift remains BLOCKED pending owner decision.

## Not verified / blocked

- GitHub Actions remote: NOT VERIFIED (no `gh`/credentials).
- Docker: NOT VERIFIED (docker not installed).
- M11 drift owner decision: BLOCKED.
