# Final Release Readiness

**Date:** 2026-11-25  
**Verdict:** **NO-GO (clean-checkout release not proven)**

## Why NO-GO

1. **Clean-checkout Core CI is red.** Clean mirror core-profile run: **181 failed, 4079 passed, 438 skipped, 210 deselected, 1 xfailed, 8427 warnings, 424 errors**. Observed dominant causes include CSRF fixture-login 403 setup errors (~410) and missing experiment APK artifact dependencies (14). Until triaged and fixed/gated with evidence, clean-checkout CI cannot be claimed green.
2. **Frontend packaging gap.** `frontend/` is untracked in Git while CI defines `frontend_react`; a clean GitHub checkout cannot satisfy that job. Frontend source/build must be committed or CI contract adjusted deliberately.
3. **M11 integrity owner decision pending.** Test/script baselines aligned to M39/M40 authority (`cc0d3413...`, `e640fc07...`), but on-disk `data/malguard.db` is `9356fac1...` and `models/xgboost_v1.0.json` is `207d654c...`. Do not re-stamp to disk. Owner must restore baselined bytes or record/rebaseline with provenance.
4. **External verification gaps.** GitHub Actions not verified (no `gh`); Docker build not verified (no `docker`).

## What is green

- Fixed working-tree default backend suite: **5305 passed, 531 skipped, 1 xfailed**.
- Model Artifact Verification: **111 passed, 94 skipped, 5712 deselected**.
- External Dataset Evaluation: **14 passed, 92 skipped, 5711 deselected**.
- Security subset: **318 passed, 25 skipped**.
- Frontend: typecheck/lint/test(20/5)/build pass.
- Ruff/mypy ratchets: `new=0` in scoped targets; mypy scope bug fixed without lowering baselines.
- Original 59 historical failures categorized; 6 FIXED, 3 INFRA deterministic, 2 FLAKY root-caused, 9 ENV portable with explicit config/diagnostics, 37 STATE assigned (1 hermetic, 36 model-dependent/Profile 2), 2 M11 partially resolved but blocked by on-disk drift owner decision.

## Required before GO

- Triage clean-mirror 181 failures + 424 errors to node-level causes; fix real clean-CI blockers; gate only true artifact/corpus/production-state dependencies with explicit markers and reasons.
- Decide and execute frontend packaging/CI contract (commit frontend source or revise workflow with owner-approved scope).
- Resolve M11 on-disk drift by owner-approved restore or provenance rebaseline.
- Run/verify GitHub Actions and Docker build in an environment with `gh` and `docker`.
- Re-run clean-checkout Core CI and provide exact green evidence.

## Residual risks (if proceeding anyway)

- CI may fail on fresh checkout despite fixed-tree green.
- Protected artifact integrity baseline is not clean on this machine.
- Frontend React job in CI is not reproducible from current Git-tracked content.
