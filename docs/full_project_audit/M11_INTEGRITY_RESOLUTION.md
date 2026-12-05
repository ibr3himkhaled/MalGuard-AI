# M11 Integrity Resolution

**Date:** 2026-11-24  
**Scope:** the contradictory SHA-256 values reported by the audit for
`data/malguard.db` and `models/xgboost_v1.0.json`, plus the M11 checkpoint's
obligation not to copy artifacts.

---

## 1. The three values

### Database `data/malguard.db`

| Source | SHA-256 | Meaning |
|---|---|---|
| `scripts/m11_checkpoint.py` before this fix | `54ae7ae1558a8710e066dffb488fdf704722a859f80af1cf7ca83a746a0a00f2` | mirror never updated after M39 |
| `tests/integration/test_database_isolation.py` (`_DB`) | `cc0d34131f32cfe84cbabbfb5169fada53d9407cc40cbd34f3cf244e9f88930f` | M39 re-baseline (commit `9471472`) |
| actual disk file | `9356fac1f758ff98aa5c44f02c551304645f2800e6ceae469685b58acf5f289d` | operational state after M39 |

Independently recomputed with `Get-FileHash -Algorithm SHA256`; the test's own
`_sha256()` and the script's `_sha256()` use `hashlib.sha256`. There is no
hashing-implementation disagreement.

### XGBoost sidecar `models/xgboost_v1.0.json`

| Source | SHA-256 | Meaning |
|---|---|---|
| `scripts/m11_checkpoint.py` before this fix | `77ada6cbeb4d92f0dd4c21d572f990c38d819a95c3b53f68538a3a61f4780769` | mirror never updated after M40 |
| `tests/integration/test_database_isolation.py` (`_XGB_JSON`) | `e640fc070cbd6c1ca2021fbf93a4070e18b38a0c825f632e8895f889ee846023` | M40 re-baseline (commit `4524c67`) |
| actual disk file | `207d654c0add1bbc335c00f11d12c56a1a6fa81c7505efd43de56caf3f6323e2` | operational state after M40 |

The other three joblibs and the LightGBM/Random Forest sidecars still match the
baseline exactly:

```
a763c06f... models/xgboost_v1.0.joblib       (match)
71cea658... models/lightgbm_v1.0.joblib      (match)
9925e613... models/random_forest_v1.0.joblib (match)
590d3e8c... models/lightgbm_v1.0.json        (match)
280580e5... models/random_forest_v1.0.json   (match)
74dbd433... data/analyses.json               (file absent; production-state test skips)
```

`models/` and `data/` are gitignored (`/models/` and `/data/` in `.gitignore`), so
the disk values are deployment state, not Git content. `git show HEAD:models/...`
confirms the sidecar is not tracked.

---

## 2. Git provenance

- `9471472` — **M39: update database isolation baseline to current production
  database state** (2026-10-28). The commit message states the database was
  legitimately modified by normal application usage after the M13 remediation
  and changes `_DB` from `54ae7ae1...` to `cc0d3413...`. It also states the
  within-run isolation witness still detects no test mutations.
- `4524c67` — **M40: provenance recovery from rebaseline report; registry loads
  xgboost model** (2026-10-29). It updates the xgboost sidecar with recovered
  provenance and changes `_XGB_JSON` to `e640fc07...`. No model weights,
  features, thresholds, or enforcement policy changed.
- `scripts/m11_checkpoint.py` was not touched by either commit. Its own header
  claimed the values were "identical copies"; the identity test correctly caught
  that the copy had gone stale. This is the M11 contradiction: the mirror was
  stale, not the authority.

Post-M39/M40 application usage changed the database again (documented pattern in
the test's provenance block: migrations, first-run admin creation, real analysis
rows). Post-M40 work also re-saved the xgboost sidecar (current
`207d654c...`). Neither change is in Git and neither was made by this audit.

---

## 3. Authoritative artifact decision

**The test file is the authority; the script is the mirror.** Reasons:

1. `test_database_isolation.py` is the check that actually runs in CI and carries
   the documented re-baseline provenance for every change.
2. `scripts/m11_checkpoint.py` exists so an operator can take a checkpoint
   without pytest; its own docstring says the isolation test is the authority and
   `test_checkpoint_list_is_identical_to_the_isolation_baseline` enforces it.
3. The alternative — re-stamping the test to the current disk digest — would
   silently bless an unrecorded deployment mutation. The task explicitly forbids
   that. The current disk digest is not the release artifact until an owner
   records the mutation.

## 4. Changes made

1. `scripts/m11_checkpoint.py` `PROTECTED` now matches the test exactly:
   `data/malguard.db` → `cc0d3413...`, `models/xgboost_v1.0.json` → `e640fc07...`.
   The stale provenance comment was replaced with the M39/M40 history and an
   explicit statement that post-commit on-disk drift is operational state that
   the checkpoint reports and fails on.
2. `tests/integration/test_m11_checkpoint.py::test_checkpoint_never_copies_an_artifact`
   no longer asserts exit code `0` from the checkpoint. Exit `0` means baseline
   match and exit `1` means "checkpoint written, drift reported"; both are
   successful writes. The test's subject is the *contents* of the checkpoint
   (digests only, no copied artifacts), so it accepts `(0, 1)` and still fails on
   any tool error (`2` or an exception). This does not weaken integrity: the
   separate identity test and `test_every_protected_artifact_still_matches`
   remain the guards for digest correctness.
3. No protected artifact, model, threshold, feature contract, or verdict path was
   modified. No digest was changed to match the disk.

## 5. Verification

```
python -m pytest tests/integration/test_m11_checkpoint.py \
  tests/integration/test_database_isolation.py -q
```

- `test_checkpoint_list_is_identical_to_the_isolation_baseline` — **pass**.
- `test_checkpoint_never_copies_an_artifact` — **pass** (writes a digest-only
  checkpoint; reports the documented disk drift).
- The eight `test_every_protected_artifact_still_matches` parametrizations —
  **skip** in this checkout because `data/analyses.json` is absent
  (`requires_production_state`). This is the pre-existing, correct behaviour for
  a non-production checkout; it is not a pass.
- The M11 checkpoint run on this machine reports drift for
  `data/malguard.db` (`cc0d3413 → 9356fac1`) and
  `models/xgboost_v1.0.json` (`e640fc07 → 207d654c`) and exits `1`. That is the
  designed integrity signal, not a test failure.

## 6. Remaining owner decision

The M11 contradiction is resolved (script = test = documented M39/M40
baseline). The deployment's current bytes are **not** verified against any
authoritative release record, because two artifacts have drifted since the last
recorded re-baseline:

- database: baseline `cc0d3413...`, disk `9356fac1...`;
- xgboost sidecar: baseline `e640fc07...`, disk `207d654c...`.

The owner must choose one of:

1. **Treat M39/M40 as the release artifact** and restore/redeploy those exact
   bytes; or
2. **Declare the current deployment authoritative**, document the mutation
   window, and re-baseline the test (and mirror) in one reviewed change.

Until that decision, release readiness must describe production-state integrity
as **PARTIAL / BLOCKED on owner re-baseline**, not as verified.
