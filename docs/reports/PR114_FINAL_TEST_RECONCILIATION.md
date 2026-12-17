# PR #114 final test reconciliation

Branch: `fix/script-ml-refusal-state`. Review-time PR base: `main` at `2b445ae`.
Review-time status: PR #114 was open and unmerged.

Status update (verified from GitHub on 2026-12-17): PR #114 was merged into
`main` on 2026-12-17T02:13:45Z at merge commit
`65458ace2c81cfe07166449148e36a8134db16a1`. The test results below are the
review-time snapshot and are not presented as current CI results.

The numbers below separate three different things that were previously mixed:
the branch's own suites, the PR base's baseline behaviour, and local
environment gaps caused by untracked experiment artifacts.

## 1. Environment

| Item | Value |
|------|-------|
| Branch HEAD at CI run | `d91bde0` (implementation `43072dd`) |
| PR base | `2b445ae` |
| Primary checkout | `C:\Users\Ibrahim\MalGuard` (base `2b445ae`, artifacts present) |
| Worktree | `C:\Users\Ibrahim\MalGuard-apk-route` (branch, `models` symlink, partial `experiments`) |
| Python | `C:\Users\Ibrahim\MalGuard\.venv\Scripts\python.exe` |

The worktree carries the branch's new tests, and its `experiments/` directory is
missing untracked artifacts that exist in the primary checkout. That difference
drives most of the local failure counts; it is not a code difference.

## 2. GitHub Actions on `d91bde0` (pre-corrective head)

Both workflows completed successfully:

- CI run `49908338921` — **success**
- CodeQL run `49908338931` — **success**

Job results: Quality gate success, Combined coverage gate success, Core tests
(parallel shards) (0) (1) (2) (3) success, Frontend React
(typecheck/lint/build/test) success, Mypy (ratchet) success, Ruff (ratchet)
success, Alembic success, Container build success, dependency audit success,
Frontend and security success, Windows GUI launcher React build success.
Graphify / Graphify Formal Verification are `neutral` and not test gates.

Exact core-shard counts read from the run logs:

| Shard | Passed | Skipped | Deselected | Failed |
|-------|--------|---------|------------|--------|
| 0 | 1469 | 109 | 71 | 0 |
| 1 | 1353 | 144 | 178 | 0 |
| 2 | 1618 | 127 | 182 | 0 |
| 3 | 1318 | 83 | 258 | 0 |
| **Total** | **5758** | **463** | **689** | **0** |

The shards run `-m "not requires_model_artifacts and not requires_external_corpus"`,
so model/artifact and external-corpus tests are deliberately deselected by the CI
profile. This change did not skip, mark or modify any test to obtain this result.

After the corrective commit is pushed, the new head must be re-inspected; this
section records `d91bde0` only.

### Corrective head `4155e95`

The corrective commit was pushed and both workflows ran fresh:

- CI run `49931139627` — **success**
- CodeQL run `49931139690` — **success**

Every job succeeded (Quality gate, Combined coverage gate, all four core shards,
Frontend React, Mypy ratchet, Ruff ratchet, Alembic, Container build, dependency
audit, Frontend and security, Windows GUI launcher build). Shard counts:

| Shard | Passed | Skipped | Deselected | Failed |
|-------|--------|---------|------------|--------|
| 0 | 1448 | 79 | 95 | 0 |
| 1 | 1397 | 139 | 169 | 0 |
| 2 | 1609 | 140 | 150 | 0 |
| 3 | 1323 | 105 | 275 | 0 |
| **Total** | **5777** | **463** | **689** | **0** |

This run includes the new report-only, IOC-provenance and signer-label tests.

## 3. Local corrective suites (worktree)

| Suite | Result |
|-------|--------|
| `test_report_only_consistency.py`, `test_ioc_provenance.py`, `test_authenticode_report.py`, `test_authenticode_context.py`, `test_explanations.py`, `test_advisory_prediction_presentation.py`, `test_evidence/test_consistency.py` | **89 passed** |
| `tests/unit/test_security_intelligence` + `tests/unit/test_deobfuscation` | **193 passed** |
| Broad selection: `test_ml`, `test_api`, `test_report`, `test_evidence`, advisory | **53 failed, 2601 passed, 432 skipped** |
| Frontend (vitest) | **83 passed** (14 files) |
| Frontend `typecheck` / `lint` / `build` | clean / clean / built |
| Ruff on changed files | no new findings; only pre-existing E501/I001 in untouched lines |
| Mypy on changed modules (`--python-version 3.12`) | no new findings; only pre-existing errors on untouched lines |

The broad selection's 53 failures are exactly 52 `test_ml` failures plus the
known baseline `test_api` failure. `test_report`, `test_evidence` and the
advisory tests all passed.

## 4. `test_ml`: branch vs PR base

Both runs used `-q --tb=line` on `tests/unit/test_ml`.

| Tree | Passed | Failed | Skipped | Total collected |
|------|--------|--------|---------|-----------------|
| Branch (worktree) | 2044 | **52** | 432 | 2528 |
| Base `2b445ae` (primary checkout) | 2101 | **11** | 402 | 2514 |

The branch collects 14 more tests (the new report-only/Authenticode regression
cases). Comparing failure sets:

- **9 failures are shared** by branch and base.
- **43 failures are worktree-only.** Every one is caused by untracked experiment
  artifacts absent from the worktree: 40 raise `FileNotFoundError`, and 3 are
  assertions that check for those absent files. Spot checks confirm the files
  exist on base but not in the worktree:
  `experiments/win64_candidate_v0.3.0.joblib`,
  `experiments/pe_separation_2026-11-13/baseline/samples/win32.exe`,
  `experiments/msi_candidate/v0.2.0/training/metrics.json`,
  `experiments/model_naming_standardization/coverage_audit.json`,
  `experiments/exp-002-pe-dotnet-win64/cache`.
- **2 baseline failures pass on the branch:** `TestBaselineParity::test_win32_parity`
  and `test_powershell_central_route.py::test_matrix_and_manifest_prove_the_powershell_cell_executes`.
- No test that passes on base fails on the branch because of code.

### The previously unexplained ninth `test_ml` failure

Resolved: it is
`test_capability_routing.py::TestReportShowsRealCapability::test_the_report_includes_evaluation_coverage_with_evidence_classes`.
It fails **identically on base `2b445ae`** (`assert 'evidence C' in '… Evidence
class PDF accuracy C …'`, line 1465), so it is a pre-existing baseline failure,
not a branch regression. It was outside the original nine-file baseline sample,
which is why it looked unexplained.

### The 11 base `test_ml` failures

1. `test_capability_routing::test_the_report_includes_evaluation_coverage_with_evidence_classes`
2. `test_document_malware_dataset_expansion::test_dike_corpus_counts_unchanged`
3. `test_pe_dotnet_routing::test_native_win32_routes_to_win32_model`
4. `test_pe_universal_isolation::TestBaselineParity::test_win32_parity` (passes on branch)
5. `test_pe_universal_isolation::test_no_pe_route_reaches_a_universal_target_analyzer`
6. `test_pe_universal_isolation::test_universal_artifact_is_not_loaded_for_pe_scoring`
7. `test_powershell_central_route::test_matrix_and_manifest_prove_the_powershell_cell_executes` (passes on branch)
8. `test_routing_validation::test_a_parseable_win32_pseudope_reaches_the_active_win32_model`
9. `test_subtype_candidates[sidecar_path0-win64_candidate]`
10. `test_subtype_candidates[sidecar_path1-win32_candidate]`
11. `test_unified_matrix::test_technical_availability_counters_are_backend_derived`

## 5. `test_api` baseline

`tests/unit/test_api/test_automatic_workflow_e2e.py::test_bootstrap_reports_full_backend_derived_coverage`
fails on both trees: base asserts `18 == 20`, branch asserts `19 == 20`. Same
test, baseline counter drift, not caused by this change.

## 6. Verdict

- **CI on `d91bde0`: green** (0 failed, 5758 passed across four shards plus all
  quality, frontend, lint, type, build and security gates).
- **Branch vs base:** no code-caused new failures; the branch fixes two base
  failures and adds 14 passing tests.
- **Local red is environmental:** untracked experiment artifacts missing from
  the worktree, plus 9 shared baseline failures that also fail on the PR base.
- The corrective commit's own CI run must be checked after push; this document
  does not claim it as green before it exists.

## 7. Limitations

- The full broad suite was not rerun on base; only `test_ml` and the one API
  baseline test were reproduced there. Other directories passed on the branch.
- Artifact-dependent tests remain deselected in CI by the existing profile; this
  is unchanged by PR #114.
- The reference Intel installer and CAPA binary are still absent, so the stored
  reference record was restored and inspected, not re-executed end to end.
