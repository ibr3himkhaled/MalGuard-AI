# Full Test Execution Report — MalGuard

**Date**: 2026-11-24
**Repository**: `D:\MalGuard` (`main` @ `8d39877`)
**Interpreter**: `.venv\Scripts\python.exe` (Python 3.12.0, pytest 9.1.1)
**Frontend**: Node + Vitest 5.1.1
**Isolation**: every backend run below used `MALGUARD_REQUIRE_DISPOSABLE_DB=1`,
`MALGUARD_REQUIRE_DISPOSABLE_STORES=1`, `MALGUARD_ENV=development`; the suite's
per-test fixture redirected the database and upload directory to `tmp_path`.
The production database was hashed before/after every test by the autouse witness.

Every result in this file is copied from the run output. No partial run is presented
as a complete suite. The GitHub Actions workflow was **not** executed.

---

## 1. Collection

| Step | Result |
|---|---|
| First full-suite attempt | **exit 2** — `ERROR collecting tests/integration/test_final_office_integration_e2e.py`: `FileNotFoundError` for `E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB\manifests\file_inventory.csv`. Collection was interrupted; no tests ran. |
| After adding the module-level `REAL_SAMPLE_NOT_AVAILABLE` skip | `5833 tests collected` with no interrupting error; the full runs below proceeded. |
| Test count | Run #2 reports 5834 outcomes (5256 passed + 59 failed + 518 skipped + 1 xfailed); collection reported 5833 tests before the run. Recorded as observed; the one-outcome difference is not explained by this audit. |

---

## 2. Backend

### 2.1 Full suite — authoritative run (`backend_full2.log`)

- Command: full `tests/` suite from the repo root with the isolation env above.
- Result: **59 failed, 5256 passed, 518 skipped, 1 xfailed, 6747 warnings**
  in **2318.94s (0:38:38)**; exit 1.
- Failures: all 59 are integration tests; the complete list is in
  `REGRESSION_REGISTER.md` §Appendix. None is in `tests/unit/`.
- Noise (non-blocking): Starlette/httpx deprecation warning, Alembic,
  SHAP, and `PytestCollectionWarning` for `TestSetContaminationError`/`TestPurpose`
  in `malguard/ml/training/selection.py`.

### 2.2 Targeted re-run of the 59 (`failed_rerun.log`)

- Command: the same 59 node IDs, `--tb=line`.
- Result: **57 failed, 2 passed in 160.94s**; exit 1.
- The two that passed are the two Win64 API tests:
  `test_win64_upload_reaches_active_production_model` and
  `test_win64_rollback_rehearsal_through_real_api_process` → classified **flaky**.
- All 57 one-line reasons were captured and used for classification (candidate-ID
  mismatches, verdict/threshold mismatches, missing `E:` corpora, M11 literals).

### 2.3 Clean-model-directory diagnostic (`backend_cleanenv.log`)

- Command: full suite with `MALGUARD_MODEL_DIR` set to a fresh empty temporary
  directory.
- Result: **163 failed, 5135 passed, 518 skipped, 1 xfailed, 17 errors
  in 2063.09s (0:34:23)**; exit 1.
- 17 errors: all in `tests/integration/test_win64_in_process_integration.py`
  (fixture setup without model artifacts).
- Purpose and limitation: this run isolates dependence on the machine-local
  `models/` tree. It is **not** a CI simulation — `requires_models` checks
  `REPO_ROOT/models` (still present), so tests ran instead of skipping. The run
  demonstrates that 104 additional tests and 17 setups depend on provisioned
  model state; it does not represent CI behaviour.

### 2.4 Security integration + rendering (`authz_verify`)

- Command: `pytest tests/integration/security/ tests/integration/test_history_rendering.py -q --tb=short`.
- Result: **330 passed, 1 skipped in 148.58s (0:02:28)**; exit 0.
- Covers authentication, authorization policy coverage, CSRF, admin-only model
  lifecycle routes, and the new SI cross-user denial behaviour.

### 2.5 Integration workflow batch (`workflows.log`)

- Command: `pytest tests/integration/test_analysis_workflow.py
  test_analysis_status.py test_upload_progress.py test_m6_report.py
  test_frontend_reports_about.py test_dashboard_rendering.py
  test_frontend_analysis_detail.py test_frontend_dashboard.py
  test_result_detail_honesty.py test_supported_types_contract.py
  test_honest_verdicts.py -q --tb=line`.
- Result: **146 passed in 56.38s**; exit 0.
- Covers upload → analysis → status/progress → detail → reports → dashboard,
  supported-type contract, and verdict honesty.

### 2.6 Security Intelligence unit suite

- `pytest tests/unit/test_security_intelligence/ -q --tb=line`:
  **26 passed in 9.51s** (confirmed twice after the authz and import-order edits).
- New tests: `test_explain_is_not_readable_by_another_user`,
  `test_stix_export_is_not_readable_by_another_user` — both assert 404 and the
  same `analysis not found` shape as a genuinely missing analysis.

### 2.7 API contract tests

- `pytest tests/unit/test_api/test_api_contracts.py -q --tb=line`:
  **11 passed in 19.16s**.

### 2.8 Frontend presentation and SPA

- Combined file run: **4 failed, 25 passed** before the two test corrections.
- After correcting `CAPABILITY_KEYS` and the route-pill assertion:
  `test_frontend_presentation.py` → **3 failed, 19 passed in 6.63s**;
  `test_frontend_ui_api.py` → **7 passed** (included in the 25 above).
- Remaining three presentation failures are state-dependent (no `unavailable`
  route, empty `other_algorithms`, hardcoded `rar_candidate@0.2.0`); see
  `REGRESSION_REGISTER.md` R-14.

---

## 3. Frontend

| Command | Result |
|---|---|
| `npm run test` (Vitest) | **5 files passed, 20 tests passed**, 86.02s; exit 0 (`frontend_full.log`) |
| `npm run typecheck` (`tsc -b`) | exit 0 |
| `npm run lint` (`eslint .`) | exit 0 |
| `npm run build` | exit 0 (large-chunk warning only) |

Known noise: jsdom `HTMLCanvasElement.getContext()` warning (optional
`@napi-rs/canvas` package not installed); Rolldown/Tailwind bundle-timing notes.

---

## 4. Quality gates (executed locally, 2026-11-24)

| Gate | Command (abbrev.) | Baseline | Current | New | Blocking in CI | Result |
|---|---|---|---:|---:|---:|---|---|
| Ruff `malguard` | `check_python_ratchet.py --tool ruff --baseline docs/quality/ratchets/ruff_malguard.json --target malguard` | 118 | 116 | 0 | yes | **PASS** (2 fixed) |
| Ruff `config main.py` | `... ruff ... ruff_config_main.json --target config --target main.py` | 1 | 1 | 0 | yes | **PASS** |
| MyPy `malguard` | `... mypy ... mypy_malguard.json --target malguard` | 227 | 227 | 0 | yes | **PASS** |
| MyPy `config main.py` | `... mypy ... mypy_config_main.json --target config --target main.py` | 106 | 209 | 103 | no (`continue-on-error`) | informational **FAIL** (debt) |

Ratchet behavioural checks (isolated temp fixtures, T1–T7): baseline match passes,
a new finding fails, a fixed finding is reported, line-number-only shifts are not
counted as new, missing/malformed baselines fail loudly, and `--write-baseline`
produces the expected JSON. All passed. **Documented limitation:** findings are
keyed by file + message (line numbers normalised), so re-introducing the identical
finding in the same file and message is not detected as new.

Ruff on the audit-touched test files: `All checks passed!`

---

## 5. CI workflow static validation

- `.github/workflows/ci.yml` parses as YAML after removing the UTF-8 BOM.
- Jobs: `lint`, `types`, `frontend`, `frontend_react`, `alembic`, `test`, `image`, `gate`.
- `gate` needs all seven other jobs; workflow `permissions: contents: read`.
- The lint/types jobs install `requirements.lock.txt` so `python -m ruff`/mypy exist;
  the MyPy `config main.py` step and the full debt reports are `continue-on-error`.
- The test job runs `python -m pytest tests/ -q --cov=malguard --cov=config --cov-branch`
  unchanged, with no model-directory provisioning.
- **GitHub Actions itself was not executed. No claim is made that it passes.**
  See `RELEASE_READINESS_ASSESSMENT.md` for the clean-checkout risk.

---

## 6. Not executed / not verifiable in this environment

- GitHub Actions (`ci.yml`) — static validation only.
- Docker image build (CI `image` job).
- Dataset-backed suites that need absent `E:` corpora (they skip or fail with
  `REAL_SAMPLE_NOT_AVAILABLE` / `FileNotFoundError` as recorded).
- MISP / capa / YARA external services (not configured).
- 10 GB corpus checkpoint digest (`--fast` used where exercised).

---

## 7. Result statement

- Backend full suite: **not green** (59 failed / 5256 passed; 57 still fail on
  re-run after fixes, all classified as environment, flaky, pre-existing or
  test-infra — none attributable to the audit changes).
- Frontend suite, typecheck, lint, build: **green**.
- Blocking ratchets: **3 of 3 green** (Ruff `malguard`, Ruff `config/main`,
  MyPy `malguard`); the informational MyPy `config/main` ratchet is not green and
  is allowed to fail by workflow design.
- Security integration and the integration workflow batch: **green**.
- CI on GitHub: **not verified**.
