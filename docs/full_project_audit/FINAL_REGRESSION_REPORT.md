# Final Regression Report — MalGuard

**Date**: 2026-11-24
**Repository**: `D:\MalGuard`
**Branch / HEAD**: `main` @ `8d39877`
**Worktree**: heavily dirty by design — 506 porcelain entries (117 tracked modifications from
earlier uncommitted project work, the rest untracked). No commit, reset, clean, stash or
destructive command was run during this audit.
**Auditor scope**: final regression, integration and release-readiness audit after
Priorities 1–6 (ratchets, Dashboard QueryClient, API contract tests, Security
Intelligence error handling, accessibility, deployment checklist).

This report records what was executed and observed. It does not infer results from
documentation and does not claim any run that did not happen.

---

## 1. Baseline and method

| Phase | What was done | Authority |
|---|---|---|
| 2 — Baseline | Branch, HEAD, dirty footprint, Ruff/MyPy/frontend baselines | `git status`, ratchet runs |
| 3 — Implementation audit | Ratchets (including isolated temp-fixture checks), Dashboard cache, API contracts, SI error handling, a11y, deployment checklist | targeted pytest/vitest runs |
| 4 — Backend suite | Complete suite with disposable DB/store env vars | `backend_full2.log` |
| 5 — Frontend suite | Vitest, typecheck, lint, production build | `frontend_full.log`, exit codes |
| 6 — Integration workflows | Auth, file analysis, reporting, dashboard, SI | `security`, `workflows` runs |
| 7 — CI validation | YAML parse, job wiring, permissions, gate | static inspection only — Actions never ran |
| 8 — Diff review | Protected-behaviour and compatibility review of the audit footprint | `git diff HEAD` |
| 9 — Fix pass | Only regressions/critical defects with an established root cause | see §3 |

Environment: Windows 10/11, Python 3.12.0 in `.venv`, pytest 9.1.1, Node/Vitest 5.1.1.
`models/` and `data/` are gitignored machine state; `models/` holds locally provisioned
unified candidates (trained 2026-11-21) and no tracked files.

---

## 2. Backend result and failure classification

Full suite run #2 (authoritative local run):

> **59 failed, 5256 passed, 518 skipped, 1 xfailed, 6747 warnings in 2318.94s (0:38:38)**
> Exit 1.

A targeted re-run of all 59 failing node IDs produced **57 failed, 2 passed in 160.94s**.
A diagnostic run with `MALGUARD_MODEL_DIR` pointed at an empty temporary directory
produced **163 failed, 5135 passed, 518 skipped, 1 xfailed, 17 errors in 2063.09s**.
That diagnostic run is not a CI simulation: the suite's `requires_models` guard checks
`REPO_ROOT/models` (still present on this machine), so tests kept running without models.

Classification of the 59 (full register: `REGRESSION_REGISTER.md`):

| Class | Count | Basis |
|---|---:|---|
| Fixed by this audit (then re-verified) | 6 | 3 capability-context tests, 1 route-pill test, 2 SPA tests |
| Environment — external corpora absent (`E:`) | 9 | `FileNotFoundError` for Govdocs1 `.doc` and 8 MSI samples |
| Flaky | 2 | both Win64 API tests passed on the targeted re-run |
| Pre-existing committed defect (M11 digests) | 2 | both files identical to HEAD; literals contradict |
| Environment — machine model/selection state | 37 | assertions expect `*_candidate`; this machine records `*_unified_candidate`; verdict/threshold differences |
| Test-infra — suite-mutated selection state | 3 | presentation assertions depend on gitignored `route_selections.json` that the suite rewrites/deletes |
| **Total** | **59** | |

Evidence that the 37 model/selection failures are not caused by Priorities 1–6:

1. Every failing test file is byte-identical to HEAD (`git diff HEAD -- <file>` empty).
2. Priorities 1–6 changed only `.github/workflows/ci.yml` and `pyproject.toml` among
   tracked files (plus the untracked SI route/frontend/tests). No ML inference,
   routing, registry, analyzer, executor or presentation code was touched by that work.
3. The prior task's own report already states the active PDF model is
   `pdf_xgboost_unified_candidate`; the failing integration tests still assert
   `pdf_candidate`, so the mismatch predates this audit.
4. `models/` has zero tracked files; the selection state (`models/route_selections.json`)
   was regenerated during the runs (mtime 2026-11-24 22:16, after the full runs).
5. The empty-model-dir diagnostic flipped 104 additional tests to failure and added
   17 setup errors, all in `test_win64_in_process_integration.py` — proving dependence
   on provisioned model state rather than on audit code.

No failure is attributable to Priorities 1–6 or to this audit's changes. The two SI
authorization defects found during the audit were fixed and verified (§3).

---

## 3. Changes applied during this audit

| File | Change | Verification |
|---|---|---|
| `malguard/api/routes/security_intelligence.py` | `GET /explain/{id}` and `POST /stix/export` now call `authorize_analysis(...)`; `AuthorizationError` returns the same 404 body as a genuinely missing analysis (no existence leak) plus a warning log. Previously any authenticated user could read another user's analysis by ID. | SI unit suite **26 passed**; security integration + history **330 passed, 1 skipped** (exit 0) |
| `tests/unit/test_security_intelligence/test_api_surface.py` | Two cross-user denial regression tests (analyst vs admin-owned analysis; 404 + `analysis not found`) | same runs |
| `tests/unit/test_security_intelligence/test_integration.py` | Import order (Ruff I001) | `ruff check` clean |
| `tests/integration/test_frontend_presentation.py` | `CAPABILITY_KEYS` corrected from the stale 6-key set to the 11 keys declared in `frontend/src/lib/types.ts` and rendered by `Models.tsx`; route pill assertion now checks the rendered `selection_status` pill (`active`/`degraded`) instead of a `selected` pill the template never emits for a route row | 3 previously failing context tests pass; pill test passes; 19 passed / 3 failed remain (state-dependent, §4) |
| `tests/integration/test_frontend_ui_api.py` | SPA tests build an isolated `FastAPI()` app with `MALGUARD_FRONTEND_LEGACY` removed instead of depending on conftest's global legacy flag; the global flag stays for the Jinja template tests | 7 passed |
| `tests/integration/test_final_office_integration_e2e.py` | Module-level `pytest.skip(..., allow_module_level=True)` when the external Govdocs1 inventory / CIC index is absent, matching the repo's `REAL_SAMPLE_NOT_AVAILABLE` convention. Previously one absent `E:` file aborted collection of the entire suite (exit 2). | Full-suite runs completed; collection no longer interrupts |
| `.github/workflows/ci.yml` | Ratchet wiring retained; lint/types jobs install `requirements.lock.txt` so `python -m ruff`/mypy exist; BOM stripped; YAML re-parsed after every edit | §5 |
| Ratchet baseline findings | Two baseline Ruff findings resolved by code cleanup (ratchet reports `fixed=2`); no baseline widened, no suppression added | `ruff` ratchet `118 → 116`, `new=0` |

Nothing in this audit changed ML features, artifacts, thresholds, selection policy,
eligibility, enforcement, verdicts or risk weights; no authentication, CSRF, CSP,
upload, archive, worker or resource safeguard was weakened. The SI change tightens
authorization.

---

## 4. Remaining local failures (not fixed, by design)

- **37 deployment-state-dependent integration failures** — tests assert a model set
  (`pdf_candidate`, `docx_candidate`, `rar_candidate@0.2.0`, static-only verdicts) that
  does not match the locally provisioned unified candidates / recorded selections.
  Resolving this requires either provisioning the expected deployment or refreshing
  the tests against the actual recorded selection policy — a product-owner decision,
  not an audit edit.
- **3 presentation tests** — no `unavailable` route exists in the current recorded
  state, `other_algorithms` is empty, and the RAR assertion hardcodes
  `rar_candidate@0.2.0`. All three depend on `models/route_selections.json`, which the
  suite itself rewrites and `tests/unit/test_model_selection/test_persistence.py`
  deletes. Correct fix: pin a fixture state per test; do not weaken assertions.
- **2 M11 checkpoint tests** — `scripts/m11_checkpoint.py` and
  `tests/integration/test_database_isolation.py` carry contradictory committed
  digests (`54ae7ae1…` vs `cc0d3413…`; on-disk DB is `9356fac1…`). Both files are
  unmodified vs HEAD, so this is a committed defect. The isolation guard skips
  because `data/analyses.json` is absent. Needs an owner decision on the authoritative
  hash before either file is edited.
- **9 tests blocked by absent external corpora** and **2 flaky Win64 tests** — see
  `REGRESSION_REGISTER.md`.

---

## 5. CI validation

Static validation only:

- `.github/workflows/ci.yml` parses (UTF-8 BOM stripped).
- 8 jobs: `lint`, `types`, `frontend`, `frontend_react`, `alembic`, `test`, `image`,
  `gate`; `gate` requires the other seven; `permissions: contents: read`.
- Blocking ratchets: Ruff `malguard`, Ruff `config/main.py`, MyPy `malguard`.
  MyPy `config/main.py` is intentionally `continue-on-error`.
- **The test job still runs `python -m pytest tests/ -q --cov=...` unchanged**, with no
  model-dir override. On a clean checkout `models/` is absent; several model-dependent
  integration files (OOXML, legacy Office, MSI, PDF pipeline, ELF) have no
  `requires_models` guard. The empty-model-dir diagnostic run is direct evidence that
  such a checkout fails these tests. **The GitHub Actions run itself was never
  executed in this environment, and no claim is made that it passes.**

---

## 6. Protected-contract review

| Contract | Finding |
|---|---|
| Authentication / session / CSRF / CSP | Unchanged by this audit. Security integration: 330 passed, 1 skipped. Test updates only track the existing external-script CSP and bootstrap signup state. |
| Authorization | Strengthened (SI explain/STIX cross-user read closed). |
| Upload / archive / worker resource limits | Diff review of `executor.py`, `pool.py`, `worker.py`: memory supervision now refuses to run when `psutil` is unavailable instead of silently skipping; no limit removed or relaxed. |
| ML artifacts / thresholds / selection / verdicts / risk weights | Not touched. `models/`, `data/`, `malguard/ml/model_selection.py`, risk engine and thresholds unchanged by the audit. |
| Test integrity | No test deleted; no assertion weakened. The only assertion edits correct stale contracts (11-key capability set; status pill) and were re-verified. |

Compatibility: API contract tests **11 passed**; frontend Vitest **5 files / 20 tests
passed**; typecheck, ESLint and production build all exit 0.

---

## 7. Conclusion

- No regression attributable to Priorities 1–6 or to this audit was found.
- The audit found and fixed a real cross-user read defect in the Security Intelligence
  API and four test-infrastructure defects; all fixes were re-verified.
- The repository is **not** a verified-green build: 57 of the original 59 backend
  failures remain on this machine (classified, none attributable to the audit), three
  presentation assertions remain state-dependent, the M11 digest contradiction is
  unresolved, the informational `config/main.py` MyPy ratchet reports 103 new findings,
  and GitHub Actions has not been executed.
- The release decision and the required conditions are in
  `RELEASE_READINESS_ASSESSMENT.md`.

*Supporting detail: `FULL_TEST_EXECUTION_REPORT.md`, `REGRESSION_REGISTER.md`.*
