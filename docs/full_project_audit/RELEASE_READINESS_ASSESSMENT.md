# Release Readiness Assessment — MalGuard

**Date**: 2026-11-24
**Repository**: `main` @ `8d39877` (worktree dirty with earlier uncommitted project work)
**Scope**: post-Priority-1–6 final regression, integration and release-readiness audit.

---

## 1. Verdict

> **NOT RELEASE-READY as a verified-green build.**
>
> The audit's own changes are release-ready and verified. The repository as a whole
> cannot be signed off because (a) GitHub Actions has not been executed, (b) the CI
> test job is at material risk of failing on a clean checkout, (c) the M11 protected
> digest contradiction is unresolved, and (d) 57 backend integration tests still fail
> on this machine (all classified as environment, flaky, pre-existing or test-infra —
> none attributable to the audit).

A release may proceed only as a **conditional release** with the owners explicitly
accepting the conditions in §3, or after the blockers in §2 are cleared.

---

## 2. Blockers (must clear before a normal release)

| # | Blocker | Why it blocks | Required action |
|---|---|---|---|
| B-1 | **GitHub Actions not executed** | CI is the only place the clean-checkout contract is exercised; the audit can only validate the YAML statically. Claiming a green build without it would be fabrication. | Run the workflow on GitHub (or an equivalent clean checkout) and attach the run URL/result. |
| B-2 | **CI test job risk on a clean checkout** | `ci.yml` runs the full suite with no `models/` and no model-dir provisioning. Several model-dependent integration files have no `requires_models` guard; the empty-model-dir diagnostic produced 163 failures + 17 setup errors. The job is likely red. | Add `requires_models`/fixture guards to the unguarded model-dependent tests **or** provision the expected model artifacts in CI; then verify in Actions. |
| B-3 | **M11 protected digest contradiction** | `scripts/m11_checkpoint.py` and `tests/integration/test_database_isolation.py` pin different hashes, and the on-disk database matches neither. The checkpoint is not evidence until they agree. | Owner decision on the authoritative digest; update both copies together and re-run the M11 tests. Do not guess. |
| B-4 | **Non-reproducible selection state in tests** | `route_selections.json` is gitignored machine state that the suite writes and `test_persistence` deletes; presentation/e2e expectations depend on test order. This undermines confidence in the ML/presentation contract. | Isolate selection state per test (temp model dir + pinned selection/provenance fixture) or refresh the assertions to derive from the recorded policy. |

---

## 3. Conditions for a conditional release (if B-1..B-4 are accepted with owner risk)

1. Release notes must state: backend suite is **not green** — 59 failures in the
   authoritative local run, of which 6 were fixed by this audit and 53 remain
   (9 external corpora, 2 flaky, 2 pre-existing M11, 37 machine model state,
   3 test-infra). No claim of a passing full suite is permitted.
2. The release artifact must be built from the reviewed commit/worktree; no
   undocumented local model artifacts may be shipped implicitly.
3. The SI authorization fixes (R-01/R-02) must be present — they close a real
   cross-user read.
4. The informational MyPy `config/main.py` ratchet failure (103 new findings) is
   accepted as visible debt, not a hidden regression.
5. Post-release, B-2/B-3/B-4 get owners and dates.

---

## 4. What is verified green

| Area | Evidence |
|---|---|
| Security integration (auth, authz, CSRF, policy coverage, history rendering) | **330 passed, 1 skipped**, exit 0 |
| Security Intelligence unit suite (incl. two new cross-user denial tests) | **26 passed** |
| Integration workflow batch (upload → analysis → status → detail → reports → dashboard, supported types, verdict honesty) | **146 passed**, exit 0 |
| API contract tests | **11 passed** |
| Frontend Vitest | **5 files / 20 tests passed**, exit 0 |
| Frontend typecheck / ESLint / production build | exit 0 each |
| Blocking ratchets | Ruff `malguard` 116/118 (new=0), Ruff `config/main` 1/1 (new=0), MyPy `malguard` 227/227 (new=0) |
| CI YAML | parses; 8 jobs; gate requires all 7; `permissions: contents: read` |

No protected behaviour was weakened: authentication/CSRF/CSP, upload/archive/worker
limits, ML artifacts/thresholds/selection/eligibility/enforcement/verdicts and risk
weights are unchanged; the only backend change tightens authorization.

---

## 5. Risks and their owners

| Risk | Impact | Mitigation | Owner |
|---|---|---|---|
| CI never executed | Unknown regressions ship | B-1 | release owner |
| Clean-checkout test failures | CI permanently red / bypassed | B-2 | test/CI owner |
| M11 digest contradiction | Evidence integrity claims are false | B-3 | project owner |
| Selection-state mutation | Flaky, order-dependent ML/presentation results | B-4 | test-infra owner |
| Machine-local `models/` differs from test expectations | 37 local integration failures mask real regressions | Provision the expected deployment or refresh tests | ML owner |
| Coverage: external corpora absent | Govdocs1/MSI real-file paths unexercised locally | Run on a machine with `E:` data | QA |
| Two flaky Win64 tests | Intermittent red builds | Investigate isolation/timing | test owner |

---

## 6. Audit phase sign-off

| Phase | Result |
|---|---|
| 2 — Baseline | Complete; baseline recorded (`main` @ `8d39877`, 506 dirty entries) |
| 3 — Implementation audit | Complete; ratchets verified including isolated temp-fixture checks; one ratchet limitation documented |
| 4 — Backend pytest | Complete; 59 failed / 5256 passed / 518 skipped / 1 xfailed (not green) |
| 5 — Frontend Vitest + typecheck + lint + build | Complete; green |
| 6 — Integration workflows | Complete; auth, analysis, reporting, dashboard, SI green in the targeted runs |
| 7 — CI validation | Static only; **Actions not verified** |
| 8 — Diff / compatibility review | Complete for the audit footprint and the pending executor/pool/worker/models/presentation/security diffs; no protected drift from the audit |
| 9 — Fix pass | Complete: 2 security fixes + 4 test-infra fixes + collection guard + lint fix, all re-verified |
| 10 — Deliverables | This report, `FINAL_REGRESSION_REPORT.md`, `FULL_TEST_EXECUTION_REPORT.md`, `REGRESSION_REGISTER.md` |

---

## 7. Bottom line

The audit did not find a regression introduced by Priorities 1–6 or by its own work,
and it closed a genuine cross-user read vulnerability in the Security Intelligence API.
The repository is still not a verified-green release: the honest position is
**conditional release only**, with CI execution and the M11 digest decision as the
two non-negotiable gates.
