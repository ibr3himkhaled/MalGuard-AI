# Improvement Roadmap

**Project**: MalGuard  
**Date**: 2026-11-23  
**Status**: Report-only. No enhancements implemented in this pass.  
**Scope**: Backend, frontend, API, DB, auth, upload/analyzers, ML registry/selection/inference surfaces, worker pool, security intelligence, risk/verdict/reporting, config, logging, tests, deployment.

---

## Executive Summary

MalGuard is in a strong post-audit state: security integration is green (**296 passed, 1 skipped**), the full unit suite is green (**4197 passed, 390 skipped, 1 xfailed, 0 failed**), frontend typecheck/lint are clean, and the earlier critical/high security defaults remain in place (`cookie_secure=True`, nonce-based CSP, bounded archive limits, mandatory `psutil` worker supervision). No new functional defects requiring immediate bug-fix implementation were identified during this proactive review.

The highest-value improvements are not rewrites. They are targeted debt-reduction and operability changes: reduce mypy/ruff debt with CI gates, make security/rate-limit state durable for multi-instance deployments, tighten frontend data-fetching and API contract boundaries, and improve observability around worker/execution and security-intelligence external dependencies. All recommendations below are evidence-backed, preserve ML feature contracts/artifacts/thresholds/enforcement policies, and avoid unnecessary dependencies.

## Methodology

- Read-only code inspection across backend/frontend/config/deployment/security/DB/execution/ML surfaces; no feature implementation.
- Evidence sources: repository files, symbol inspection (`grep`/`read`), existing verified audit artifacts (`TEST_EXECUTION_REPORT.md`, `BUG_FIX_REGISTER.md`, `SECURITY_REVIEW.md`, `REMAINING_ISSUES.md`, `FINAL_AUDIT_SUMMARY.md`), and current static-analysis/test counts recorded in those reports.
- Classification rules:
  - **Required bug fix**: confirmed defect causing incorrect/unsafe behavior now. None identified.
  - **Recommended improvement**: high-value, low-regret improvement with clear evidence.
  - **Optional enhancement**: useful but not needed for correctness/graduation readiness.
  - **Long-term architectural idea**: strategic change with higher complexity/risk; plan after quick wins.
- Constraints honored: no new dependencies proposed without justification; no replacement of working components without measurable justification; no ML feature contract/artifact/threshold/enforcement policy changes.

## Current Strengths

| Area | Evidence | Why it matters |
|---|---|---|
| Security defaults | `config/settings.py` (`cookie_secure=True`, `max_decompression_ratio=20`, `max_archive_entries=1000`); `SECURITY_REVIEW.md` | Safe-by-default deployment posture. |
| Defense-in-depth middleware | `malguard/security/middleware.py`, `malguard/security/headers.py`, `malguard/security/access_control.py` | Centralized deny-by-default, auth, rate limit, CSRF, CSP. |
| Worker supervision | `malguard/execution/pool.py`, `malguard/execution/executor.py`, `BUG-004` | Bounded execution and mandatory `psutil` prevent silent resource-limit bypass. |
| ML capability gating | `malguard/ml/inference.py`, `malguard/ml/capability_view.py`, audit reports | Fail-closed/refusal behavior is explicit; no silent unsupported-model claims. |
| Test coverage baseline | `TEST_EXECUTION_REPORT.md` | Unit 4197 pass/0 fail; security integration 296 pass/1 skip; frontend TS/ESLint clean. |
| Audit discipline | `docs/full_project_audit/*` | Defects, fixes, limitations, and verification are traceable. |

## Backend Findings

| ID | Component | Current Situation | Proposed Improvement | Expected Benefit | Priority | Implementation Complexity | Risk | Dependencies | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| B-001 | Static analysis / CI | MyPy reports 227 errors in 34 files and Ruff 118 errors; debt is documented but not gated. | Run a debt-burndown: fix high-signal mypy errors in core/API/ML boundaries first, then ruff autofix/safe manual cleanup; add CI baseline/gate to prevent regression. | Prevents type/regression debt growth; improves refactor safety. | High | Medium | Low | None (existing tools) | `TEST_EXECUTION_REPORT.md`, `REMAINING_ISSUES.md` REM-001..005; `pyproject.toml` dev deps include mypy/ruff. |
| B-002 | Security state stores | `malguard/security/session_store.py` and `malguard/security/store.py` use JSON files with full-document refresh/save and process-local assumptions; rate limiting is in-memory (`malguard/security/rate_limit.py`). | Document single-instance deployment contract explicitly now; design a pluggable store interface for sessions/rate limits/tokens with DB/Redis backend option for multi-instance deployments. | Correct behavior under horizontal scaling; clearer ops expectations. | High | High | Medium | Optional Redis/DB backend only for scale-out; not required for single instance. | `session_store.py` (`SecureJsonStore`, `_MAX_SESSIONS`, file rewrite), `store.py` (`_refresh_if_changed`, `_save`), `rate_limit.py` ("Limiters are per-process"), `SECURITY_REVIEW.md` limitation. |
| B-003 | Task queue / status model | `malguard/core/task_queue.py` keeps task status in an in-memory dict; API also persists analysis rows. Two status sources can diverge on restart/multi-process. | Make DB analysis status the single source of truth; keep TaskQueue only as an in-process scheduling hint or remove it after confirming no callers depend on it. | Eliminates stale/duplicate status state; simpler recovery semantics. | Medium | Medium | Medium | None | `task_queue.py` (`_tasks: dict`, no persistence), `api/routes/analyze.py` creates DB row and calls `task_queue.create_task`. |
| B-004 | Security intelligence endpoints | `malguard/api/routes/security_intelligence.py` has broad `except Exception` blocks returning generic errors and performs file/temp handling and heavy optional integrations. | Standardize error mapping/log context (error code, analysis/file id where available), and add explicit timeout/capability checks for optional SI engines before invoking. | Faster diagnosis; safer failure modes; fewer opaque 500s. | Medium | Medium | Low | None | `routes/security_intelligence.py` broad catch around SI analysis; `SECURITY_REVIEW.md` notes broad catches remain. |
| B-005 | DB/index and query performance | History filtering/pagination goes through API and store/query layers; indexes exist on several columns, but no explicit audit of query plans for common filters (`verdict`, `file_type`, date range, created_at pagination). | Add query-plan checks and targeted composite indexes only if EXPLAIN shows need; capture baseline metrics for history/report queries. | Predictable performance as data grows. | Medium | Medium | Low | None | `malguard/db/models/analysis.py` indexes on `status,created_at`, `verdict`, `file_type`; `api/routes/analyze.py` list endpoint supports filters; `history/query.py`. |
| B-006 | Startup/shutdown observability | Lifespan logs startup/shutdown and drain timeout, but no structured metrics for queue depth, drain duration, in-flight jobs, or cleanup counts beyond logs. | Add structured log fields/metrics hooks around bootstrap, orphan cleanup, pool start/drain/shutdown, and analysis lifecycle transitions. | Better production diagnosis and SLO monitoring. | Medium | Low | Low | Optional metrics backend; logs sufficient initially. | `malguard/api/server.py` lifespan/drain logging; `execution/pool.py`, `execution/executor.py`. |
| B-007 | Configuration hardening | Settings provide secure defaults, but deployment-sensitive values (CORS origins, OpenAPI exposure, cookie secure, external SI config) rely on operator discipline. | Add a startup "security posture" diagnostic log (non-sensitive) and deployment checklist validation for prod mode; fail/warn loudly on risky combos. | Reduces misconfiguration risk. | Medium | Low | Low | None | `config/settings.py`, `server.py` CORS/OpenAPI wiring, `SECURITY_REVIEW.md` deployment recommendations. |

## Frontend Findings

| ID | Component | Current Situation | Proposed Improvement | Expected Benefit | Priority | Implementation Complexity | Risk | Dependencies | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| F-001 | Dashboard data client | `frontend/src/pages/Dashboard.tsx` creates its own `QueryClient` and `QueryClientProvider`, while `frontend/src/main.tsx` already provides a global client. | Remove the page-local QueryClientProvider and use the app-level client; keep query keys consistent. | Avoids split caches, duplicate config, and confusing devtools behavior. | High | Low | Low | None | `Dashboard.tsx` lines creating local QueryClient/Provider; `main.tsx` global QueryClientProvider. |
| F-002 | API typing/contracts | `frontend/src/lib/api.ts` returns broad `Record<string, unknown>`/loosely typed payloads for some model endpoints; several responses are cast by trust. | Introduce typed response schemas (zod or handwritten guards) for high-risk endpoints: auth/bootstrap/analysis/models. | Catches backend/frontend drift early; safer UI rendering. | Medium | Medium | Low | Optional `zod` already present; no new dep required. | `api.ts` `models.selectAlgorithm`/`verifyCandidate` return Record/loosely typed fields; `types.ts` exists but not applied everywhere. |
| F-003 | Upload/analysis UX resilience | Upload and analysis detail flows handle errors, but retry/polling/backoff behavior is spread across pages; 429 and transient failures have inconsistent user guidance. | Centralize API error normalization and polling policy helpers; standardize 401/403/429/5xx messages and retry affordances. | More predictable UX, less duplicated error logic. | Medium | Medium | Low | None | `pages/Upload.tsx` status-code message mapping; `pages/AnalysisDetail.tsx` polling logic; `api.ts` ApiError. |
| F-004 | Accessibility & interaction polish | App has structured components, but no recorded automated a11y checks in CI; complex charts/tables may need keyboard/focus/screen-reader verification. | Add axe/lighthouse smoke checks for key pages in CI and manual keyboard pass for upload/history/detail/models. | Catches regressions in core workflows; improves graduation/demo quality. | Medium | Low | Low | Optional dev-only a11y tool; can start manual + Playwright assertions. | `frontend/src/components/common.tsx`, charts/tables in pages; no a11y CI evidence in audit reports. |
| F-005 | Bundle/perf observability | Vite React app with lazy routes exists; no bundle-size/perf budget recorded. | Add `vite build` size report/budget in CI and track large chunks (charts, analysis detail). | Prevents gradual frontend performance regressions. | Low | Low | Low | None | `frontend/package.json` build script; `App.tsx` lazy-loaded pages; no perf budget in reports. |

## Cross-Layer Findings

| ID | Component | Current Situation | Proposed Improvement | Expected Benefit | Priority | Implementation Complexity | Risk | Dependencies | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| X-001 | API contract governance | Frontend consumes `/api/v1/*` endpoints with hand-rolled TS types; backend has Pydantic schemas but no published contract check. | Generate or validate OpenAPI TypeScript types in CI (or add contract tests for critical endpoints). | Reduces silent contract drift. | High | Medium | Low | Optional codegen tool; can be avoided with contract tests. | `malguard/api/schemas/*`, `frontend/src/lib/types.ts`, `frontend/src/lib/api.ts`. |
| X-002 | Auth/session deployment model | JSON-backed session/user/token stores and in-memory rate limiting are acceptable for single node but not shared across instances. | Define deployment tiers: single-node supported now; multi-node requires shared DB/Redis-backed session/rate-limit stores before scaling horizontally. | Prevents unsafe scaling assumptions. | High | Medium | Low | None for documentation; backend work for scale-out. | `security/session_store.py`, `security/store.py`, `security/rate_limit.py`, `SECURITY_REVIEW.md`. |
| X-003 | Observability end-to-end | Logs exist, but there is no unified correlation from upload -> queue -> worker -> analysis row -> SI/report. | Add request/analysis/job correlation IDs in structured logs and include them in error responses where safe. | Faster incident/debug turnaround. | Medium | Medium | Low | None | `server.py`, `routes/analyze.py`, `execution/executor.py`, `core/events.py` present but correlation not audited as end-to-end. |
| X-004 | External dependency posture | SI capabilities (MISP, YARA/capa/runtime services) are optional and environment-dependent; tests skip when absent. | Add a capability matrix in health/UI and CI smoke profile for "no external SI" vs "SI enabled" environments. | Clear operator expectations; fewer false assumptions in demos/deployments. | Medium | Low | Low | None | `SECURITY_REVIEW.md` MISP unconfigured; `TEST_EXECUTION_REPORT.md` skips; SI routes/services. |
| X-005 | Documentation/runbooks | Audit docs are strong; operator runbooks for production deployment, backup/restore, key rotation, and incident response are scattered/implicit. | Create concise ops runbooks: deploy checklist, backup/restore DB/uploads, secret rotation, SI outage behavior, scaling constraints. | Improves graduation/hand-off readiness. | Medium | Low | Low | None | `SECURITY_REVIEW.md` recommendations; `docker-compose.yml`; `config/settings.py`; existing audit docs. |

## Prioritized Improvement Plan

| ID | Component | Current Situation | Proposed Improvement | Expected Benefit | Priority | Implementation Complexity | Risk | Dependencies | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| P-001 | Quality gates | Static-analysis debt can regress silently. | Add CI gates: mypy baseline ratchet, ruff check, frontend typecheck/lint/build, unit+security smoke. | Preserves current green baseline. | High | Low | Low | CI config only. | `TEST_EXECUTION_REPORT.md`, `REMAINING_ISSUES.md`, `frontend/package.json`. |
| P-002 | Frontend cache correctness | Dashboard uses a local QueryClient. | Remove local provider and reuse app QueryClient. | Eliminates cache split; simple correctness/maintainability win. | High | Low | Low | None. | `frontend/src/pages/Dashboard.tsx`, `frontend/src/main.tsx`. |
| P-003 | Type debt hotspots | 227 mypy errors concentrated in known files. | Burn down by hotspot (`dashboard/presentation.py`, ML/schema/type unions) with tests after each batch. | Safer changes in core flows. | High | Medium | Low | None. | `REMAINING_ISSUES.md`, `BUG_FIX_REGISTER.md` BUG-016..029 history. |
| P-004 | Contract drift | Hand-rolled frontend types may diverge from Pydantic schemas. | Add contract tests for auth/bootstrap/analysis/models/report endpoints. | Early detection of breaking changes. | High | Medium | Low | None. | `malguard/api/schemas/*`, `frontend/src/lib/types.ts`, `api.ts`. |
| P-005 | Scale-out readiness | JSON session/rate-limit stores are process-local. | Document single-node constraint; design pluggable shared-store interface. | Avoids incorrect deployment scaling. | High | High | Medium | Optional Redis/DB for future. | `security/session_store.py`, `security/rate_limit.py`, `SECURITY_REVIEW.md`. |
| P-006 | Observability | Limited structured lifecycle metrics/correlation. | Add correlation IDs and structured lifecycle logs; optional metrics endpoint later. | Faster debugging and operations. | Medium | Medium | Low | None initially. | `server.py`, `executor.py`, `pool.py`, `routes/analyze.py`. |
| P-007 | SI operability | Optional SI dependencies can fail opaquely. | Standardize capability reporting, timeouts, and error codes in SI routes. | Clearer behavior in partial deployments. | Medium | Medium | Low | None. | `routes/security_intelligence.py`, `SECURITY_REVIEW.md`. |
| P-008 | Frontend resilience/a11y | Inconsistent error/polling handling; no a11y gate. | Centralize error/polling utilities; add smoke a11y checks. | Better UX and demo/graduation polish. | Medium | Medium | Low | Optional dev tooling. | `Upload.tsx`, `AnalysisDetail.tsx`, `api.ts`. |
| P-009 | DB performance assurance | Indexes exist; query plans not baselined. | Run EXPLAIN on common history/report queries; add composite indexes only with evidence. | Avoids premature optimization while preventing slowdowns. | Medium | Medium | Low | None. | `db/models/analysis.py`, `routes/analyze.py`, `history/query.py`. |
| P-010 | Ops runbooks | Deployment/backup/rotation guidance is not consolidated. | Add ops runbooks and production checklist. | Safer handoff and operations. | Medium | Low | Low | None. | `SECURITY_REVIEW.md`, `docker-compose.yml`, `config/settings.py`. |

## Quick Wins

| ID | Component | Current Situation | Proposed Improvement | Expected Benefit | Priority | Implementation Complexity | Risk | Dependencies | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| QW-001 | Frontend | Dashboard creates a local QueryClient. | Use app-level QueryClient only. | Immediate cache consistency; tiny change. | High | Low | Low | None | `frontend/src/pages/Dashboard.tsx`, `main.tsx`. |
| QW-002 | CI/quality | Static-analysis debt not ratcheted. | Add CI jobs for `ruff check`, `mypy` baseline, frontend typecheck/lint/build. | Stops regression. | High | Low | Low | CI config. | `TEST_EXECUTION_REPORT.md`, `REMAINING_ISSUES.md`. |
| QW-003 | Security ops | Deployment constraints are documented across files. | Add a single deployment checklist in docs (HTTPS/cookie secure/CORS/OpenAPI/SI/DB backup). | Reduces misconfiguration. | Medium | Low | Low | None | `SECURITY_REVIEW.md`, `config/settings.py`, `server.py`. |
| QW-004 | SI error clarity | Broad exception handlers return generic errors. | Add structured log fields and stable error codes while preserving safe messages. | Easier debugging. | Medium | Low | Low | None | `routes/security_intelligence.py`. |
| QW-005 | Test hygiene | External-corpus skips are expected but spread out. | Add a short "expected skips by environment" table to test docs/CI output. | Clearer CI signal. | Low | Low | Low | None | `TEST_EXECUTION_REPORT.md`, `conftest.py` skip behavior. |

## Medium-Term Improvements

| ID | Component | Current Situation | Proposed Improvement | Expected Benefit | Priority | Implementation Complexity | Risk | Dependencies | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| MT-001 | Type safety | MyPy debt concentrated in 34 files. | Hotspot-based mypy burn-down with no behavior changes; focus API schemas, ML inference, dashboard presentation. | Better maintainability and safer refactors. | High | Medium | Low | None | `REMAINING_ISSUES.md`, `BUG_FIX_REGISTER.md`. |
| MT-002 | API contracts | Frontend/backend types can drift. | Contract tests or OpenAPI type generation for critical endpoints. | Fewer integration regressions. | High | Medium | Low | Optional codegen. | `api/schemas`, `frontend/src/lib/api.ts`, `types.ts`. |
| MT-003 | Observability | Lifecycle tracing is mostly logs. | Correlation IDs + structured event fields for upload/analysis/report/SI. | Faster support/debugging. | Medium | Medium | Low | None. | `server.py`, `routes/analyze.py`, `execution/executor.py`. |
| MT-004 | Frontend quality | No a11y/perf budget gate. | Add a11y smoke checks and bundle-size budget. | Maintains UX quality over time. | Medium | Medium | Low | Optional dev tooling. | `frontend/package.json`, UI pages/components. |
| MT-005 | DB performance | Query plans unbaselined. | EXPLAIN-based index review for history/report filters and pagination. | Scales with data volume. | Medium | Medium | Low | None. | `db/models/analysis.py`, `history/query.py`. |

## Long-Term Strategic Improvements

| ID | Component | Current Situation | Proposed Improvement | Expected Benefit | Priority | Implementation Complexity | Risk | Dependencies | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| LT-001 | Auth/rate-limit scaling | Session/token/rate-limit state is local JSON/in-memory. | Pluggable shared state backend for multi-instance deployments (DB/Redis), preserving current single-node default. | Horizontal scaling readiness. | High | High | Medium | Redis/DB backend optional future dependency. | `session_store.py`, `store.py`, `rate_limit.py`, `SECURITY_REVIEW.md`. |
| LT-002 | Task orchestration | In-process queue/pool model is simple and effective for single node. | Evaluate durable job queue only if deployment requires multi-node/distributed workers; keep current pool otherwise. | Scale without over-engineering now. | Medium | High | High | Queue infra (Redis/Rabbit/etc.) only if justified. | `core/task_queue.py`, `execution/pool.py`, `execution/executor.py`. |
| LT-003 | Observability platform | Logs are present; metrics/traces are limited. | Add optional OpenTelemetry/metrics exporter behind config. | Production SRE visibility. | Medium | High | Medium | Optional OTel libs/exporter. | `server.py` logging, no metrics/tracing stack in pyproject. |
| LT-004 | Security intelligence maturity | MISP and some SI integrations are optional/unconfigured. | Provide tested deployment profiles for SI-enabled mode, including secrets/config validation and mocked integration CI. | Reliable SI in production. | Medium | Medium | Medium | External SI services/credentials. | `SECURITY_REVIEW.md`, `routes/security_intelligence.py`. |
| LT-005 | Data lifecycle governance | Upload/history/report retention and backup policies are not consolidated as an enforced lifecycle. | Add configurable retention/backup/restore runbooks and admin tooling; keep audit logs immutable. | Operational safety and compliance readiness. | Low | Medium | Medium | None initially. | `api/analysis_store.py` retention/observability, `docker-compose.yml` volumes, `SECURITY_REVIEW.md`. |

## Improvements to Avoid for Now

| ID | Component | Current Situation | Proposed Improvement | Expected Benefit | Priority | Implementation Complexity | Risk | Dependencies | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| AVOID-001 | ML core | ML routing/gating is stable and extensively tested. | Rewriting ML contracts/artifacts/thresholds/enforcement or replacing the registry/inference path. | None justified now; high regression risk. | Low | High | High | N/A | Constraint; `ml/inference.py`, `ml/registry/*`, `TEST_EXECUTION_REPORT.md`. |
| AVOID-002 | Frontend framework | React/Vite app is working and typed/linted clean. | Migrating to another frontend framework or major UI rewrite. | Cosmetic/architectural churn without measured benefit. | Low | High | High | New framework/tooling. | `frontend/package.json`, clean TS/ESLint, working pages. |
| AVOID-003 | Backend framework | FastAPI backend is integrated with security/middleware/tests. | Replacing FastAPI or splitting into microservices prematurely. | Unnecessary complexity and deployment risk. | Low | High | High | New infra/services. | `malguard/api/server.py`, existing tests green. |
| AVOID-004 | Queue/infrastructure | Single-node worker pool meets current needs. | Adding Redis/Celery/Kafka queue stack before multi-node requirement is real. | Operational overhead without current need. | Low | Medium | Medium | New infra deps. | `execution/pool.py`, `core/task_queue.py`, no multi-node requirement stated. |
| AVOID-005 | Dependency churn | Current stack is functional. | Adding dependencies for style/utility convenience where stdlib/existing tools suffice. | Little value; larger attack/support surface. | Low | Low | Medium | Unnecessary packages. | Constraint; `pyproject.toml`, `frontend/package.json`. |

## Recommended Implementation Order

1. **P-001 / QW-002** - Add CI quality gates and ratchets (prevents regressions).
2. **P-002 / QW-001** - Fix Dashboard QueryClient duplication (small correctness win).
3. **P-004 / MT-002** - Add contract tests for critical API/frontend boundaries.
4. **P-003 / MT-001** - Burn down mypy/ruff hotspots in small verified batches.
5. **P-006 / MT-003** - Add correlation IDs and structured lifecycle logs.
6. **P-007 / QW-004** - Standardize SI error/capability reporting.
7. **P-009 / MT-005** - Baseline DB query plans; add indexes only if evidence supports.
8. **P-008 / MT-004** - Add frontend a11y and bundle-size smoke gates.
9. **P-010 / QW-003** - Consolidate ops runbooks and deployment checklist.
10. **P-005 / LT-001** - Plan shared session/rate-limit backend only when multi-instance deployment is required.

## Before Graduation vs. After Graduation

| Timing | Items | Rationale |
|---|---|---|
| **Before graduation** | P-001, P-002, P-004, QW-003, P-010, P-007 (basic error/capability clarity), P-008 (basic a11y smoke) | Low-to-medium effort, high confidence, improves reliability/demo/hand-off without architectural risk. |
| **After graduation / production scaling** | P-003 ongoing burn-down, P-006 deeper observability, P-009 perf baselines at scale, P-005/LT-001 shared state, LT-002 durable distributed queue, LT-003 OTel, LT-004 SI-enabled deployment profiles | Requires production telemetry, scaling requirements, or infrastructure decisions. |

## Final Recommendations

- Treat this as a **stabilization and operability roadmap**, not a feature roadmap.
- Keep the verified green suites green; every improvement should include focused regression tests or checks.
- Do not weaken ML fail-closed behavior, feature contracts, or security defaults while improving DX/ops.
- Prioritize evidence-backed quick wins first; defer infra-heavy changes until real deployment requirements justify them.

## Five Highest-Practical-Benefit Improvements

| Rank | ID | Improvement | Why it deserves priority |
|---|---|---|---|
| 1 | P-001 / QW-002 | CI quality gates and static-analysis ratchets | It protects the already-green baseline (4197 unit pass, 296 security pass, clean frontend) from regression with low implementation risk. |
| 2 | P-002 / QW-001 | Remove Dashboard-local QueryClient | It is a small, concrete correctness/maintainability fix with clear evidence in `Dashboard.tsx` and `main.tsx` and near-zero risk. |
| 3 | P-004 / MT-002 | API contract tests for critical endpoints | Backend/frontend drift is a common cross-layer failure mode; contract checks give high confidence without changing runtime behavior. |
| 4 | P-003 / MT-001 | Targeted mypy/ruff debt burn-down | The debt is measurable (227 mypy, 118 ruff) and already documented; reducing it improves safety for all future work. |
| 5 | P-005 / LT-001 | Single-node constraint documentation + shared-state design | Current JSON/in-memory auth/rate-limit stores are fine now but risky if scaled incorrectly; documenting/designing this prevents a high-impact deployment mistake. |