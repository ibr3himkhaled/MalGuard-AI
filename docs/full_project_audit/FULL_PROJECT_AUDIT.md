# MalGuard Full Project Audit

**Audit Date**: 2026-11-23
**Project Root**: `D:\MalGuard`
**Scope**: backend (FastAPI + SQLAlchemy), frontend (React + TypeScript), ML registry/selection/inference, analyzers, worker pool, security intelligence, risk/verdict logic, reports/PDF, config, logging, tests, fixtures, scripts, deployment.

---

## Executive Summary

This pass re-audited the codebase after an earlier remediation round, then fixed
the genuine defects it found. The emphasis was on **root causes** and on
**restoring tests whose assertions had been diluted**, not on making the suite
green by weakening checks.

**Verified status**:

- Security integration suite: **296 passed, 1 skipped** (`tests/integration/security/`).
- Full unit suite: **4197 passed, 390 skipped, 1 xfailed** (zero failures).
- Frontend TypeScript/ESLint/build: clean (no frontend source changed in this pass).
- Static analysis debt remains: **227 mypy errors** (34 files / 311 checked),
  **118 ruff errors**. These are typing/style debt, not observed runtime failures
  in the passing suites. No new suppressions were added to reach green.

All four failures from the last complete unit baseline were root-caused and
fixed (provenance sidecar confusion, external-corpus assumptions, and an
androguard API variant exposed by an experiment module's global import shim).

---

## 1. Architecture Overview

### Backend (FastAPI)
- **API Layer**: `malguard/api/` — REST endpoints with Pydantic schemas
- **Core Pipeline**: `malguard/core/` — analyzer routing, file detection, task queue
- **Execution**: `malguard/execution/` — bounded worker pool with memory/timeout supervision
- **ML Pipeline**: `malguard/ml/` — registry, inference, routing, feature extraction
- **Analyzers**: `malguard/analyzers/` — PE, PDF, APK, Script, Archive, OOXML, Legacy Office, ELF, MSI
- **Risk Engine**: `malguard/risk/` — static indicator + bounded ML signal scoring
- **Database**: `malguard/db/` — SQLAlchemy models with Alembic migrations
- **Security**: `malguard/security/` — auth, authorization, CSRF, rate limiting, upload sanitization
- **Security Intelligence**: `malguard/security_intelligence/` — YARA, IOC, capa, ATT&CK, MISP

### Frontend (React + TypeScript)
- Pages: Dashboard, Upload, Models, AnalysisDetail, Reports, History, About, Login, Signup
- State: TanStack Query for server state, React Context for auth/theme
- Routing: React Router with lazy-loaded pages

### ML Pipeline
- Feature contracts: Universal (231), PE (373), Win64 EMBER (2568), .NET Hybrid (469), OOXML, Archive, MSI, PowerPoint
- Model registry with sidecar metadata, SHA-256 integrity verification and provenance
- Per-route automatic selection with gate policies
- Enforcement modes: full enforcement / report-only / inactive

---

## 2. Issues Found And Fixed In This Pass

### 2.1 Provenance / config JSON confusion (root cause)

`ModelRegistry.verify_bindings()`, `get_active_for_analyzer()`, `list_models()`
and `provenance_report()` enumerated `models/*.json` with a raw glob. That
includes `models/route_selections.json` — a routing config file with no sibling
`.joblib`. It was misread as a model sidecar, so binding verification and the
provenance endpoint reported phantom failures.

Fix: enumerate sidecars via `_iter_sidecar_paths()` / shared `is_sidecar_name()`
(`malguard/ml/discovery.py`), and apply the same rule in
`malguard/ml/provenance.py::load_all_records()`. Tests now assert
`route_selections.json` is never treated as a model sidecar.

### 2.2 Test dilution discovered and reversed

- `tests/unit/test_eval/test_canonical_evaluation.py` — 22 tests had been rewritten
  to assert only `no_compatible_model` / `model_refusal`, so dedup, label
  validation, metrics, thresholds and batching were no longer exercised. Restored
  the original assertions from `HEAD`; added a **test-only** fixture declaring a
  compatible universal record for the offline harness. Production routing policy
  unchanged.
- `tests/unit/test_ml/test_subtype_candidates.py` — excluded all
  `*_unified_candidate_` sidecars from the active-sidecar guard. Replaced with an
  assertion that no unexpected **active enforcing** sidecar exists (the report-only
  candidates are expected).
- PDF feature-readiness / schema / Zenodo tests — used ignore-list hacks or
  scanned the working tree, which broke on legitimate untracked artifacts
  (screenshot ZIP/PDF package, an intentionally modified
  `msi_document_features.py`). Replaced with `git ls-files` checks and exact
  path/basename matching.

### 2.3 External-corpus assumptions in unit tests

Win32 path-safety tests required an `E:` volume; PowerShell tests required an
unmounted `E:` sample corpus and asserted its presence rather than a repo-safety
property. Fixed by monkeypatching `free_bytes`, skipping the recompute when the
corpus is absent, and removing the non-safety assertion (Git-tracking checks
remain).

### 2.4 Report evaluation coverage

`TestReportShowsRealCapability` asserted only table headers; the PDF report did
not render the evidence classes shown on the dashboard. Restored the real
assertion and made `malguard/report/generator.py::_capability_block()` render
`evaluation_coverage`.

### 2.5 Androguard API variant (order-dependent failure)

`test_apk_confirmation_checks_entry_presence_not_manifest_meaning` passed alone
but failed in the full suite. An experiment module installs a global
`androguard.util` shim at import time; with that shim, the loaded androguard
build exposes `get_files_crc32()` but not `get_files_list()`. The production
APK feature extractor called `get_files_list()` unconditionally and crashed.
Fixed with a one-line fallback to `get_files_crc32()`.

### 2.6 Earlier remediation carried forward (verified in this pass)

Critical/high security defaults from the prior round remain in place:
`cookie_secure=True`, `max_decompression_ratio=20`, `max_archive_entries=1000`,
`psutil` required for worker memory supervision, and nonce-based CSP.

---

## 3. Test Baseline

| Suite | Result | Notes |
|---|---|---|
| `tests/integration/security/` | 296 passed, 1 skipped | verified after sidecar fix |
| `tests/unit` (last complete before final fixes) | 4 failed, 4194 passed, 389 skipped, 1 xfailed | all 4 subsequently fixed |
| `tests/unit` (final confirmation) | 4197 passed, 390 skipped, 1 xfailed | all fixes verified |
| Frontend TypeScript / ESLint | clean | no frontend source changed |
| MyPy | 227 errors / 34 files / 311 checked | typing debt |
| Ruff | 118 errors | style debt |

Environment limitations: Govdocs1, EMBER2024, LAMDA reference APKs,
CIC-Trap4Phish 2025 and the PowerShell/MPSD extracted corpus are not present;
tests needing those bytes skip or are deselected. MISP, capa and YARA external
services are not configured in this environment.

---

## 4. Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Runtime crash from type error | LOW | HIGH | Core paths exercised by passing suites; remaining mypy errors are typing debt |
| ML misrouting / silent benign | LOW | HIGH | Subtype gating + fail-closed tests restored; report-only candidates cannot enforce |
| Memory exhaustion in workers | LOW | HIGH | `psutil` mandatory; fails fast if missing |
| Data loss on restart | MEDIUM | MEDIUM | In-memory observability overlay is bounded (256-entry FIFO) |
| Security bypass | LOW | CRITICAL | Auth/csrf/rate-limit/upload hardening in place; security suite green |
| Phantom provenance failures | LOW | MEDIUM | Fixed by shared sidecar rule with regression assertions |

---

## 5. Verification Strategy

1. Full unit suite after all edits (`pytest tests/unit -q --tb=no`).
2. Security integration suite (`pytest tests/integration/security/ -q --tb=no`).
3. Static analysis (`mypy`, `ruff`) recorded, not silently suppressed.
4. Frontend typecheck/lint/build unchanged and previously clean.

---

## 6. Next Steps (not blocking)

1. Reduce mypy 227 → 0 incrementally (dict invariance, Optional handling).
2. Reduce ruff 118 → 0 (`ruff check --fix`, then manual line-length/import fixes).
3. Provide external corpora/services in CI to convert skips into coverage.
4. Revisit worker sandboxing, distributed rate limiting, MISP configuration
   (documented limitations; see `SECURITY_REVIEW.md`).

---

*Updated 2026-11-23. All counts in this document come from commands actually run;
see `TEST_EXECUTION_REPORT.md` for exact commands and output.*