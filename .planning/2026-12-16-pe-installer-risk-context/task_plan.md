# Task Plan: PE Installer Risk Context, CAPA/IOC and Model-State Consistency Audit

## Goal

Investigate the Intel DSA installer reference analysis (`e3728b89-f042-4364-aae7-ad2382b6bffd`, SHA-256 `2fd7c01b67f8ef9d7c7687591cb651c80542f9c62fe9d41c3fae359c532bd59d`) and make PE risk, Authenticode, API-import, CAPA/ATT&CK, IOC normalization, model-selection and report-only governance behavior context-aware, accurate, and regression-tested without weakening detection or hardcoding trust.

## Next Step

Corrective pass complete and pushed; PR #114 left open for review.

## Current Phase

Complete (corrective pass pushed; PR #114 open)

## Phases

### Phase 1: Evidence capture and reference case reconstruction
- [x] Read stored analysis record, observability, security-intelligence, model/SHAP and risk data
- [x] Locate or confirm absence of the actual Intel installer bytes and any CAPA logs
- [x] Record baseline reproduction commands and findings
- **Status:** complete

### Phase 2: Root-cause audit of entropy/overlay/API/Authenticode paths
- [x] Trace PE feature extraction, entropy/overlay detection, API import scoring and Authenticode parsing
- [x] Check double counting, evidence strength wording and signature/publisher context
- **Status:** complete

### Phase 3: Root-cause audit of model selection, report-only metadata and static/ML separation
- [x] Trace selection wording/metadata, effective vs configured enforcement and model explanation serialization
- [x] Check API/frontend consistency and existing tests
- **Status:** complete

### Phase 4: Root-cause audit of CAPA failure and IOC normalization
- [x] Inspect CAPA availability/version/invocation/diagnostics and ATT&CK dependency handling
- [x] Inspect raw IOC bytes/offsets and normalization path
- **Status:** complete

### Phase 5: Tests-first implementation of minimal contextual fixes
- [x] Write failing regression tests for each proven defect/scenario
- [x] Implement minimal fixes without changing global weights or treating signatures as proof
- [x] Add schema/consistency validation and backward-compatible defaults as needed
- **Status:** complete

### Phase 6: PE regression matrix and verification
- [x] Build controlled PE fixtures for the 13 required scenarios (synthetic, never executed)
- [x] Run focused and broad test suites, type/lint/build gates
- [x] Verify verdict/risk/capability invariants and no unrelated changes
- **Status:** complete

### Phase 7: Required reports, change summary and commit
- [x] Write the five required audit/report documents
- [x] Record changed files, schema/migration status, tests, quality gates, commit hash, unresolved issues
- [x] Commit only task files and report evidence accurately
- **Status:** complete

### Phase 8: Final corrective pass on PR #114
- [x] Replace unsafe legacy shadow backfill with explicit/verified/unavailable precedence
- [x] Gate certificate-infrastructure IOC tags on proven provenance
- [x] Rename the signer label to `Digest-verified signer`
- [x] Write the five corrective reports
- [x] Re-run focused/broad/frontend/quality gates and reconcile CI
- [x] Commit, push, update PR #114 without merging
- **Status:** complete

## Decisions Made
| Decision | Rationale |
|----------|-----------|
| Do not hardcode Intel, filename or SHA as benign | Explicit non-goal; keep detection evidence-based |
| Preserve original evidence and provenance | Acceptance criteria require no silent rewriting |

## Errors Encountered
| Error | Attempt | Resolution |
|-------|---------|------------|
| None yet | 0 | - |
