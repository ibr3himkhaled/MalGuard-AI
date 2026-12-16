# Progress: PE Installer Risk Context Audit

- Initialized planning files for `2026-12-16-pe-installer-risk-context`.
- Located reference analysis in local SQLite and wrote dump to temp.
- Captured reference facts: static 32.2 (High Entropy 19.7 + API imports 12.5),
  extended 19.32 Low, Authenticode valid/Intel Corporation, ML advisory with
  `report_only=false`/null shadow, CAPA exit 1, ATT&CK dependency-failed, 8
  informational URLs with DER-tail artifacts.
- Confirmed the reference installer bytes and CAPA binary are absent locally;
  code-path diagnosis plus synthetic fixtures used instead.
- Phase 2-4 audits complete: PE layout/overlay/Authenticode context, API import
  double counting and wording, report-only governance contradictions, CAPA
  discarded diagnostics, IOC schema/certificate tagging/provenance/dedup.
- Phase 5 complete: failing tests written first and made green.
  - PE layout now exposes section offsets and overlay offset/container bytes.
  - Entropy wording is context-aware with no exemption or score subtraction.
  - `Suspicious API Imports` renamed, worded as import presence, same-DLL
    double count removed.
  - Authenticode adds `signature_verified`, `verified_publisher`,
    `chain_validation`, `timestamp_present`, `timestamp_verification`,
    `certificate_validity` as unevaluated-unless-measured context.
  - Report-only serving now sets `report_only` and preserves the model answer in
    `shadow_prediction`, including legacy restore.
  - CAPA carries sanitized, bounded diagnostics beside the stable error string.
  - IOC schema identifiers are excluded, certificate infrastructure is tagged
    informational, evidence references keep the original value, duplicates use
    normalized+origin.
- Phase 6 complete: focused 255 passed/4 skipped; broad backend (excluding
  environment-dependent `test_ml`) 1,882 passed/4 skipped/1 deselected; earlier
  full run 3,917 passed with 53 environment/baseline failures; frontend 82
  tests, typecheck, lint and build clean; no new ruff/mypy findings on added
  lines. Reference invariants pinned: static 32.2 (Medium), extended 19.32 (Low).
- Reports written: PE_INSTALLER_RISK_CONTEXT_AUDIT,
  PE_MODEL_ENFORCEMENT_CONSISTENCY, PE_RISK_POLICY_REVIEW,
  CAPA_FAILURE_ANALYSIS, IOC_NORMALIZATION_REVIEW,
  PE_INSTALLER_RISK_CONTEXT_CHANGES.
- Phase 7 complete: implementation committed as `43072dd`; this follow-up
  records the hash in the change summary and closes the plan.
