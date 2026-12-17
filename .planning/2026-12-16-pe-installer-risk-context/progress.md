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
- Corrective pass: `_restore_ml_governance` no longer copies the placeholder;
  explicit shadow → verified score/threshold reconstruction → unavailable with
  reason. IOC certificate tags now require PE certificate-table provenance;
  unproven certificate-shaped URLs stay visible as potential/network. Signer
  label is now `Digest-verified signer` (digest only, not chain trust).
- Corrective tests: report-only scenarios A–G plus API/explanation/trace
  agreement; 13 IOC provenance cases; Authenticode report/panel wording.
- CI on `d91bde0`: both workflows success; core shards 0–3 = 1469/1353/1618/1318
  passed, 109/144/127/83 skipped, 0 failed.
- Corrective head `4155e95`: CI `49931139627` and CodeQL `49931139690` success;
  all jobs green; core shards 1448/1397/1609/1323 passed, 0 failed, 463 skipped,
  689 deselected. PR #114 remains open and unmerged.
- Baseline reconciliation: branch `test_ml` 2044 passed/52 failed/432 skipped
  vs PR base `2b445ae` 2101 passed/11 failed/402 skipped. 9 shared baseline
  failures, 43 worktree-only missing-artifact failures, 2 base failures fixed on
  branch. Ninth failure identified as base failure
  (`test_capability_routing` "evidence C"). `test_api` bootstrap baseline fails
  on both trees (18 vs 19 of 20 routes). Reports: LEGACY_SHADOW_PREDICTION_REVIEW,
  IOC_CERTIFICATE_CONTEXT_HARDENING, AUTHENTICODE_SIGNER_LABEL_REVIEW,
  PR114_FINAL_TEST_RECONCILIATION, PR114_FINAL_CORRECTIVE_CHANGELOG.
