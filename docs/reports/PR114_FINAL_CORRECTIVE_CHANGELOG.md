# PR #114 final corrective changelog

Branch: `fix/script-ml-refusal-state` (worktree `C:\Users\Ibrahim\MalGuard-apk-route`).
Review-time status: PR #114 was open and unmerged against `main` at `2b445ae`.
Prior PR head: `d91bde0` (implementation `43072dd`).

Status update (verified from GitHub on 2026-12-17): PR #114 was merged into
`main` on 2026-12-17T02:13:45Z at merge commit
`65458ace2c81cfe07166449148e36a8134db16a1`. The findings and historical test
counts below describe the review-time snapshot and are unchanged.

This corrective pass addresses four review findings and re-checks CI. It adds no
model training, no feature/schema/threshold/weight change, no Intel or filename
allowlist, no Benign conversion and no generic IOC suppression.

## 1. Legacy report-only restoration never invents a class

**Defect:** `_restore_ml_governance` copied the enforcement-safe `prediction`
placeholder into `shadow_prediction` for legacy report-only rows, publishing a
benign model answer that was never recorded.

**Change:** `malguard/api/analysis_store.py`

- New `_legacy_shadow_class` precedence: explicit binary stored shadow →
  verified reconstruction from a positive-class score and a verified post-hoc
  threshold (`sidecar.threshold`, `provenance.threshold`) → unavailable with a
  fixed reason.
- Rejects non-binary stored shadows, non-finite/out-of-range scores and
  thresholds, and native-model rules.
- Writes the resolution back into `ml_governance` so governance, result fields
  and trace agree.
- `malguard/common/types.py` `MLResult` gains
  `shadow_prediction_source` and `shadow_prediction_unavailable_reason`
  (default `None`, backward compatible).
- `malguard/security_intelligence/explanations.py` `ModelExplanation` exposes
  `prediction_source` / `prediction_unavailable_reason`.
- `malguard/execution/executor.py` trace detail records the same source/reason
  and tolerates a `None` confidence.

**Reference record:** reconstructs `shadow_prediction=0` from `0.0275 < 0.4174`
with source `reconstructed_from_positive_class_score`; static risk stays 32.2
Medium.

**Tests:** `tests/unit/test_ml/test_report_only_consistency.py` — scenarios A–G
plus explicit-shadow, non-binary-shadow and API/explanation/trace agreement.

## 2. Certificate IOC classification requires provenance

**Defect:** `.crl`/`.cer`/`.der` suffixes or `crl.`/`crt.`/`ocsp.` host prefixes
were enough to claim confirmed certificate infrastructure; attacker hosts and
arbitrary paths could be silently trusted.

**Change:** `malguard/security_intelligence/ioc/extractor.py`

- `_pe_certificate_range` reads the bounded PE32/PE32+ SECURITY data-directory
  entry and returns the certificate-table byte span.
- `extract_from_bytes` passes that span to `extract_from_text`.
- `_url_tags(value, provenance=...)` returns:
  - confirmed `certificate_infrastructure` only for in-table, certificate-shaped
    URLs;
  - `potential_certificate_infrastructure` (still visible, informational) for
    certificate-shaped URLs without provenance;
  - `network` for arbitrary `.crl`/`.cer`/`.der` paths and attacker hosts.
- Original value, offset and `ioc:<origin>:<type>:<original_value>` reference are
  preserved; nothing is trimmed.

**Tests:** `tests/unit/test_security_intelligence/test_ioc_provenance.py` — 13
cases covering Sectigo/USERTrust, the Microsoft schema, attacker hosts,
arbitrary paths, generic URLs, ordinary-string vs verified-provenance copies, a
synthetic PE SECURITY directory, trailing delimiters, dedup and origin
separation. Full `test_security_intelligence` + `test_deobfuscation`: 193 passed.

## 3. Authenticode wording matches the measurement

**Defect:** `verified_publisher` was labeled **Verified publisher**, implying
chain trust and validity that are `not_evaluated`.

**Change:**

- `frontend/src/components/analysis/AuthenticodePanel.tsx` — label is
  **Digest-verified signer**; the explanation states the signature matches the
  digest and that chain trust and current validity were not evaluated.
- `malguard/report/generator.py` — same label and explanation in the PDF.
- Backend fields (`signature_verified`, `verified_publisher`,
  `chain_validation`, `timestamp_present`, `timestamp_verification`,
  `certificate_validity`) unchanged; no score change.

**Tests:** `tests/unit/test_report/test_authenticode_report.py` (valid/invalid
digest, chain `not_evaluated`, timestamp presence not validation);
`frontend/src/components/analysis/AuthenticodePanel.test.tsx`.

## 4. Documentation reconciled

- `docs/reports/PE_MODEL_ENFORCEMENT_CONSISTENCY.md` — replaces the old
  "backfills shadow from prediction" description with the verified precedence.
- `docs/reports/IOC_NORMALIZATION_REVIEW.md` — documents provenance-gated
  certificate classification.
- `docs/reports/PE_INSTALLER_RISK_CONTEXT_AUDIT.md`,
  `docs/reports/PE_RISK_POLICY_REVIEW.md` — update the signer label wording.

## 5. Unchanged

- Reference risk values: static 32.2 Medium (19.7 entropy + 12.5 imports),
  extended 19.32 Low.
- Enforcement/activation policy, thresholds, feature selection and model
  artifacts.
- CAPA stable error strings, ATT&CK `skipped_dependency_failed`, MISP
  `not_configured`.

## 6. Verification summary

- Focused corrective suites: 89 passed.
- Security-intelligence + deobfuscation: 193 passed.
- Frontend: 83 tests, typecheck, lint and build clean.
- `test_ml`: branch 2044 passed / 52 failed / 432 skipped; PR base `2b445ae`
  2101 passed / 11 failed / 402 skipped. 9 failures are shared baseline; 43 are
  worktree-only missing untracked artifacts; branch fixes 2 base failures.
- The ninth previously unexplained failure is a base failure reproduced on
  `2b445ae` (`test_capability_routing` "evidence C" assertion).
- CI on `d91bde0`: CI and CodeQL success; core shards 0–3 = 1469/1353/1618/1318
  passed, 0 failed, 463 skipped, 689 deselected.

Exact per-suite evidence and the ninth-failure resolution are in
`docs/reports/PR114_FINAL_TEST_RECONCILIATION.md`. No test was skipped, marked or
modified, and no ML artifact was changed to obtain these results.
