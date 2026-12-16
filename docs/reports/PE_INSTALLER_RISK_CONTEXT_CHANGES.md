# PE Installer Risk Context — Change Summary

Date: 2026-12-16
Branch: `fix/script-ml-refusal-state`
Base commit: `2b445ae02bdf338a288a46483234500fa6a4e8d9`
Implementation commit: `PENDING_HASH`

## 1. What changed

Reference case: `e3728b89-f042-4364-aae7-ad2382b6bffd`, signed Intel installer.
Static risk stays `32.2` (Medium), extended/diagnostic risk stays `19.32` (Low);
no weight, formula, threshold, feature or model change.

### PE context and wording

- `malguard/analyzers/pe/raw_record.py` — section entries now carry byte
  `offset`; the overlay carries `offset` and a byte-signature `container`
  (`7z`, `rar`, `zip`, `cab`, `msi`, `nsis`, `inno`, `installshield`).
  Authenticode adds `signature_verified`, `verified_publisher`,
  `chain_validation`, `timestamp_present`, `timestamp_verification`,
  `certificate_validity`, all measured or explicitly `not_evaluated`.
- `malguard/analyzers/pe/analyzer.py` — `pe_layout` and `authenticode` travel in
  the PE evidence sidecar (`pe_indicators`); model vector unchanged.
- `malguard/risk/engine.py` — context-aware entropy wording (signature state,
  overlay size/ratio/offset/entropy, recognized container), no exemption and no
  point subtraction; import factor renamed `Suspicious API Imports`, category
  `static_indicator`, wording states import presence rather than observed calls.
- `malguard/analyzers/pe/features.py` — a DLL-level match is dropped only when
  the same DLL has API-level matches (no double count). The reference count
  stays five (4 kernel32 APIs + advapi32 module) so the import score stays 12.5.
- `malguard/evidence/findings.py` — factor map renamed; limitations now describe
  the emitted `pe_layout`/`authenticode` context and that offsets are recorded
  there.
- `malguard/report/generator.py`, `frontend/src/components/analysis/AuthenticodePanel.tsx`,
  `frontend/src/lib/types.ts` — verified publisher, chain status, timestamp
  presence/validation and certificate validity are displayed as context only
  when the record carries them.

### Model governance consistency

- `malguard/ml/enforcement.py`, `malguard/ml/inference.py` — a report-only or
  ineligible decision sets `report_only=True` and preserves the model class in
  `shadow_prediction`.
- `malguard/api/analysis_store.py` — legacy restore derives report-only state
  from the effective mode/eligibility even when `report_only=false` was stored,
  and backfills the shadow class from the only recorded prediction.
- `malguard/security_intelligence/explanations.py` — `report_only` is derived
  from the effective governance facts before choosing the canonical prediction,
  so `prediction_status="advisory"` can no longer sit beside
  `report_only=false`. No model activation, selection or metric change.

### CAPA diagnostics

- `malguard/security_intelligence/capa/runner.py` — `CapaResult.diagnostics`
  holds exit code, bounded stdout/stderr excerpts (redacted host paths, 2,000
  character cap), timeout/output flags, binary availability and invocation
  basenames. The stable `capa exited with code N` string is unchanged.
- `malguard/security_intelligence/pipeline.py` — `EngineVerdict.diagnostics`
  carries them from both the direct and worker CAPA paths. ATT&CK stays
  `skipped_dependency_failed`; an unconfigured MISP is not a failure.

### IOC normalization

- `malguard/security_intelligence/ioc/extractor.py` — Microsoft
  `/smi/<year>/windows?settings` schema identifiers are excluded from URL IOCs;
  CRL/CPS/AIA endpoints are tagged `certificate_infrastructure` +
  `informational` instead of `network`.
- `malguard/security_intelligence/pipeline.py` — evidence keeps
  `indicator_value = original_value`; `raw_evidence_reference` uses the original
  value (a trailing `#` is no longer dropped by normalization); tags always
  include `ioc` and `informational`; duplicates use
  `(type, normalized_value, origin)`. No blind trimming.

## 2. Schema and migration status

- **No database migration and no schema version change.** The new Authenticode
  and PE-layout fields are stored inside existing JSON payloads
  (`observability.authenticode`, the PE `pe_indicators` evidence sidecar). The
  API schema already declares `authenticode: dict[str, Any] | None`, so new keys
  pass through.
- Existing analyses keep their stored findings and 12-key Authenticode record.
  The `Suspicious API Calls` label in old rows is not rewritten; new analyses use
  `Suspicious API Imports`.

## 3. Tests

Added:

- `tests/unit/test_analyzers/test_pe_risk_context.py` — signature/overlay
  context, import-vs-call wording, same-DLL suppression, pinned `32.2`
  (19.7 + 12.5) for the reference facts.
- `tests/unit/test_analyzers/test_pe_risk_scenario_matrix.py` — all 13 required
  scenarios plus the pinned `19.32` extended score; synthetic inputs only, no
  sample execution.
- `tests/unit/test_ml/test_authenticode_context.py` — digest-verified publisher,
  unevaluated chain/timestamp/validity, invalid digest and absent
  countersignature.
- `tests/unit/test_ml/test_report_only_consistency.py` — decision propagation,
  enforceable control case, legacy restore backfill.
- `tests/unit/test_security_intelligence/test_capa_diagnostics.py` — nonzero
  exit diagnostics, missing binary, successful exit/version.
- `tests/unit/test_security_intelligence/test_ioc_provenance.py` — schema
  identifier exclusion, certificate tagging, original-value provenance,
  equivalence-only dedup.

Updated intentionally: `test_coverage_and_pe_evidence.py` (new factor name,
per-module record count), `test_explanations.py` (advisory now implies
`report_only=true`), plus label-only updates in the risk/outcome/evidence tests.

## 4. Quality gates (run 2026-12-16)

| Gate | Result |
|------|--------|
| Focused regression set (22 files) | **255 passed, 4 skipped** |
| Broad backend set (analyzers, evidence, security-intelligence, report, execution, api, analysis-state; `test_ml` excluded, one known-baseline E2E deselected) | **1,882 passed, 4 skipped, 1 deselected** |
| Full earlier run including `test_ml` | 3,917 passed, 436 skipped; 53 failures confined to 9 model-artifact/registry test files and the pre-existing `test_bootstrap_reports_full_backend_derived_coverage` |
| Frontend `npm test` | **82 passed (14 files)** |
| Frontend `npm run typecheck` | clean |
| Frontend `npm run lint` | clean |
| Frontend `npm run build` | success |
| `ruff check` on changed files | no findings on added lines (pre-existing E501/F401 remain in untouched lines) |
| `mypy --python-version 3.12` on changed modules | no findings on added lines (pre-existing errors remain in untouched modules; the default 3.11 config cannot parse an installed dependency) |

Worktree note: 9 `test_ml` files fail here because untracked model/registry
artifacts are missing from this worktree; 8 of the same failures reproduce on
the clean main checkout at `2b445ae`, so they are environment state, not this
change. None of those files exercise a changed module.

## 5. Unresolved issues

- The reference installer bytes are not in this workspace, so the stored offsets
  and CAPA failure could not be re-measured or reproduced.
- CAPA exit code 1 cause remains unknown; diagnostics now make re-runs
  actionable.
- The reference analysis displays its historical 12-key Authenticode record and
  old factor label until it is re-analysed.
- DER-tail URL artifacts (`…RootR46.crl0`, `…RootR46.p7c0#`) are preserved as
  observed rather than trimmed; normalization cannot distinguish them safely.
