# MalGuard — Model Naming Standardization Report

**Date:** 2026-11-16
**Mission:** Unified AI/ML model naming and artifact refactoring
**Authorization:** Explicitly authorized by the project owner
**Scope:** Naming and repository organization only — no retraining, no
replacement, no threshold/calibration changes, no feature-schema changes, no
activation-state changes, no analyzer behavior changes, no git operations.

---

## Executive Summary

All production AI/ML model identifiers now follow one convention:

```
<file_type>_candidate_v<major>.<minor>.<patch>
```

Six canonical identifiers were renamed; three already conformed and were left
untouched. Every renamed artifact keeps the exact bytes of its original
(verified by SHA-256 against the pre-change snapshot), every renamed sidecar
differs only in its mandatory `name` field, and every serving reference in
production code and tests was updated. All nine production AI/ML routes remain
active and serve the same artifacts as before. Full regression runs show **no
new test failures** caused by the renames.

## The Naming Map

| Route | Before | After | State |
|---|---|---|---|
| Native Win32 PE | `win32_candidate` v0.3.0 | unchanged | Active |
| Native Win64 PE | `win64_candidate` v0.3.0 | unchanged | Active |
| Managed .NET PE | `candidate_c2` v0.1.0 | **`dotnet_candidate` v0.1.0** | Active (unchanged artifact, hash `6c1f6f39…`) |
| PDF | `pdf_malware_candidate` v0.3.0 | **`pdf_candidate` v0.3.0** | Active |
| Legacy Excel `.xls` | `legacy_excel_macro_robust_candidate` v0.3.0 | **`excel_candidate` v0.3.0** | Active |
| Legacy Word `.doc` | `legacy_word_macro_robust_candidate` v0.3.0 | **`word_candidate` v0.3.0** | Active |
| ELF | `ember_elf_candidate` v0.2.0 | **`elf_candidate` v0.2.0** | Active |
| APK | `apk_candidate` v0.3.0 | unchanged (already conforms) | Active (dedicated path) |
| SCRIPT / PowerShell | `script_candidate` v0.1.0 | **`powershell_candidate` v0.1.0** | Active (central `powershell` route) |

Complete machine-readable map: `experiments/model_naming_standardization/naming_map.json`.

## What Was Changed

1. **Registry models** — `models/candidate_c2_v0.1.0.*`,
   `models/pdf_malware_candidate_v0.3.0.*`,
   `models/legacy_excel_macro_robust_candidate_v0.3.0.*`,
   `models/legacy_word_macro_robust_candidate_v0.3.0.*` and
   `models/ember_elf_candidate_v0.2.0.*` were renamed to the canonical names
   (artifact + sidecar), with only the sidecar `name` field updated. The
   registry's `{name}_v{version}.json` filename invariant holds for every
   sidecar.
2. **The .NET binding** — `dotnet_hybrid_schema.py` now declares
   `compatible_models=("dotnet_candidate",)`. The model itself is untouched:
   same artifact bytes, 469-feature schema, threshold 0.05529586085077469,
   active state.
3. **SCRIPT/PowerShell** — renamed in place inside `exp-009-script-model/`
   (user decision): `powershell_candidate_v0.1.0.joblib` +
   `powershell_candidate_v0.1.0.sidecar.json`; the loader constants
   (`ARTIFACT_NAME`, `SIDECAR_NAME`) and every result label were updated. The
   artifact SHA-256 (`c362608873…`) is unchanged and still enforced. The
   historical `provenance.json` and `independent_audit/` were preserved
   verbatim.
4. **Provenance strings** — `compatibility.py` rationale text names the
   canonical identifiers while preserving dataset/training lineage with
   explicit "(formerly …)" notes.
5. **Schema/analyzer labels** — the ELF contract label and the ember-analyzer
   docstring now reference `elf_candidate` with lineage notes.
6. **Tests** — all references to old canonical names updated (19 files). Two
   premise-related corrections are documented below.
7. **Current tooling** — the script evaluator label and the ad-hoc artifact
   verification helpers point at the canonical paths.

## AI/ML Model Coverage Audit

**Updated 2026-11-17** (post PowerPoint v0.6.0 Full-Enforcement activation),
verified against the actual production code and **live probes** — executor
dispatch, registry, sidecars, dedicated APK/Script loaders, analyzer router
(see `experiments/model_naming_standardization/coverage_audit_2026-11-17.json`
and `coverage_audit_live.py`). This supersedes the 2026-11-16 audit, which
pre-dated the `.ppt` and OOXML PowerPoint ML routes (both were then listed as
static-only; both now have active, verified models).

> **2026-11-18 revision.** The `OOXML Word/Excel` and `OpenDocument` rows were
> removed from the AI/ML inventory below. Word/Excel OOXML packages are now
> served by four dedicated, active candidates (`docx_candidate`,
> `docm_candidate`, `xlsx_candidate`, `xlsm_candidate`; authoritative route
> inventory: `MALGUARD_OFFICE_DEDICATED_ROUTE_INVENTORY.md`). OpenDocument
> remains identified and statically analysed by `ODFAnalyzer`; it is not an ML
> route and has no candidate. The **Counts** table is retained as the
> 2026-11-17 snapshot over the original 17 routes; it is deliberately not
> recomputed from the shortened table.

### Counts

| Metric | Value |
|---|---|
| Total supported file-type routes | **17** |
| Routes with an active AI/ML model | **11** |
| Routes with an inactive / unreachable model | **0** |
| Static-only routes | **6** |
| Unsupported / unimplemented routes | **0** |
| **Exact routes without an active AI/ML model** | **6** |
| **AI/ML coverage** | **11 / 17 × 100 = 64.71 %** |

Counting rules applied: one route per distinct production analysis path; the
three PE architectures counted separately (Win32 / Win64 / managed .NET);
PowerShell and non-PowerShell script languages counted separately (the
language-eligibility gate makes them genuinely different paths); the OOXML
route split into PresentationML (ML-scored) and Word/Excel packages (ML
withheld by the package sniff); no model counted unless actually invoked by
the production path; static feature extraction never counted as ML; the
retired universal models, the displaced `pptx_candidate v0.5.0`, the
inactive `office_shared_candidate v0.3.0`, and the archived
`ember_elf_candidate v0.1.0` count as nothing (they serve no route or a route
already counted once). No activation state was changed by this audit.

### Route inventory

| File Type / Route | Current Analysis Method | Model Name | Model Status | AI/ML Coverage |
|---|---|---|---|---|
| PE native Win32 (I386) | Static PE features + ML | `win32_candidate v0.3.0` | Active (probe: PREDICT) | ✅ ML |
| PE native Win64 (AMD64) | Static EMBER PE features + ML | `win64_candidate v0.3.0` | Active | ✅ ML |
| PE managed .NET | Static PE + 96-feature dotnet hybrid + ML | `dotnet_candidate v0.1.0` | Active (schema defect documented) | ✅ ML |
| PDF | Static EMBER2024-PDF features + ML | `pdf_candidate v0.3.0` | Active | ✅ ML |
| ELF (.elf/.so) | Static EMBER2024-ELF features + ML | `elf_candidate v0.2.0` | Active | ✅ ML |
| APK (dedicated path) | apktool LAMDA features + dedicated loader XGBoost ML | `apk_candidate v0.3.0` (service, unregistered) | Active | ✅ ML |
| Script / PowerShell (.ps1) | Static 55-feature extractor + dedicated loader ML | `powershell_candidate v0.1.0` (central `powershell` route) | Active (live probe: ai_scored=true) | ✅ ML |
| Legacy Word (.doc) | Static document-malware features + ML | `word_candidate v0.3.0` | Active | ✅ ML |
| Legacy Excel (.xls) | Static document-malware features + ML | `excel_candidate v0.3.0` | Active | ✅ ML |
| Legacy PowerPoint (.ppt) | Static features + ML | `ppt_candidate v0.1.0` | Active (thr 0.941010) | ✅ ML |
| OOXML PresentationML (.pptx/.pptm) | Static pptx features + ML | `pptx_candidate v0.6.0` | **Active, Full Enforcement (2026-11-17)** | ✅ ML |
| Script / non-PowerShell (.bat/.cmd/.vbs/.js/.jse/.wsf) | Static analysis only (language gate; live probe: ai_scored=false) | — | Static-only | ❌ |
| RTF | Static analysis only | — | Static-only | ❌ |
| Windows Installer (.msi) | Static analysis only | — | Static-only | ❌ |
| Archives (.zip/.rar/.7z/.tar/.gz) | Static analysis only | — | Static-only | ❌ |

Verification highlights (live, 2026-11-17): PE subtype routing resolves
`win32_candidate v0.3.0` with outcome PREDICT; the legacy-office executor
branch dispatches `.doc`→Word model, `.xls`→Excel model, `.ppt`→dedicated
legacy-PPT model; the OOXML branch sniffs PresentationML and withholds
Word/Excel packages; the enforcement flag is read fail-closed from the
production sidecar (`pptx_candidate v0.6.0`: active + report_only=false,
sha prefix `9fd6055a7bf3198f`); a live `.ps1` probe is AI-scored while `.bat`
and `.js` probes complete static-only with `ai_scored=false`; the APK service
scores with the frozen XGBoost booster. Every route has an implemented static
analyzer (11 analyzer families wired in `AnalyzerRouter`; the `unknown`
format raises `FileTypeNotSupported` and is not a supported route), so no
supported route is unimplemented. Known defect (not affecting coverage
classification): `dotnet_candidate` and `win32_candidate` are both active on
`target=pe`; the dotnet schema mismatch is tracked in
`docs/reports/MALGUARD_REMAINING_ROUTE_READINESS_AUDIT.md` (P1).

### Routes still needing an AI/ML model (4)

1. Script non-PowerShell languages (.bat, .cmd, .vbs, .js, .jse, .wsf)
2. RTF
3. Windows Installer (.msi)
4. Archives (.zip, .rar, .7z, .tar, .gz)

These remain static-only by design (honest withholding, no fabricated
verdicts); activating ML for any of them is future work outside the
graduation-release scope (see `MALGUARD_REMAINING_ROUTE_READINESS_AUDIT.md`).

## Intentionally Preserved Historical Names

- `ember_elf_candidate v0.1.0` (models/, inactive) — archived superseded
  candidate.
- Universal `xgboost/lightgbm/random_forest v1.0` (models/, inactive) — the
  retired universal PE models; the m9.1 historical-metrics overlay and the m11
  protected-artifact digests are bound to these exact filenames and digests.
- `experiments/dotnet_candidate_v0.1.0` (archived research baseline) — keeps
  its historical name; the production `dotnet_candidate v0.1.0` is a different,
  hash-verified artifact.
- All other `experiments/` training artifacts, records and scripts; unit-test
  fixture models; APK preserved originals; exp-009 training records.

## Verification Results

- **Artifact integrity** — every renamed artifact's SHA-256 equals its
  original's; all untouched artifacts (win32, win64, universal trio, archived
  ELF v0.1.0, APK pair) are byte-identical to the pre-naming snapshot
  (`post_rename_verification.json`, 30/30 checks PASS).
- **Registry** — 11 models, 7 active (exactly the expected canonical set),
  all loadable, all sidecar names match filenames, all provenance hash
  bindings resolve, no old production filenames remain.
- **Routing** — managed .NET → `dotnet_candidate`, native I386 →
  `win32_candidate`, native AMD64 → `win64_candidate`, no universal fallback
  for any PE subtype.
- **Dedicated serving** — APK loader (thr 0.25) and PowerShell loader (active,
  thr 0.4617879934803036) work; a PowerShell upload scores end-to-end with
  `model=powershell_candidate_v0.1.0`.
- **Application smoke** (TestClient, isolated storage): PowerShell reaches
  `powershell_candidate_v0.1.0` (confidence 0.9841), PDF reaches
  `pdf_candidate`, AMD64 PE reaches `win64_candidate`, APK completes via the
  dedicated path. 4/4 pass.
- **Stale-reference sweep** — no references to the old canonical names remain
  in production code, tests, config or current tooling; the only remaining
  occurrence is the archived training module import
  (`scripts.ml.train_script_candidate`), preserved deliberately.

## Regression Testing (honest ledger)

Full runs: **unit 3832 passed / 49 failed / 43 skipped; integration 1155
passed / 29 failed / 1 skipped** — failure sets compared node-by-node against
the pre-rename baseline:

- **New failures caused by the renames: none.**
- Two tests were updated as a direct, documented consequence of the renames:
  - `test_cic_trap4phish_pipeline::test_production_artifacts_untouched` — its
    protection snapshot references the old ELF paths; the test now maps old →
    canonical paths, still asserting the artifact digests are identical and the
    renamed sidecar still binds its artifact. Passes.
  - `test_subtype_candidates` — the dashboard/report render case for the
    archived `dotnet_candidate v0.1.0` was relocated to the archived
    `win32_candidate v0.1.0`, because the approved rename makes the label
    `dotnet_candidate v0.1.0` resolve to the active production model (the
    archived baseline no longer has a unique citable identity). The active-set
    premise in the same file was also corrected to include the active .NET
    model (it had been failing since the 2026-11-15 activation for omitting
    it). Both now pass.
- All remaining unit (48) and integration (29) failures are pre-existing and
  were already documented in the 2026-11-15 activation evidence
  (`full_test_results.json` there), including the two activation-premise
  groups and the universal-retirement digest groups. One order-dependent
  integration flake (`test_win64_upload_reaches_active_production_model`)
  failed in the baseline and again here; `test_dotnet_upload_not_routed_to_win64`
  passed this run (same known order dependence).

No test was modified to hide a failure; no failure was deleted silently.

## Recovery

Out-of-tree backup: `D:\MalGuard-ResearchData\model_naming_backup\` contains
every pre-rename sidecar verbatim plus artifact digests and git state. To
revert a rename: restore the corresponding `sidecar_*.json` and artifact from
the backup to the old filename, then revert the reference edits recorded in
`reference_update_inventory.json`. No artifact bytes ever changed, so no model
rollback is required.

## Acceptance

All acceptance criteria are met: one consistent naming convention across
artifacts, sidecars, registry identifiers and serving references; bytes and
hashes preserved; all nine routes active and unchanged; no routing regressions;
historical evidence reproducible; complete map and report delivered.
