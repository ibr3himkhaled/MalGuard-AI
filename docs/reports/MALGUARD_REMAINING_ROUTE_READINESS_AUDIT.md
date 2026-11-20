# MalGuard Remaining-Route Readiness Audit & Prioritized Plan

**Date:** 2026-11-17 · **Read-only audit** (no route modified) · Deadline 2026-12-21 (34 days)

**Status (2026-11-17):** P1–P5 all resolved. P5 release engineering complete (final readiness verdict: **CONDITIONAL GO** — see `docs/reports/MALGUARD_P5_FINAL_RELEASE_READINESS_REPORT.md`; the one open condition is supervisor application of the DOCX corrections list).

## 1. Route inventory (production registry, verified 2026-11-17)

| Format / analyzer | Active model | Mode | State |
|---|---|---|---|
| PE — win32 | `win32_candidate v0.3.0` | Full enforcement | subtype-gated (declares `win32` only) |
| PE — dotnet | `dotnet_candidate v0.1.0` | Full enforcement | subtype-gated (declares `dotnet` only); **P1 routing fix applied 2026-11-17** |
| PE — win64 | `win64_candidate v0.3.0` | Full enforcement | artifact present; one stale test expects it *not* staged |
| ELF | `elf_candidate v0.2.0` | Full enforcement | OK (`ember_elf_candidate v0.1.0` inactive) |
| PDF | `pdf_candidate v0.3.0` | Full enforcement | OK |
| Legacy Excel (.xls) | `excel_candidate v0.3.0` | Full enforcement | OK (P4-verified: `.xls`-only serving gate) |
| Legacy Word | `word_candidate v0.3.0` | Full enforcement | OK |
| Legacy PowerPoint | `ppt_candidate v0.1.0` | Full enforcement | OK |
| PowerPoint OOXML | `pptx_candidate v0.6.0` | **Full Enforcement (2026-11-17)** | validated to shadow bar; limitations documented |
| OOXML word/xl (docx/docm/xlsx/xlsm) | none (deliberate; `office_shared_candidate v0.3.0` inactive, targets `powerpoint_ooxml`) | - | **resolved — decision (a)**: static-analysis-only, ML inconclusive (see `MALGUARD_P4_DOCX_XLSX_COVERAGE_AUDIT.md`) |
| APK | APK v0.3.0 static inference service (no registry model) | static-ML service | experimental; works |
| Script | `powershell_candidate v0.1.0` (SCRIPT candidate) | Full enforcement (PowerShell-eligible) | **P3 resolved** — 5 baseline failures fixed |
| Universal (RTF, ODF, MSI, ARCHIVE, UNKNOWN) | `universal` models all inactive (xgboost/rf/lightgbm v1.0) | — | **static-analysis-only**; ML withheld → inconclusive |

## 2. Known failing tests (verified unrelated to PowerPoint)

1. `test_pe_universal_isolation` ×2 — PE/dotnet gate: `dotnet_candidate v0.1.0`
   intercepts PE uploads with a 469-feature schema while the analyzer supplies
   396 (missing `clr_*` etc.). Root cause: two `pe`-target models active at
   once; the subtype gate does not prevent dotnet from serving generic win32
   PE.
2. `test_script_language_quality/routing` ×5 — script language detector and
   eligibility rules (powershell/js/batch) fail their assertions.
3. `test_subtype_candidates::test_the_production_models_are_unchanged_by_this_sprint`
   — hardcoded expected model set predates the PowerPoint/Word routes (lists
   even `ppt_candidate v0.1.0` as unexpected). Test data is stale.
4. `test_win64_candidate::test_sidecar_is_inactive_and_experimental` — expects
   the win64 artifact NOT to exist in production; it was staged by an earlier
   sprint that never updated this test.

## 3. Prioritized execution plan (fits ≤34 days; defense 2026-12-21)

Priority = defense importance × security impact × completeness ÷ regression risk ÷ effort.

### P1 — PE/dotnet double-activation fix (≈1–2 days, high security impact)
- **RESOLVED 2026-11-17.** Investigation (see
  `docs/reports/MALGUARD_PE_DOTNET_ROUTING_FIX_REPORT.md`) showed the
  routing itself was already subtype-gated and mutually exclusive; the
  failures were stale pre-activation test expectations plus an
  un-contexted schema refusal. Fix: pre-inference schema validation at the
  routing layer with the routing reason attached
  (`malguard/ml/inference.py::_score_with`); stale tests updated with
  rationale; new focused suite `test_pe_dotnet_routing.py` (24/24 PASS with
  the isolation suite). Real managed .NET files verified scoring end-to-end
  through `dotnet_candidate v0.1.0`. Artifact bytes unchanged.

### P2 — Stale test-baseline repairs (≈1 day, low risk, de-noises CI)
- **RESOLVED 2026-11-17.** All in-scope stale expectations corrected with
  documented rationale (see
  `docs/reports/MALGUARD_P2_TEST_BASELINE_CLEANUP_REPORT.md`):
  `test_subtype_candidates` now asserts the intended-route map via
  `ModelRegistry.get_active_for_analyzer` + no-stray-actives + universal
  isolation; `test_win64_candidate` asserts production artifact integrity
  (digest matches provenance `8d9e49f0…`, sidecar active) instead of
  non-existence; `test_pe_sprint3` retains the no-universal-routing
  invariant in its strengthened `UNSUPPORTED_SUBTYPE` form;
  `test_pe_sprint5` asserts `verify()` tamper detection via the
  `target_analyzer` problem; `test_pdf_malware_schema` leak check now
  verifies Git tracking (0 tracked .pdf/.npy) instead of disk existence.
  Production artifacts byte-identical; the 5 script-language failures
  remain, reserved for P3.
- **Final suite result (2026-11-17): 1713 passed / 5 failed / 74 skipped.**
  Failure names compared against the 10-failure post-P1 baseline: the 5
  in-scope P2 failures are resolved, the only 5 remaining are exactly the
  P3-reserved script-language set, and 0 new failures were introduced.

### P3 — Script route detector fixes (≈2–4 days, medium impact)
- **RESOLVED 2026-11-17.** Root causes (see
  `docs/reports/MALGUARD_P3_SCRIPT_LANGUAGE_DETECTION_REPORT.md`): (a) the
  extension hint in `detect_script_type` was applied unconditionally, so a
  `.ps1` name could make Batch/JS content report as PowerShell on +0.1
  alone — fixed to a content-evidence-gated tie-breaker; (b) PowerShell was
  detectable on the generic verb-noun marker alone (prose false positives)
  — generic-only evidence now disqualified; (c) duplicate `vbscript`
  marker-set key merged; (d) two `test_script_language_quality` tests still
  encoded the pre-activation contract (`model_inactive`) while the
  `powershell_candidate v0.1.0` champion is intentionally active — updated
  to the active contract with the estimator called exactly once for
  eligible PowerShell. Frozen feature extraction untouched (model inputs
  byte-stable); `SCRIPT_AI_ELIGIBLE_LANGUAGES` not widened. Focused suites
  112/112 + 274/274 (script/schema/extractor) pass; PE/.NET 24/24;
  PowerPoint serving 7/7, fallback LEGACY_PATHS_OK.
- **Final suite result (2026-11-17): 1732 passed / 0 failed / 74 skipped /
  1 xfailed** (re-run B; run A immediately prior had the same 5 P3 fixes
  plus one non-reproducing `test_shared_byte_stats` concurrency flake —
  documented in the P3 report §6). All five P3 baseline failures resolved;
  zero failures remain in `tests/unit/test_ml`.

### P4 — docx/xlsx OOXML gap decision (≈2–3 days or a documented deferral)
- **RESOLVED 2026-11-17 — decision (a).** Read-only audit complete; full
  evidence in `docs/reports/MALGUARD_P4_DOCX_XLSX_COVERAGE_AUDIT.md`.
  `office_shared_candidate v0.3.0` stays registered **inactive** (report-only;
  its target analyzer is `powerpoint_ooxml`, so it could not serve docx/xlsx
  even if activated). Verified live: docx/docm/xlsx/xlsm are identified and
  statically analysed (bounded OPC package walk, 28-key static vector) while
  the serving branch withholds them from ML via the PresentationML sniff —
  verdict inconclusive, static features still risk-scored. Graduation report
  updated: three stale Office claims corrected plus one adjacent stale ELF
  claim. Legacy `.doc`/`.xls`/`.ppt` and `.pptx`/`.pptm` routes verified
  unchanged; 9 artifact hashes byte-identical before/after; 234 focused Office
  tests pass; PowerPoint serving 7/7, fallback LEGACY_PATHS_OK. Zero
  production-code changes. Option (b) is recorded as post-defense future work.

### P5 — Release engineering (≈3–5 days, must-do before 2026-12-21)
- **RESOLVED 2026-11-17.** Full evidence in
  `docs/reports/MALGUARD_P5_FINAL_RELEASE_READINESS_REPORT.md` and
  `experiments/final_release_demo/`. Completed:
  - Immutable release baseline (`release_baseline.json`, read-only) with
    19/19 sidecar artifact bindings verified.
  - The two approved stale production docstrings corrected and proven
    comment-only (reversed-digest verification reproduces the baseline
    pre-edit SHA-256 exactly); zero other production changes.
  - Safe end-to-end demo of the real pipeline (`run_demo.py`): 16 scenarios,
    **16/16 expected-vs-actual route matches** (two full runs), synthetic/inert
    or real benign fixtures only, isolated storage, JSON+MD outputs.
  - Test campaign: Stage A focused suites all green (621 passed);
    Stage B full `tests/unit/test_ml` **1732 passed / 0 failed / 74 skipped /
    1 xfailed — exact baseline match** (the one first-run failure was a demo
    fixture-naming trip of the no-tracked-`.pdf` hygiene invariant, fixed in
    the demo only); Stage C broader suites recorded with all 15 failures
    classified pre-existing/stale (exact IDs in the readiness report §6.3).
  - Artifact/configuration freeze: **NO_DRIFT**
    (`MALGUARD_RELEASE_FREEZE_MANIFEST.json`); only config deltas are the two
    approved docstring files.
  - Authoritative route inventory:
    `docs/reports/MALGUARD_FINAL_ROUTE_INVENTORY.md`.
  - DOCX reconciliation: snapshot + claim-by-claim comparison → corrections
    list (`experiments/final_release_demo/DOCX_RECONCILIATION.md`); the `I:`
    target was not modified.
  - **Verdict: CONDITIONAL GO** — open condition: supervisor applies the DOCX
    corrections list before 2026-12-21.

### Explicitly deferred (post-defense future work)
- 300-file independent benign macro corpus for a 1% FPR bound (PowerPoint).
- Word/Excel OOXML (docx/xlsx — P4 decision (a)), RTF/ODF/MSI/ARCHIVE ML
  models (currently static-only; building datasets for
  these is out of scope for the remaining window).
- Script ML for non-PowerShell languages (JS/Batch stay static-inference-only);
  `ember_elf_candidate` evaluation.

## 4. Rationale

- P1 first because a silently inconclusive PE route is the largest real
  security hole and its fix is small and well-understood.
- P2 next because it is cheap and makes all remaining CI failures meaningful.
- P3 restores a working script route that is already deployed and demoed.
- P4/P5 are documentation/demo work that directly serves the defense.
- Nothing above requires retraining or new data collection; total ≈ 9–15
  working days, leaving margin before 2026-12-21.
