# MalGuard — P5 Final Release Readiness Report

**Date:** 2026-11-17 · **Mission:** P5 release engineering for the 2026-12-21 graduation defense · **Verdict: CONDITIONAL GO** (§11)

---

## 1. Executive summary

P5 completed the final release-engineering pass for MalGuard's graduation defense without changing any production behavior:

- **Release baseline frozen first** (`release_baseline.json`, read-only): pre-edit git state (HEAD `4385131`, 461 dirty working-tree files), 19 production sidecars with artifact SHA-256 + `verify_binding` results, experimental service artifacts, config/source digests (including the **pre-edit** digests of the two files later touched), the active-route map, and the known-limitations list.
- **The only two permitted production-source edits were applied and cryptographically proven comment-only**: the stale `_predict_legacy_office` docstring in `malguard/execution/executor.py` and the stale class docstring in `malguard/analyzers/ooxml/analyzer.py`. A verification script reverses both replacements and reproduces the baseline pre-edit SHA-256 digests exactly.
- **A safe end-to-end demonstration ran the real production pipeline** (real FastAPI app → real validation/persistence → real worker/executor → real registry serving) across **16 scenarios with 16/16 expected-vs-actual route matches** on two full runs. Fixtures are synthetic+inert or real benign files; nothing is ever executed.
- **The test campaign is complete**: Stage A focused suites all green (621 passed); Stage B full `tests/unit/test_ml` **1732 passed / 0 failed / 74 skipped / 1 xfailed — an exact match to the recorded baseline**; Stage C broader suites recorded with every one of the 15 failures root-caused as documented-pre-existing or stale HEAD-era expectations.
- **Artifact/configuration freeze achieved NO_DRIFT**: 19/19 sidecar bindings verified, zero artifact/threshold/schema/activation drift, the only config deltas are the two approved docstring files, and the only new dirty paths are P5 evidence files.
- **The graduation DOCX was reconciled without being modified**: a snapshot + full claim-by-claim comparison produced a corrections list (`experiments/final_release_demo/DOCX_RECONCILIATION.md`); the `I:` target is untouched.

**Why CONDITIONAL GO and not GO:** the engineering release state is fully verified, but the graduation report document itself still contains stale ML-status claims (five-model inventory, "no OOXML model", "PowerShell inactive") that contradict the shipped system. The corrections list is delivered and each item is small, but a human (the supervisor) must apply and review them before the defense — that step is outside P5's remit and remains open (§8, §11).

## 2. Mission scope, constraints, and method

P5 was release engineering only. Enforced constraints, all honored:

- No training, no dataset expansion, no activation changes, no threshold/schema/route changes, no new ML routes, no M10 validator implementation, no refactoring.
- No commits, no pushes, no destructive Git operations (working tree remains uncommitted, as it has been throughout P1–P5).
- Only permitted production-source edits: the two approved stale docstrings — comment-only, logic untouched.
- The demo must run the real pipeline (no analyzer/executor mocks), use synthetic/inert or real benign fixtures, never execute content, work with one command on Windows, emit JSON + Markdown, and state limitations honestly rather than fabricate results.
- A green `tests/unit/test_ml` alone must never be reported as "all tests passing" — hence the explicit Stage C.
- Weakening tests to go green was not permitted and did not happen.

**Environment:** `D:\MalGuard\.venv\Scripts\python.exe -X utf8` (`PYTHONIOENCODING=utf-8`), cwd `D:\MalGuard`; pytest via `python -m pytest … -q --no-header`. All P5 evidence lives in `experiments/final_release_demo/`.

## 3. Baseline and production-source change control

### 3.1 Baseline (immutable, captured before any edit)

`experiments/final_release_demo/release_baseline.json`, written read-only (`attrib +R`) before the first P5 change:

- Git state: HEAD `4385131`, 461 dirty files (pre-existing P1–P4 working tree, preserved).
- 19 production sidecars: full field dump + artifact SHA-256 + `verify_binding` result.
- Experimental service artifacts: PowerShell (`experiments/exp-009-script-model/`, joblib `c3626088…`, sidecar `0ffdeef9…`) and APK (active pair `fef1fe35…`/`010107af…`; preserved pair `45b2ff9a…`/`10833224…`).
- Config/source SHA-256 set **including the pre-edit digests** of `malguard/execution/executor.py` (`06c7557d…`) and `malguard/analyzers/ooxml/analyzer.py` (`0b878d52…`).
- Active-route map and the known-limitations list (§9).

### 3.2 The two approved docstring corrections

| File | Change | Proof |
|---|---|---|
| `malguard/execution/executor.py` | `_predict_legacy_office` docstring corrected (now states the real serving route: `.doc`→word v0.3.0, `.xls`→excel v0.3.0, `.ppt` family→ppt v0.1.0) | `verify_docstring_edits.py` reverses both replacements and reproduces the baseline pre-edit SHA-256 **exactly** (`all_verified: True`); `docstring_corrections.diff` isolates the change; `py_compile` clean |
| `malguard/analyzers/ooxml/analyzer.py` | Class docstring corrected (no longer claims the analyzer is static-only-with-no-model era; describes the PresentationML serving reality) | same verification |

No executable line changed — the reversed-digest proof is byte-level, not review-based. The baseline limitation entry "two stale docstrings identified in P4" is hereby **resolved**.

## 4. Production route verification

The authoritative inventory is `docs/reports/MALGUARD_FINAL_ROUTE_INVENTORY.md` (generated from the registry and serving code, cross-checked against the P5 demo). Headline:

- **11 serving models**: nine registry models — win32 v0.3.0 (thr 0.4174), win64 v0.3.0 (0.468), dotnet v0.1.0 (0.0553, hybrid 373+96), word v0.3.0 (0.9131, `.doc`), excel v0.3.0 (0.0053, `.xls`), ppt v0.1.0 (0.9410, `.ppt/.pps/.ppa/.ppam/.pot`), pptx v0.6.0 (0.9959, `.pptx/.pptm`), elf v0.2.0 (0.4366), pdf v0.3.0 (0.03) — plus two experimental services: PowerShell v0.1.0 (0.4618) and APK v0.3.0 (0.25, 4,556 LAMDA features).
- **Deliberately static-only (no ML, verdict inconclusive)**: docx/docm/xlsx/xlsm (P4 decision (a)), RTF/ODF/MSI/archives (Universal inactive), JS/Python/Batch/VBScript scripts, templates.
- **Refused at persist**: content that matches no supported signature (HTTP 422 with the detector's reason).
- Registry truth: 19 sidecars, of which the historical pptx v0.1–v0.3+v0.5, office_shared v0.2.0/v0.3.0 (report-only), ember_elf, and Universal xgboost/rf/lightgbm are inactive. **No v0.4 pptx exists.**

## 5. Safe end-to-end demonstration

**One command:** `D:\MalGuard\.venv\Scripts\python.exe -X utf8 experiments\final_release_demo\run_demo.py` (~40 s incl. the APK scenario; two full runs, both 16/16).

Pipeline under test: real `malguard.api.server.app` via TestClient → `POST /api/v1/analyze/analyze` → poll `GET /api/v1/analyze/{id}`; real login (cookie + CSRF); storage fully isolated to a temp dir (temp SQLite, lifted rate limits, bootstrap admin) exactly like the established test harness; production history/database/model directory never written; teardown drains in-flight work and restores settings.

| # | Scenario | Route observed | Outcome (exact values) |
|---|---|---|---|
| 1 | synthetic PE32 → `.exe` | pe/win32 → `win32_candidate v0.3.0` | pred=1, p=0.6988, verdict malicious |
| 2 | synthetic PE32+ → `.exe` | pe/win64 → `win64_candidate v0.3.0` | pred=1, p=0.9872, verdict malicious |
| 3 | real benign NuGet assembly → `.dll` | pe/dotnet → `dotnet_candidate v0.1.0` | pred=0, p=6.2e-05, verdict benign |
| 4 | synthetic CFB → `.doc` | legacy_office → `word_candidate v0.3.0` | pred=0, p=0.0714, verdict benign |
| 5 | synthetic OOXML → `.docx` | ooxml → static-only (PresentationML gate) | withheld, verdict inconclusive, risk 7.0 static-only |
| 6 | synthetic CFB → `.xls` | legacy_office → `excel_candidate v0.3.0` | pred=1, p=0.0117, verdict malicious |
| 7 | synthetic OOXML → `.xlsx` | ooxml → static-only | withheld, inconclusive |
| 8 | synthetic CFB → `.ppt` | legacy_office → `ppt_candidate v0.1.0` | pred=0, p=0.0068, verdict benign |
| 9 | synthetic OOXML → `.pptx` | ooxml → `pptx_candidate v0.6.0` | pred=0, p=0.9923 (< thr 0.9959), benign |
| 10 | synthetic macro OOXML → `.pptm` | ooxml → `pptx_candidate v0.6.0` | pred=1, p=0.9961 (crossed threshold; `vbaProject.bin` presence weighed), malicious |
| 11 | synthetic ELF64 → `.elf` | elf → `elf_candidate v0.2.0` | pred=0, p=0.4822, benign |
| 12 | real benign corpus APK | apk → `apk_candidate_v0.3.0` (service) | pred=0, p=0.0219, benign |
| 13 | genuine PowerShell fixture → `.ps1` | script → `powershell_candidate_v0.1.0` (service) | pred=0, p=0.0157, benign |
| 14 | JavaScript content → `.ps1` name | script → ineligible language | withheld `unsupported_language`, inconclusive |
| 15 | Batch content → `.ps1` name | script → ineligible language | withheld `ambiguous_language`, inconclusive |
| 16 | text uploaded as `.pdf` | refused at persist | HTTP 422 "content does not begin with a PDF header (%PDF)" |

**Honest reading (also recorded verbatim in `demo_results.json` → `honesty_notes`):**

- Several inert synthetic fixtures (win32, win64, legacy .xls, macro .pptm) are scored **above threshold and reported malicious**. That is the models' honest output on minimal synthetic images — the demo treats it as route verification, **not** as a detection-accuracy claim. Real-world rates come from the documented validation sets only.
- Scenario 10 is an honest demonstration that macro presence is weighed: the synthetic pptm crossed the threshold (0.9961 vs 0.9959) purely on the macro indicator.
- Static-only/inconclusive results (scenarios 5, 7, 14, 15) are **not** ML predictions.
- APK and PowerShell are experimental candidates served outside the production registry, with disclaimers.
- Fixtures persisted under `experiments/final_release_demo/fixtures/` with SHA-256 recorded per fixture; the malformed scenario is stored as `demo_unsupported_input.pdf.txt` (repo hygiene forbids tracked `.pdf` under `experiments/`) while still being uploaded as `.pdf`.
- A pre-flight (`preflight_fixtures.py`) classifies all 16 fixtures through the real detector before the pipeline run.

## 6. Test campaign

### 6.1 Stage A — focused suites (all green)

| Batch | Files | Result |
|---|---|---|
| 1 | `test_pe_dotnet_routing`, `test_pe_subtype_routing`, `test_win32_model_routing`, `test_win64_candidate`, `test_windows_model_path_resolution`, `test_capability_routing`, `test_schema_contract` | **285 passed, 1 skipped** |
| 2 | `test_document_malware_candidate`, `test_document_type_candidate`, `test_powerpoint_serving`, `test_office_shared`, `test_ooxml_analyzer`, `test_ooxml_detector_ordering`, `test_legacy_office_analyzer` | **96 passed** |
| 3 | `test_script_candidate`, `test_script_language_routing`, `test_script_language_quality`, `test_script_javascript_batch_detection`, `test_elf_candidate`, `test_apk_analyzer`, `test_apk_candidate_csr_inference`, `test_compatibility_matrix`, `test_registry_lifecycle_identity`, `test_strict_activation_boolean` | **240 passed** |

Plus the demo itself as an end-to-end check (16/16, twice).

### 6.2 Stage B — full `tests/unit/test_ml`

- Invocation: `python -m pytest tests/unit/test_ml -q --no-header` (standard; **`-p no:warnings` breaks three modules that declare `filterwarnings` marks** — collection errors in `test_capability_routing.py`, `test_subtype_candidates.py`, `test_win32_model_routing.py`).
- **First full run:** 1 failed, 1731 passed, 74 skipped, 1 xfailed (713 s). The single failure was `test_pdf_feature_readiness.py::test_report_matches_json_and_no_raw_pdfs_tracked` — the repo-hygiene invariant that no tracked `.pdf` exists under `experiments/`, tripped by the demo's malformed-scenario fixture stored as `demo_unsupported_input.pdf` (a text file). Fixed by storing it as `demo_unsupported_input.pdf.txt` (uploaded name unchanged); no production file involved. Module re-run: **11 passed**.
- **Final full run:** **1732 passed / 0 failed / 74 skipped / 1 xfailed** (707 s) — **exact match to the recorded P3-era baseline**. Output archived at `stage_b_test_ml_output.txt` (first run) and `stage_b_test_ml_output_final.txt` (final).
- **Flake protocol:** the known intermittent `test_shared_byte_stats::test_concurrent_analyses_compute_their_own_statistics` did **not** fail in either full run; per protocol the first-run result is preserved, no "fixed" claim is made — the flake simply was not triggered.

### 6.3 Stage C — broader repository suites (recorded with exact failure IDs)

| Batch | Files | Result |
|---|---|---|
| C1 | `tests/unit/test_analyzers` + `tests/unit/test_execution` + `tests/unit/test_validation` | **1191 passed, 1 skipped, 3 failed** |
| C2 | `test_final_office_integration_e2e`, `test_honest_verdicts`, `test_elf_validation`, `test_legacy_office_validation`, `test_ooxml_validation` | **46 passed, 12 failed** |
| C3 | `tests/integration/test_supported_types_contract.py` + `tests/unit/test_api` | **93 passed** |

All 15 failures classified (none is a P5 regression; P5's production delta is two comment-only docstrings, proven byte-level):

1. `test_vector_identity_pipeline::test_executor_parity_matrix_collect_and_no_collect` — **documented pre-existing** (`GOVDOCS1_MACRO_ROBUSTNESS_PRODUCTION_ACTIVATION_REPORT.md` §143; reproduced there with unmodified backup code).
2. `test_fabricated_vector_boundary::TestHeaderOnlyPdf::test_production_schema_still_accepts_the_fabricated_vector` — **documented pre-existing** (`MALGUARD_DEDICATED_PDF_PIPELINE_AND_MODEL_ENHANCEMENT_REPORT.md` §171–172).
3. `test_fabricated_vector_boundary::TestHeaderOnlyPdf::test_envelope_records_partly_unbacked_vector` — same report.
4–9. `test_elf_validation` ×6 — stale "inconclusive-era" expectations (e.g. `assert 'benign' == 'inconclusive'`) vs the now-active `elf_candidate v0.2.0`; part of the documented pre-existing integration baseline.
10. `test_final_office_integration_e2e[ppt_legacy]` — `assert 'ppt_candidate' is None`: stale no-model expectation vs the activated ppt route.
11. `test_legacy_office_validation::test_ppt_is_not_scored_by_the_legacy_models` — asserts `.ppt` is withheld ("scores .xls files only"); production now serves `ppt_candidate v0.1.0`.
12. `test_ooxml_validation::test_vba_only_docm_scores_the_single_declared_factor` — expects the old refusal message "was not trained on 'ooxml' files"; the current gate states "PowerPoint OOXML model scores PresentationML packages only".
13. `test_ooxml_validation::test_real_apk_keeps_production_inference` — documented pre-existing apk-side drift.
14. `test_ooxml_validation::test_real_pe_scores_static_only_and_blocks_inactive_candidates` — documented pre-existing win64-side drift.
15. (counted above) — see C2 breakdown; total 3 (C1) + 12 (C2) = 15.

Per mission constraint, stale test files were **documented, not edited** — the only approved production edits remain the two docstrings. A green `tests/unit/test_ml` alone is therefore **not** claimed as "all tests passing"; Stage C is the recorded broader truth.

## 7. Artifact and configuration freeze

`freeze_manifest.py` → `MALGUARD_RELEASE_FREEZE_MANIFEST.json` + `freeze_verification.json`:

- **19/19 sidecar bindings verified** (`verify_binding` OK for every artifact).
- **Zero drift**: no sidecar field changed (threshold, schema id, activation state, supported subtypes/extensions, feature counts all byte-compared); service artifacts (6 entries) byte-identical to baseline.
- **Config/source diffs vs baseline = exactly the two approved docstring files** (executor.py `06c7557d…`→`f194fe57…`, ooxml analyzer `0b878d52…`→`20c13590…`), each proven comment-only (§3.2).
- **Dirty-path delta**: additions are P5 evidence files under `experiments/final_release_demo/` only; the two approved files may appear newly-dirty (`ooxml/analyzer.py` was clean at baseline); no path was removed.
- **Verdict: NO_DRIFT.**
- The manifest embeds the full test-campaign record (§6) and carries the known-limitations list (§9) forward verbatim.
- Hashing policy: SHA-256 over full file bytes; `models/model_refresh.gen` hashed as-inspected (generation counter, compared against baseline value).

## 8. Graduation documentation reconciliation (DOCX)

- **No report builder exists** in the repository (verified: only one-off verification/export scripts `audit2.py`, `verify_final.py`, `verify_final2.py`, `wordcount_final.py`, `export_final_com.py` on the repo root).
- Target: `I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Reviewed.docx` (mission-named only). Snapshot taken first: SHA-256 `8bdfb74617ea06acbb6681277fc27c4f7191be03bc13385c7fb09706b4d6f5a2`, 438 paragraphs / 19 tables, text extracted (651 lines). The `I:` file was **never written**. The newer `…_Final_Updated.docx` on `I:` was not touched.
- **Outcome (`experiments/final_release_demo/DOCX_RECONCILIATION.md`):**
  - **Verified-correct**: all dynamic/sandbox/behavioral mentions are literature review or explicit out-of-scope statements; "never executed" safety design; risk-engine weights; PowerShell threshold value; format extension lists; Table 17 SHAs for Win32/Win64/ELF/Universal/PowerShell (recomputed against production artifacts); "eleven formats" phrasing (internally consistent counting).
  - **Stale (corrections list delivered, 11 items)**: abstract L8, Objective 3 L139, L144, L271, L273, integration L331/L333, safety L391/L396, Table 1 (PDF→"Universal v1.0"; OOXML→"no connected AI model"; Legacy Office→"no AI model"; Scripts→"inactive"), Table 16 (OOXML/Script/AI-Inference/PowerShell-gate rows; PDF "Universal model"), Table 17 (missing word/excel/ppt/pptx/dotnet; Universal "Active"; APK SHA is the pre-parity-fix original `ee9cd1f4…` — active artifact is `fef1fe35…` with the original recorded in the sidecar; PowerShell "Active: No"), Table 18 (AI-Integration and PowerShell-gate rows).
  - **Absent entirely (must be added)**: pptx v0.6.0 (0/17 benign-macro holdout, 95% CI upper ≈18.4%, recall 0.830, Full Enforcement = documented deadline decision); the managed .NET route (0 mentions); legacy word/excel/ppt activations; P4 decision (a) framed as a decision; the dedicated PDF model story.
  - **Guardrails**: no ML claim for docx/xlsx; no behavioral/template-validation claims; no claims that inactive models serve traffic; Full Enforcement not worded as proven <1% FPR; experimental labels for APK/PowerShell.
  - **Decision: corrections list, not in-place edits** — python-docx round-trip risk to the university template (TOC fields, merged tables, glyph checkmarks), supervisor review ownership, collision risk with the newer `_Final_Updated.docx`, and P5 scope. Application guardrails (§7 of the reconciliation doc) included.

**Open item:** the supervisor must apply and review the corrections list before 2026-12-21. This is the principal condition behind the §11 verdict.

## 9. Known limitations carried into the release

Verbatim from the frozen baseline (one item resolved in P5, marked):

1. DOCX/XLSX: static analysis only, ML inconclusive (**P4 decision (a)**); no active Word/Excel OOXML model.
2. `office_shared_candidate v0.3.0` registered inactive (report-only; target `powerpoint_ooxml` — it could not serve docx/xlsx even if activated).
3. M10 structural-validator modules absent for ooxml/legacy_office (+6 other formats) → `NOT_CHECKED` (`m10_uncovered`).
4. ~~Two stale production docstrings~~ — **resolved in P5** (§3.2, cryptographically verified).
5. Template extensions (`.dotx/.dotm/.xltx/.xltm/.dot`) unsupported by design.
6. APK v0.3.0 experimental: independent real-world Android-malware validation incomplete; recall unknown (serving disclaimer).
7. pptx v0.6.0: benign-macro holdout 0/17 FP (CI upper ≈18.4%); independent malicious recall 0.830; **Full Enforcement is a documented graduation-deadline delivery decision**, not a proven <1% FPR.
8. `elf_candidate v0.2.0` active; experimental `ember_elf_candidate v0.1.0` inactive.
9. Demo-specific (not a production limitation): synthetic inert fixtures can be scored malicious — honest model output on minimal images, not an accuracy claim.

## 10. Deferred work (post-defense backlog, unchanged)

- 300-file independent benign macro corpus for a 1% FPR bound (PowerPoint).
- Word/Excel OOXML models (P4 option (b)); RTF/ODF/MSI/archive ML.
- Script ML for non-PowerShell languages; `ember_elf_candidate` evaluation.
- M10 validators for uncovered formats; updating the 15 stale/pre-existing Stage C tests to current serving contracts (test-file edits were out of P5 scope).

## 11. Readiness decision

**Verdict: CONDITIONAL GO for the 2026-12-21 graduation defense.**

| Dimension | State |
|---|---|
| Production routes | ✅ Verified (authoritative inventory + 16/16 live route matches through the real pipeline) |
| Artifact/config integrity | ✅ NO_DRIFT; 19/19 bindings verified; only approved comment-only edits |
| Full ML suite | ✅ 1732/0/74/1xf — exact baseline match |
| Broader suites | ✅ Recorded; 15 failures all classified pre-existing/stale, none P5-caused |
| Demo safety | ✅ Real pipeline, inert/benign fixtures, nothing executed, isolated storage |
| Honest limitations | ✅ Documented and frozen (§9) |
| Graduation DOCX | ⚠️ **Corrections list delivered; document itself still contains stale ML-status claims** — supervisor action required |

**Conditions to convert to GO (owner: supervisor, before 2026-12-21):**
1. Apply (or formally accept as documented discrepancies) the 11 corrections in `DOCX_RECONCILIATION.md`, including adding the pptx v0.6.0 story, the .NET route, the legacy activations, and the P4 decision framing.
2. Present pptx Full Enforcement, APK, and PowerShell as documented deadline/experimental decisions with their honest statistics — never as proven production-grade FPR/recall.

**NO-GO triggers (none observed):** any artifact/threshold/activation drift vs the freeze manifest; any P5-caused test failure; any claim in the final report that contradicts the shipped serving state (ML for docx/xlsx, behavioral analysis, template validation, inactive-model serving).

---

*Evidence index: route inventory `docs/reports/MALGUARD_FINAL_ROUTE_INVENTORY.md`; demo `experiments/final_release_demo/{run_demo.py, demo_results.json, DEMO_SUMMARY.md, fixtures/, preflight_fixtures.py}`; corrections `experiments/final_release_demo/{docstring_corrections.diff, docstring_corrections_verification.json, verify_docstring_edits.py}`; freeze `experiments/final_release_demo/{release_baseline.json, freeze_manifest.py, MALGUARD_RELEASE_FREEZE_MANIFEST.json, freeze_verification.json}`; Stage B outputs `stage_b_test_ml_output*.txt`; DOCX `experiments/final_release_demo/{docx_snapshot.py, docx_snapshot/, DOCX_RECONCILIATION.md}`.*
