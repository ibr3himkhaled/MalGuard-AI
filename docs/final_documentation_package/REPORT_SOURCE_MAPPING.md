# MalGuard Final Project Report — Source Mapping and Update Guide

**Generated:** 2026-11-22
**Target report:** `I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Reviewed.docx`
**Packaged snapshot:** [`08_Other_Final_Deliverables/MalGuard_TM471B_PartB_Final_Reviewed.docx`](08_Other_Final_Deliverables/MalGuard_TM471B_PartB_Final_Reviewed.docx)
**Snapshot SHA-256:** `8bdfb74617ea06acbb6681277fc27c4f7191be03bc13385c7fb09706b4d6f5a2`
**Snapshot structure:** 438 paragraphs, 19 tables, six chapters; dated 2026-11-11.

This guide maps report sections to packaged evidence. It does **not** rewrite the report. The target on `I:` was never modified; all proposed changes are sentence- or row-level replacements to be applied by the author/supervisor on a fresh copy.

> **Unresolved provenance gap:** a newer `MalGuard_TM471B_PartB_Final_Updated.docx` exists on `I:`. It was never read, snapshotted or compared. Until it is inspected, do not assume the corrections below are still missing from the live document.

---

## 1. Status legend

| Status | Meaning |
|---|---|
| **READY** | Packaged evidence directly supports the section; no correction identified. |
| **READY WITH CORRECTIONS** | The evidence exists, but the current DOCX text is stale or incomplete. |
| **NEEDS EVIDENCE** | The claim is not backed by a packaged measurement. Measure it or remove it. |
| **NEEDS REVIEW** | The section or table may contain status claims that could not be verified from the text extraction. Inspect it. |
| **NO KNOWN CHANGE** | No conflict found in this audit. This is not a line-by-line content review. |

## 2. Section-by-section map

### Front matter

| Report section | Status | Packaged sources | Action |
|---|---|---|---|
| Abstract | READY WITH CORRECTIONS | [DOCX reconciliation §4.1](08_Other_Final_Deliverables/DOCX_RECONCILIATION.md), [route inventory](03_Architecture_and_Implementation/MALGUARD_FINAL_ROUTE_INVENTORY.md), [activation report](01_Project_Overview/MALGUARD_COMPLETE_AI_ML_PRODUCTION_ACTIVATION_REPORT.md) | Replace the five-model / no-OOXML / PowerShell-inactive sentence. Keep "all models remain experimental". |
| Declaration | NO KNOWN CHANGE | — | No product claim. |
| Table of Contents, List of Figures, List of Tables | REGENERATE | — | Update page numbers, captions, Table 5-2/5-3, and screenshots after edits. |
| Abbreviations | NEEDS REVIEW | — | Add any new terms introduced by corrections (e.g. OOXML subtype, report-only). |

### Chapter 1 — Introduction

| Report section | Status | Packaged sources | Action |
|---|---|---|---|
| 1.1 Problem Definition | NO KNOWN CHANGE | — | No model-status claim. |
| 1.2 Significance of the Problem | NO KNOWN CHANGE | — | No model-status claim. |
| 1.3 Project Objectives | READY WITH CORRECTIONS | [DOCX reconciliation §4.2](08_Other_Final_Deliverables/DOCX_RECONCILIATION.md), [route inventory](03_Architecture_and_Implementation/MALGUARD_FINAL_ROUTE_INVENTORY.md) | Rewrite Objective 3: name the serving inventory; docx/docm/xlsx/xlsm are report-only, not "no model"; PowerShell is active-experimental. |
| 1.4 Scope of the Project | READY WITH CORRECTIONS | [DOCX reconciliation §4.3, §4.8](08_Other_Final_Deliverables/DOCX_RECONCILIATION.md), [route inventory](03_Architecture_and_Implementation/MALGUARD_FINAL_ROUTE_INVENTORY.md) | Correct Table 1-1 rows for PDF, OOXML, legacy Office and scripts; replace the "PowerShell remains inactive" out-of-scope sentence. |
| 1.5 Project Methodology | READY WITH CORRECTIONS | [DOCX reconciliation §4.1–4.2](08_Other_Final_Deliverables/DOCX_RECONCILIATION.md) | Phase 4 says "trained five models"; Phase 5 says "PowerShell AI hardcoded inactive". Both are stale. |
| 1.6 Structure of the Report | NO KNOWN CHANGE | — | — |

### Chapter 2 — Literature Review

| Report section | Status | Packaged sources | Action |
|---|---|---|---|
| 2.1 Background (all subsections) | NO KNOWN CHANGE | — | Literature only. Check 2.1.10 does not repeat "no OOXML model exists". |
| 2.2 Related Projects | NO KNOWN CHANGE | — | External platforms only. |
| 2.3 Related Research | NO KNOWN CHANGE | — | External research only. |
| 2.4 Summary | NO KNOWN CHANGE | — | — |

### Chapter 3 — Requirements and Analysis

| Report section | Status | Packaged sources | Action |
|---|---|---|---|
| 3.1 Functional Requirements / Table 3-1 | NEEDS REVIEW | [route inventory](03_Architecture_and_Implementation/MALGUARD_FINAL_ROUTE_INVENTORY.md), [three-algorithm report](04_Machine_Learning/MALGUARD_THREE_ALGORITHM_ROUTE_COVERAGE_REPORT.md) | Inspect implementation-status tags. If the table says OOXML has no ML or PowerShell is inactive, apply the same corrections as Chapter 5. |
| 3.2 Non-Functional Requirements / Table 3-2 | NO KNOWN CHANGE | — | — |
| 3.3 System Analysis / Tables 3-3, 3-4 | NO KNOWN CHANGE | — | "PostgreSQL, Redis, Celery" is phrased as a deployment recommendation, not an implemented claim. Keep it that way. |
| 3.4 System Modeling / Figures 3-1–3-3 | NO KNOWN CHANGE | — | Diagrams remain structurally valid. |
| 3.5 Testing and Evaluation Plan / Table 3-5 | NEEDS EVIDENCE | [P2 baseline](06_Testing_and_Validation/MALGUARD_P2_TEST_BASELINE_CLEANUP_REPORT.md), [P5 readiness](01_Project_Overview/MALGUARD_P5_FINAL_RELEASE_READINESS_REPORT.md), [frontend test report](06_Testing_and_Validation/MALGUARD_FRONTEND_TEST_REPORT.md), [benchmark protocol](04_Machine_Learning/DETECTION_BENCHMARK_PROTOCOL.md) | Re-collect current test counts. Confirm the CI claim against `.github/workflows/ci.yml` (push to `main` and pull requests). The benchmark protocol is shipped but no end-to-end benchmark result exists. |
| 3.6 Summary | NO KNOWN CHANGE | — | — |

### Chapter 4 — Design, Implementation, and Testing

| Report section | Status | Packaged sources | Action |
|---|---|---|---|
| 4.1 Detailed Design | READY WITH CORRECTIONS | [frontend architecture](03_Architecture_and_Implementation/MALGUARD_FRONTEND_ARCHITECTURE_REPORT.md), [frontend transformation](02_Requirements_and_Design/MALGUARD_FRONTEND_TRANSFORMATION_REPORT.md) | The presentation layer is now React served by FastAPI, not Jinja2/HTMX. The Jinja templates remain only as a legacy fallback. |
| 4.2.1 Experimental Setup / Table 4-1 | NEEDS REVIEW | [P5 readiness](01_Project_Overview/MALGUARD_P5_FINAL_RELEASE_READINESS_REPORT.md), [environment configuration](07_User_and_Technical_Guides/ENVIRONMENT_CONFIGURATION.md) | Verify tool versions, Python version and hardware figures. |
| 4.2.2 Description of Datasets / Table 4-2 | READY WITH CORRECTIONS | [DOCX reconciliation §4.4–4.5](08_Other_Final_Deliverables/DOCX_RECONCILIATION.md), [dataset inventory](04_Machine_Learning/DATASET_INVENTORY.md), [dataset compatibility](04_Machine_Learning/DATASET_COMPATIBILITY.md), [dataset validation](04_Machine_Learning/DATASET_VALIDATION.md), [Office dedicated candidates](03_Architecture_and_Implementation/MALGUARD_OFFICE_DEDICATED_CANDIDATES_REPORT.md), [PowerPoint activation](04_Machine_Learning/MALGUARD_POWERPOINT_PRODUCTION_ACTIVATION_REPORT.md) | Replace "five active AI models". The claim that gaps "prevent training readiness for pptx/pptm" is false: pptx v0.6.0 is trained and enforced. Keep configured, present and validated datasets distinct. |
| 4.2.3 User Interface | READY WITH CORRECTIONS | [page inventory](03_Architecture_and_Implementation/MALGUARD_FRONTEND_PAGE_INVENTORY.md), [frontend architecture](03_Architecture_and_Implementation/MALGUARD_FRONTEND_ARCHITECTURE_REPORT.md), [visual redesign](02_Requirements_and_Design/MALGUARD_COMPLETE_VISUAL_REDESIGN_REPORT.md) | Replace the Jinja/HTMX/five-view description and Figures 4-2–4-4 with current React console screenshots. |
| 4.2.4 Application | READY WITH CORRECTIONS | [intelligent model selection](03_Architecture_and_Implementation/MALGUARD_INTELLIGENT_MODEL_SELECTION_REPORT.md), [route inventory](03_Architecture_and_Implementation/MALGUARD_FINAL_ROUTE_INVENTORY.md), [cyber-intel implementation](03_Architecture_and_Implementation/MALGUARD_CYBERSECURITY_INTELLIGENCE_IMPLEMENTATION_REPORT.md) | Registry/inference text still says "no OOXML-trained model" and "loads the active model"; both are stale. Per-route selection now resolves the candidate. Add cyber-intel only if the supervisor approves the scope expansion. |
| 4.2.5 Testing Approach | NEEDS EVIDENCE | [P2 baseline](06_Testing_and_Validation/MALGUARD_P2_TEST_BASELINE_CLEANUP_REPORT.md), [P5 readiness](01_Project_Overview/MALGUARD_P5_FINAL_RELEASE_READINESS_REPORT.md) | Replace the 230-module / 4,392-case figure with a current, reproducible count. |
| 4.3.1 Unit Testing | NEEDS EVIDENCE | P2, P5 | Record current pass/fail/skip counts and the exact command. |
| 4.3.2 Integration Testing | NEEDS EVIDENCE | P5, [detection pipeline audit](03_Architecture_and_Implementation/DETECTION_PIPELINE_AUDIT.md) | Record the current integration run. |
| 4.3.3 Functional Testing | READY WITH CORRECTIONS | [live GUI acceptance](06_Testing_and_Validation/LIVE_GUI_ACCEPTANCE_REPORT.md), [real-file validation](06_Testing_and_Validation/REAL_FILE_VALIDATION_REPORT.md) | Evidence exists for the old UI. Re-run against the React console if the section describes the current interface. |
| 4.3.4 Security Testing | NO KNOWN CHANGE | [security docs](05_Security_and_Analysis/), [security limitations](05_Security_and_Analysis/SECURITY_LIMITATIONS.md) | Keep the no-sandbox limitation explicit. |
| 4.3.5 GUI Testing | NEEDS EVIDENCE | [frontend test report](06_Testing_and_Validation/MALGUARD_FRONTEND_TEST_REPORT.md) | Use the 2026-11-21 frontend test evidence, not the old Jinja browser verification. |
| 4.3.6 API Testing | NEEDS REVIEW | — | Confirm the endpoint list still matches the current API. |
| 4.3.7 ML Inference Testing | READY WITH CORRECTIONS | [three-algorithm report](04_Machine_Learning/MALGUARD_THREE_ALGORITHM_ROUTE_COVERAGE_REPORT.md), [P5 readiness](01_Project_Overview/MALGUARD_P5_FINAL_RELEASE_READINESS_REPORT.md) | If the section states a model count, use the current route/candidate inventory, not five. |
| 4.3.8 Regression Testing | NEEDS EVIDENCE | P2, P5 | P5 records 15 pre-existing Stage C failures, not a fully green repository. State the scope honestly. |
| 4.4 Summary | NEEDS REVIEW | — | Re-read after the edits above. |

### Chapter 5 — Results and Discussion

| Report section | Status | Packaged sources | Action |
|---|---|---|---|
| 5.1.1 Implemented Capabilities / Table 5-1 | READY WITH CORRECTIONS | [DOCX reconciliation §4.8–4.10](08_Other_Final_Deliverables/DOCX_RECONCILIATION.md), [route inventory](03_Architecture_and_Implementation/MALGUARD_FINAL_ROUTE_INVENTORY.md), [cyber-intel implementation](03_Architecture_and_Implementation/MALGUARD_CYBERSECURITY_INTELLIGENCE_IMPLEMENTATION_REPORT.md) | Distinguish full enforcement from report-only. Add the security-intelligence layer only with supervisor approval. |
| 5.1.2 Model Integration Results / Table 5-2 | READY WITH CORRECTIONS | [DOCX reconciliation §4.6, §4.10](08_Other_Final_Deliverables/DOCX_RECONCILIATION.md), [route inventory](03_Architecture_and_Implementation/MALGUARD_FINAL_ROUTE_INVENTORY.md) | Replace the five-model inventory; mark PowerShell active-experimental; add word/excel/ppt/pptx/dotnet/PDF; mark Universal inactive. |
| 5.1.3 Static Analysis Findings | NO KNOWN CHANGE | [DOCX reconciliation §3](08_Other_Final_Deliverables/DOCX_RECONCILIATION.md) | Risk weights and the PowerShell threshold were verified correct. |
| 5.1.4 GUI Implementation | READY WITH CORRECTIONS | [frontend test report](06_Testing_and_Validation/MALGUARD_FRONTEND_TEST_REPORT.md), [page inventory](03_Architecture_and_Implementation/MALGUARD_FRONTEND_PAGE_INVENTORY.md) | Describe the React console; refresh screenshots. |
| 5.2 Goals Achieved / Table 5-3 | READY WITH CORRECTIONS | [DOCX reconciliation §4.11](08_Other_Final_Deliverables/DOCX_RECONCILIATION.md) | Update the AI-integration and PowerShell-gate rows. |
| 5.3.1 Enhancements and Future Features | READY WITH CORRECTIONS | [DOCX reconciliation §5](08_Other_Final_Deliverables/DOCX_RECONCILIATION.md), [three-algorithm report](04_Machine_Learning/MALGUARD_THREE_ALGORITHM_ROUTE_COVERAGE_REPORT.md), [cyber-intel implementation](03_Architecture_and_Implementation/MALGUARD_CYBERSECURITY_INTELLIGENCE_IMPLEMENTATION_REPORT.md) | Remove items already delivered (PowerPoint model, dedicated OOXML candidates, PDF model, per-route algorithm selection, cyber-intel). Keep genuinely open work. |
| 5.3.2 Limitations and Incomplete Work | READY WITH CORRECTIONS | [Office dedicated candidates](03_Architecture_and_Implementation/MALGUARD_OFFICE_DEDICATED_CANDIDATES_REPORT.md), [PowerPoint benign validation](04_Machine_Learning/MALGUARD_POWERPOINT_BENIGN_MACRO_VALIDATION_REPORT.md), [calibration status](04_Machine_Learning/CALIBRATION_STATUS.md) | "No benign macro samples exist" is false. "Only 18 malicious PowerPoint samples" is outdated. Keep the true limitations: no ablation, no adversarial evaluation, no drift monitoring, insufficient benign macro diversity. |
| 5.4 Social and Ethical Implications | NO KNOWN CHANGE | — | No model-status claim. |
| 5.5 Summary | NEEDS REVIEW | — | Re-read after the edits above. |

### Chapter 6 — Conclusions

| Report section | Status | Packaged sources | Action |
|---|---|---|---|
| 6.1 Summary of the Work | READY WITH CORRECTIONS | [route inventory](03_Architecture_and_Implementation/MALGUARD_FINAL_ROUTE_INVENTORY.md), [activation report](01_Project_Overview/MALGUARD_COMPLETE_AI_ML_PRODUCTION_ACTIVATION_REPORT.md) | The summary repeats the five-model inventory. Correct it. |
| 6.2 Main Contributions | READY WITH CORRECTIONS | [defense readiness](01_Project_Overview/MALGUARD_GRADUATION_DEFENSE_READINESS_REPORT.md), [cyber-intel implementation](03_Architecture_and_Implementation/MALGUARD_CYBERSECURITY_INTELLIGENCE_IMPLEMENTATION_REPORT.md) | Add only claims the supervisor approves and the evidence supports. Do not inflate. |
| References | NEEDS REVIEW | — | Add citations for any newly added claims (YARA, capa, STIX, MISP, algorithm comparison). |
| Arabic abstract | READY WITH CORRECTIONS | Same as Abstract | Mirror the English corrections exactly. |

### Tables that need direct inspection

The text extraction does not include table cells. These tables must be opened in Word and checked against the same rules:

| Table | Why |
|---|---|
| Table 1-1 (formats and capabilities) | PDF/OOXML/legacy/script AI status. |
| Table 3-1 (functional requirements) | Possible per-format implementation-status tags. |
| Table 4-2 (dataset inventory) | "Five active models" and dataset-gap claims. |
| Table 5-1 (implemented capabilities) | Per-format AI status. |
| Table 5-2 (model integration) | Full model inventory. |
| Table 5-3 (objective assessment) | AI-integration and PowerShell rows. |
| Tables 16–18 in `DOCX_RECONCILIATION.md` numbering | Capability, model inventory and objectives tables. |

## 3. Conflicts and outdated information

| ID | Conflict | Authoritative resolution |
|---|---|---|
| C1 | DOCX: "five experimental AI models (Win32, Win64, ELF, Universal, APK)". | The serving registry is larger: native PE (Win32/Win64), .NET, ELF, APK, PDF, legacy Word/Excel/PowerPoint, PowerPoint OOXML, PowerShell, plus report-only docx/docm/xlsx/xlsm, MSI and five archive formats. See [route inventory](03_Architecture_and_Implementation/MALGUARD_FINAL_ROUTE_INVENTORY.md) and [three-algorithm report](04_Machine_Learning/MALGUARD_THREE_ALGORITHM_ROUTE_COVERAGE_REPORT.md). |
| C2 | DOCX: "no OOXML-trained model exists" / "OOXML static-only". | Dedicated docx/docm/xlsx/xlsm candidates exist and are active **report-only**; their scores do not drive the verdict. pptx/pptm are full enforcement. See [Office dedicated candidates](03_Architecture_and_Implementation/MALGUARD_OFFICE_DEDICATED_CANDIDATES_REPORT.md). |
| C3 | DOCX: PowerShell model "hardcoded inactive" / "no inference path exists". | PowerShell is active-experimental, language-gated, and labelled experimental. See [script activation report](04_Machine_Learning/SCRIPT_V0_3_0_FINAL_E2E_AND_ACTIVATION_REPORT.md). |
| C4 | DOCX: PDF served by Universal v1.0. | PDF is served by `pdf_candidate v0.3.0`; Universal is inactive. See [PDF pipeline report](04_Machine_Learning/MALGUARD_DEDICATED_PDF_PIPELINE_AND_MODEL_ENHANCEMENT_REPORT.md). |
| C5 | DOCX: legacy Office has no AI model. | `.doc` → word v0.3.0, `.xls` → excel v0.3.0, `.ppt` → ppt v0.1.0, all active. See [legacy Office integration report](04_Machine_Learning/MALGUARD_FINAL_OFFICE_MODELS_INTEGRATION_REPORT.md). |
| C6 | Route inventory says `xlsx_candidate` is **full enforcement**. | The sidecar `models/xlsx_candidate_v0.1.0.json` says `report_only: true`, `previous_mode: full_enforcement`, reason "moved from full enforcement to active report-only by configuration change". The sidecar is ground truth. |
| C7 | Route inventory says "23 sidecars". | That count predates the 54 unified candidates added by the 2026-11-21 three-algorithm work. Use the [three-algorithm report](04_Machine_Learning/MALGUARD_THREE_ALGORITHM_ROUTE_COVERAGE_REPORT.md) for the current matrix. |
| C8 | `DOCX_RECONCILIATION.md` guardrail: "No ML claim for DOCX/DOCM/XLSX/XLSM". | Superseded on 2026-11-18. The correct guardrail is: these four are active **report-only**; do not claim their scores drive the verdict, and do not claim full enforcement for docx/docm/xlsm. |
| C9 | DOCX: Jinja2/HTMX interface, five views. | Production console is React, served by FastAPI, with the Jinja templates as a legacy fallback. See [frontend architecture](03_Architecture_and_Implementation/MALGUARD_FRONTEND_ARCHITECTURE_REPORT.md). |
| C10 | DOCX: "230 test modules containing 4,392 test cases" and "runs on every commit". | No packaged report records 4,392 cases. P5 records 1,732 passed / 0 failed / 74 skipped / 1 xfailed in `tests/unit/test_ml`, plus 15 pre-existing Stage C failures elsewhere. Re-collect before citing. CI does run on pushes to `main` and pull requests. |
| C11 | DOCX: "No benign .docm/.xlsm/.pptm samples exist in any accessible dataset." | False. The Office campaign selected 3 benign DOCM and 20 benign XLSM rows; the PowerPoint campaign collected 37 unique benign macro-enabled files and used 17 as an independent holdout. The corpus is still far below target, but it is not absent. |
| C12 | DOCX: "Only 18 malicious PowerPoint samples". | Outdated. `pptx_candidate v0.6.0` used 47 independent verified malicious samples (recall 0.830), plus the curated training corpus. |
| C13 | DOCX Table 17: Universal "Active Yes". | Universal is inactive and serves no traffic. |
| C14 | DOCX Table 17: APK SHA `ee9cd1f4…`. | That is the pre-parity-fix artifact. The active artifact is `fef1fe35…`; the original is preserved under `experiments/apk_candidate/v030/`. |
| C15 | DOCX: "planned 87-feature OOXML training schema remains untrained". | Dedicated OOXML models were trained on 43/44-feature schemas. The 87-feature plan is historical. |
| C16 | DOCX: PowerPoint model absent. | `pptx_candidate v0.6.0` is active at full enforcement, threshold 0.9958878221541306, 62 features. |

## 4. Missing evidence

These gaps cannot be closed from the packaged documents alone:

1. **The newer `_Final_Updated.docx`.** It may already contain some corrections. Read it before editing the reviewed file, and record its SHA-256.
2. **Current whole-repository test counts.** The DOCX figure is unverified. Re-run the suites and record command, commit/worktree state, pass/fail/skip counts, and the 15 known Stage C failures if they remain.
3. **Current React console screenshots** for Figures 4-2, 4-3 and 4-4. The packaged DOCX screenshots show the old Jinja interface.
4. **Supervisor approval** for every model-status wording change, especially the report-only/full-enforcement distinction and any new cyber-intelligence claims.
5. **A defensible false-positive statement for `pptx_candidate v0.6.0`.** The only independent benign evidence is 0/17 false positives; the 95% upper confidence bound is about 18.4%. There is no <1% proof.
6. **Calibration evidence for most models.** See [calibration status](04_Machine_Learning/CALIBRATION_STATUS.md). Do not describe probabilities as calibrated.
7. **Ablation, adversarial and drift evidence.** These were not performed and should remain stated limitations.
8. **An executed end-to-end detection benchmark.** The protocol and manifest format are shipped, but no benchmark result is recorded. Do not present the protocol as a result.
9. **Enforcement evidence for archive and MSI models.** All five archive candidates and MSI v0.2.0 are report-only; none drives the verdict.
10. **PDF export of the corrected report.** The established COM export workflow was not run on a corrected copy.
11. **A decision on scope.** The cyber-intelligence layer and the three-algorithm selection work postdate the reviewed DOCX. Adding them is a scope decision for the supervisor, not an automatic correction.

## 5. Claims that must not be made

- "Five models" as the current serving inventory.
- "No OOXML-trained model exists" or "OOXML is static-only by design".
- "The PowerShell model is inactive / hardcoded inactive / never invoked".
- "Universal serves PDF production traffic" or "Universal is active".
- "Legacy Office has no AI model".
- "No benign macro-enabled samples exist in any accessible dataset".
- "Only 18 malicious PowerPoint samples" as the current corpus.
- "4,392 test cases" without a fresh, reproducible count.
- Any claim that `pptx_candidate v0.6.0` proves a false-positive rate below 1%.
- Any claim that report-only models (docx/docm/xlsx/xlsm, MSI, archives) drive the verdict.
- Any claim that archive or MSI models are at full enforcement.
- Any behavioral, dynamic, sandbox, memory-forensics or network-behavior analysis capability.
- Any claim that an inactive model (Universal, `ember_elf`, `office_shared`, historical pptx) serves production traffic.
- Any statement that APK or PowerShell results are non-experimental.
- Any statement that a configured dataset is present or validated. See [dataset inventory](04_Machine_Learning/DATASET_INVENTORY.md).

## 6. Recommended update procedure

1. Read the newer `_Final_Updated.docx` on `I:` first; diff it against the snapshot before deciding what remains to change.
2. Work on a **fresh copy**. Keep the reviewed original and the snapshot untouched.
3. Apply sentence- and row-level replacements only. Preserve the university template, TOC fields, merged cells and glyph checkmarks.
4. After saving, verify the paragraph/table counts (438/19 in the snapshot) and the non-ASCII glyph inventory.
5. Re-run the stale-claim scan for `five`, `Universal`, `PowerShell`, `no OOXML`, `inactive`, `Jinja`, `4,392`.
6. Update the TOC, lists, captions and screenshots.
7. Re-export the PDF with the established COM workflow, not a generic converter.
8. Record the new file's SHA-256 next to this mapping.
9. Do not touch any other file on `I:`.
