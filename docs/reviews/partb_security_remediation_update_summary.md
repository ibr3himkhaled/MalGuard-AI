# Part B Report Update — Security Remediation Summary

**Date:** 2026-11-30  
**Baseline:** `docs/final_documentation_package/08_Other_Final_Deliverables/MalGuard_TM471B_PartB_Final_Reviewed.docx`  
**Deliverable:** `docs/final_documentation_package/08_Other_Final_Deliverables/MalGuard_TM471B_PartB_SECURITY_REMEDIATION_UPDATED.docx`

## Naming and scope

- The exact requested filename `MalGuard_TM471B_PartB_VISUALS_FINAL_v3-adffc634 (1).docx` is not present in the repository.
- The authoritative available baseline is `MalGuard_TM471B_PartB_Final_Reviewed.docx`; it was copied and edited only on the new filename. The original remains unchanged.
- A newer `MalGuard_TM471B_PartB_Final_Updated.docx` is referenced in `REPORT_SOURCE_MAPPING.md` as living on `I:\Graduation Project Report\`, but that path is not readable here, so its contents were not reconciled.
- No application source, API contract, dependency, database model, model artifact, or Git state was changed.

## What changed in the report

| Location | Change made |
|---|---|
| Abstract | Replaced stale “five models / no OOXML model / PowerShell inactive” claims with the reviewed-baseline versus current-inventory distinction and noted focused-only validation. |
| Chapter 1 | Corrected objective and scope language: fifteen serving models in the current inventory, report-only/enforcing separation, language-gated PowerShell, static-only handling for other scripts, and process isolation explicitly not an OS sandbox. |
| Chapter 2 | Added the ML-to-verdict boundary: report-only predictions no longer create analyst-facing suspicious verdicts. |
| Chapter 3 | Integrated request-local sanitized SI uploads, deny-by-default route policy, fail-closed token scopes, supervised enrichment/APK framing, content-based archive routing, custody qualifications, and focused validation counts. |
| Chapter 4 | Recorded least-privilege YARA and ownership checks, evidence-gated capability promotion with its partial status, corrected frontend behavior, and exact testing scope. |
| Chapter 5 | Kept the reviewed five-model table as a historical snapshot, added current subtype-specific OOXML routing, and inserted two retained-limitation bullets covering security/forensics and ML/data gaps. |
| Chapter 6 | Updated achievements and safety discussion, retained parser-containment and evidence caveats, and narrowed the conclusion: remediation closes reviewed defects but does not establish production hardening or detection accuracy. |
| Arabic summary | Added the same model-inventory, OOXML-routing, PowerShell-gating, remediation and focused-validation qualifications. |

No standalone remediation chapter was added. Academic tone, chapter order, section headings, references, headers/footers and page-number fields were preserved.

## Tables and figures

- All **19 tables** and **8 embedded figures** were retained.
- Figure captions are unchanged. No replacement figure was invented; the existing diagrams/screenshots remain generic and pre-remediation.
- Table 5-2 is now captioned **“Table 5-2: Model Integration Status (Reviewed Five-Model Snapshot)”** so the old figures are not presented as current inventory.
- Selected table cells were updated where they asserted stale model, security, validation or requirements status.
- TOC, List of Figures, List of Tables and `PAGE` fields were refreshed in Word on the copy only. Word normalized `document.xml`, footnotes/endnotes, settings and document properties; all `word/media/*` parts are byte-identical to the baseline.

## Validation recorded in the report

| Check | Result |
|---|---|
| Focused regression suite | **107 passed**, **5 subtests passed** |
| Authorization integration | **200 passed** |
| Route policy inventory | **157 endpoints**, **0 policy gaps**, **0 bare duplicate registrations** |
| Later static policy review | **150 policy-relevant routes**, **0 gaps** (different scope from the inventory count) |
| `py_compile` | **236 files**, **0 failures** |
| New regressions | Observed RED before fixes and GREEN after fixes |
| Full MalGuard suite | **Not rerun**; no full-suite success is claimed |

The counts validate the remediation snapshot only. They do not establish detection accuracy, calibration, false-positive rates, production readiness, sandbox containment or zero vulnerabilities.

## Limitations deliberately preserved

- No OS sandbox; worker pool provides process-level supervision only. A native parser exploit may run with service privileges.
- `apktool` extraction is not sufficiently hardened.
- Worker payloads reuse the existing **32 MiB** frame cap; there is no separate IOC/capa budget.
- Retention is disabled unless configured; startup cleanup grace can temporarily leave fresh orphan files.
- Rate limiting is per process, so effective limits multiply across workers/replicas.
- `case_analyses.analysis_id` has no foreign key; historical orphan links remain possible.
- Older custody histories can be incomplete because only available durable evidence can be replayed.
- Capability promotion now requires an evidence reference, but existence/digest verification is partial; YARA rollback remains a no-op.
- Models are experimental and uncalibrated; no live MISP is configured; RTF and ODF model paths are retired.
- Benign macro-enabled corpus gaps, unavailable CIC-Trap4Phish/MOD²SAD datasets, and limited malicious PowerPoint evidence remain unresolved.

## Unresolved inconsistencies

1. Requested source filename is absent; the reviewed baseline was used instead.
2. The newer `_Final_Updated.docx` cannot be read from `I:\`; provenance after the reviewed copy is incomplete.
3. The baseline has no paragraph or heading literally named **Appendix A**; the Arabic summary remains the final appendix-like section.
4. Principal review mentions **29 embedded media items**, but the available baseline contains **8** media/drawings; the difference was not reconciled.
5. `DOCX_RECONCILIATION.md` describes Word/Excel OOXML as static-only by decision, while the final route inventory lists dedicated docx/docm/xlsx/xlsm candidates. The report now points to the current inventory and labels the old table historical.
6. Endpoint counts differ by scope: **157** from the route inventory versus **150** from the later static policy review. Both are reported rather than merged.
7. Full-suite success and final-configuration end-to-end ablation remain unverified for this remediation snapshot.

## Integrity checks performed

- Baseline SHA-256 before and after editing: `8BDFB74617EA06ACBB6681277FC27C4F7191BE03BC13385C7FB09706B4D6F5A2`.
- Baseline size: `1,153,743` bytes; unchanged.
- Updated DOCX SHA-256: `129EC0D2D446E3A5474AFDD335704043D9D01BB61FE369A6453B2FC89FD30F90`.
- Updated DOCX size: `1,157,824` bytes.
- Word COM opened and saved the updated copy: **78 pages**, **19 tables**, **8 inline shapes**; TOC/fields refreshed; PDF preview exported.
- Structural checks: body paragraphs **438 → 440** (two retained-limitation bullets added), tables **19 → 19**, drawings **8 → 8**, sections **2 → 2**, status glyphs preserved, stale full-suite/model claims removed, six chapters and References present, Arabic summary present.
- PDF geometry check found **0** text blocks outside page bounds. No figure or table was added or removed.
- Git: no commit, push, staging, reset, clean, restore, checkout or stash was performed.
