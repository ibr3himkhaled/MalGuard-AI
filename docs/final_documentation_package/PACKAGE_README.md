# MalGuard Final Documentation Package

**Generated:** 2026-11-22
**Source repository:** `D:\MalGuard`
**Package root:** `docs/final_documentation_package/`
**Archive:** `MalGuard_Final_Documentation_Package.zip` (in this folder; the archive does not contain itself)

---

## 1. What this package is

A curated, self-contained set of the documents that describe the **current** MalGuard system and support updating the Final Project Report. Every packaged file is a byte-for-byte copy of an original repository file; nothing was rewritten, moved or deleted.

It contains:

- the authoritative release, architecture, ML, security and testing evidence;
- the reviewed Final Project Report snapshot and its corrections list;
- clearly labelled drafts and historical references where they are needed for traceability;
- an index, a machine-readable manifest, a discovery inventory, and a report source map.

It does **not** contain the report rewrite. `REPORT_SOURCE_MAPPING.md` tells you which report sections each document supports and which claims still need evidence.

## 2. Counts

**127 packaged documents** — FINAL 83, DRAFT 17, REFERENCE 27.

| Category | FINAL | DRAFT | REFERENCE | Total |
|---|---:|---:|---:|---:|
| `01_Project_Overview` | 3 | 0 | 3 | 6 |
| `02_Requirements_and_Design` | 4 | 14 | 5 | 23 |
| `03_Architecture_and_Implementation` | 15 | 0 | 0 | 15 |
| `04_Machine_Learning` | 26 | 1 | 3 | 30 |
| `05_Security_and_Analysis` | 9 | 0 | 2 | 11 |
| `06_Testing_and_Validation` | 8 | 0 | 8 | 16 |
| `07_User_and_Technical_Guides` | 4 | 1 | 6 | 11 |
| `08_Other_Final_Deliverables` | 14 | 1 | 0 | 15 |
| **Total** | **83** | **17** | **27** | **127** |

The discovery sweep found **540 candidate documents**: FINAL 83, DRAFT 22, REFERENCE 435. The 413 documents not packaged are listed with their paths and reasons in `DISCOVERY_INVENTORY.json`; most are historical sprint reports, route-specific evidence, generated samples, or vendored material.

## 3. Classification rules

| Label | Meaning |
|---|---|
| **FINAL** | Selected authoritative document for the current system or for a completed piece of work. Safe to cite, subject to the conflicts listed in `REPORT_SOURCE_MAPPING.md`. |
| **DRAFT** | Incomplete, superseded, or working document. Do not cite as final. Includes the full report draft, design specs, implementation plans, and the stale repository README. |
| **REFERENCE** | Complete but historical or supporting. Useful for chronology and provenance, not the current authority. |

When two documents covered the same ground, the most recent verified version was selected as FINAL and the older one was labelled REFERENCE. Examples: the 2026-11-21 three-algorithm report supersedes earlier model inventories for the matrix; the 2026-11-18 Office dedicated-candidates report supersedes the 2026-11-17 P4 static-only conclusion; the 2026-11-21 v2 visual identity supersedes the rejected v1.

## 4. Category guide

| Category | Use it for |
|---|---|
| `01_Project_Overview` | Release verdict, defense readiness, activation campaign, chronology. Start with the P5 readiness report and the defense-readiness report. |
| `02_Requirements_and_Design` | Visual identity, frontend audit/redesign, design specifications and implementation plans. The plans/specs are DRAFT by design. |
| `03_Architecture_and_Implementation` | Detection pipeline, worker, correlation, APK flow, database, route inventory, model selection, cybersecurity-intelligence implementation, frontend architecture. |
| `04_Machine_Learning` | Feature schemas, compatibility, metric provenance, calibration, leakage, dataset inventory/compatibility/validation contracts, per-family model reports, the 18-route × 3-algorithm matrix and its CSV/manifest. |
| `05_Security_and_Analysis` | Authentication, authorization, CSRF/CORS, isolation, rate limiting, headers, security limitations, cybersecurity operational verification and demo runbook. |
| `06_Testing_and_Validation` | Test baseline, script/OOXML coverage audits, frontend tests, CI, accessibility, live GUI and real-file acceptance, deduplication evidence, benchmark protocol/readiness, M4 performance measurement. |
| `07_User_and_Technical_Guides` | Deployment, environment, database operations, migration, runbooks, demo guide, repository README (DRAFT). |
| `08_Other_Final_Deliverables` | The reviewed report snapshot, DOCX reconciliation, release freeze evidence, demo results, PDF/govdocs closure reports, and the full report DRAFT. |

## 5. Known conflicts you must read before citing

These are documented in full in `REPORT_SOURCE_MAPPING.md`:

1. The reviewed DOCX (2026-11-11) predates the current ML inventory. It says five models, no OOXML model, PowerShell inactive, Universal serving PDF, and legacy Office static-only. All five statements are stale.
2. `MALGUARD_FINAL_ROUTE_INVENTORY.md` (2026-11-18) says `xlsx_candidate` is **full enforcement**. The model sidecar says `report_only: true`, moved from full enforcement to report-only by configuration change. The sidecar is ground truth.
3. The route inventory's "23 sidecars" predates the 54 unified candidates added by the 2026-11-21 three-algorithm work. Use the three-algorithm report for the current matrix.
4. `DOCX_RECONCILIATION.md` guardrail "no ML claim for DOCX/DOCM/XLSX/XLSM" was correct on 2026-11-17 but is superseded by the 2026-11-18 dedicated candidates (all four are active report-only; none drives the verdict).
5. The DOCX describes a Jinja2/HTMX interface. The production console is now React, with the Jinja templates retained only as a legacy fallback.
6. The DOCX test counts (230 modules / 4,392 cases) are not backed by any packaged verification report. Re-collect before submission.

## 6. Integrity

- `DOCUMENT_MANIFEST.json` records title, original path, packaged path, format, category, date, classification, description, size and SHA-256 for every packaged file.
- `DOCUMENT_INDEX.md` is the human-readable index grouped by category.
- `DISCOVERY_INVENTORY.json` records every candidate document found, whether packaged, and why.
- All originals remain in place and unmodified. The reviewed DOCX on `I:` was never written.
- Documents are copied unchanged, so relative links inside them still point to their original repository locations and may not resolve inside this package. Use `DOCUMENT_INDEX.md` and `DOCUMENT_MANIFEST.json` for navigation here.

## 7. What was excluded

Datasets, model binaries (`.joblib`), uploaded samples, caches, build output, `node_modules`, virtual environments, `.env` files, credentials, vendored third-party code (`capa-rules-master`, reference implementations), test fixtures, and planning scratch under `.planning/`. No secret or private environment file is included.

## 8. Recommended reading order

1. `DOCUMENT_INDEX.md` — what is here.
2. `01_Project_Overview/MALGUARD_P5_FINAL_RELEASE_READINESS_REPORT.md` — release verdict and evidence.
3. `01_Project_Overview/MALGUARD_GRADUATION_DEFENSE_READINESS_REPORT.md` — defensible claims and claims to avoid.
4. `REPORT_SOURCE_MAPPING.md` — what to change in the report, section by section.
5. `08_Other_Final_Deliverables/DOCX_RECONCILIATION.md` — the detailed corrections list.
