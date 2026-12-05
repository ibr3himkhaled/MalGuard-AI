# Govdocs1 10 GiB Pilot — Experiment Directory

**Status:** completed acquisition + curation + isolated experimental training (2026-11-12). All models are **experimental and inactive**. Nothing was activated, committed, or pushed.

## What this is

A bounded acquisition (hard limit 10 GiB of downloaded data — final wire usage **10,727,885,367 bytes = 9.9991 GiB**) from the official Govdocs1 corpus to address MalGuard's lack of real-world benign legacy OLE-CFB Office documents.

## Contents

| File | Meaning |
|---|---|
| `download_manifest.csv` | every archive: URL, remote/local size, SHA-256, status |
| `download_budget.json` | persistent 10 GiB budget accounting (wire bytes incl. ranged `.doc` fetches) |
| `ranged_doc_manifest.csv` | per-member record of the ranged `doc.zip` acquisition (3,710 complete) |
| `archive_inventory.json` | archives, entry statuses, limit assertion |
| `archive_entry_inventory.csv` | per-ZIP-entry extraction record (safe-extraction decisions) |
| `file_inventory.csv` | 67,153 files: SHA-256, container classification, entropy, macro/encryption indicators, label, quarantine reason |
| `sha256_manifest.csv` | 65,533 unique hashes with labels |
| `container_distribution.json` | declared-extension vs detected-container matrix |
| `label_quality_report.json` | label policy, limitations, overlap checks |
| `quarantine_report.csv` | all quarantined files (9,967 rows incl. duplicate paths) |
| `feature_extraction_summary.json` | extractor + schema + counts |
| `training_results.json` | full training/evaluation results |
| `model/*.joblib` | 2 experimental candidate artifacts (inactive) |

Full report: `docs/reports/GOVDOCS1_10GIB_PILOT_REPORT.md`.

## Headline numbers

- Downloaded: `xls.zip`, `csv.zip`, `docx.zip`, `xlsx.zip`, `rtf.zip`, `pptx.zip` (6 archives, 8.761 GiB) + 3,710 complete `.doc` members ranged-fetched from `doc.zip` (1.238 GiB) = **9.9991 GiB wire**.
- Extracted Office documents: 64,175 (62,635 `.xls`, 1,125 `.rtf`, 215 `.pptx`, 163 `.docx`, 37 `.xlsx`).
- Inventoried: 67,153 files (incl. `.doc` subset) → 57,186 `provisional_benign_candidate`, 7,360 `suspicious`, 2,607 `unknown`; 0 CIC hash overlap.
- Benign pools used: 51,504 legacy `.xls` CFB, 2,904 legacy `.doc` CFB, 126 OOXML `.docx`, 24 `.xlsx` (deduplicated).
- Trained: `legacy_excel` (4,000 benign vs 2,909 malicious) and `legacy_word` (2,904 vs 7,219) — test MCC 0.996–1.000, FPR 0–0.3%. **Near-perfect scores are partially a curation-policy artifact** (see report §9); treat as upper bounds, not real-world performance.

## Strict boundaries honored

- 10 GiB hard limit enforced cumulatively (9.9991 GiB used); no recursive corpus download.
- Original archives untouched; extraction with path-traversal/zip-bomb guards; no document ever opened or executed; no external uploads; no production model/threshold/routing change; no commits.
