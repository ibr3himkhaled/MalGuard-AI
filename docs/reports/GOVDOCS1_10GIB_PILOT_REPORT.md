# Govdocs1 10 GiB Pilot — Acquisition, Curation, and Experimental Training Report

**Date:** 2026-11-12 · **Status:** completed; all models experimental + inactive; nothing committed
**Data location:** `E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB\` (outside the repository)
**Experiment artifacts:** `experiments/govdocs1_pilot/`
**Download budget (hard):** 10 GiB = 10,737,418,240 bytes · **Wire usage: 10,727,885,367 bytes = 9.9991 GiB — within limit**

---

## 1. How the selective download method was identified

- AWS CLI is not installed. Instead the **public S3 REST `ListObjectsV2`** endpoint (`https://digitalcorpora.s3.amazonaws.com/?list-type=2&prefix=…`) was used anonymously — no credentials, no account, no recursive download.
- `by_type/` contains 17 type-specific archives. Office-relevant ones: `doc.zip` 16.4 GiB, `xls.zip` 7.5 GiB, `docx.zip` 27 MiB, `xlsx.zip` 5.4 MiB, `rtf.zip` 65 MiB, `pptx.zip` 509 MiB.
- `zipfiles/` (1,000 generic 150–1,500 MiB chunks) was listed and **rejected**: its chunks are not type-specific, so targeted Office acquisition from it is impossible.
- `doc.zip` (16.4 GiB) **cannot fit** the 10 GiB budget → hybrid strategy (§3).

## 2. Which archives were downloaded and why

| Archive | Bytes | Why |
|---|---:|---|
| `xls.zip` | 8,050,349,823 | largest legacy OLE Excel population — the direct OLE-CFB benign gap |
| `csv.zip` | 719,598,629 | corpus index for provenance (not extracted: CSV is not an Office target) |
| `docx.zip` | 29,033,269 | OOXML Word benign pool |
| `xlsx.zip` | 5,702,506 | OOXML Excel benign pool |
| `rtf.zip` | 67,865,288 | Word-family legacy format |
| `pptx.zip` | 534,082,175 | OOXML PowerPoint (secondary) |
| **Subtotal** | **9,406,631,690 (8.761 GiB)** | |

Location: `E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB\` — **I: was not used** because it has only 17.9 GiB free, insufficient for archives + ~29 GiB of extracted content; E: has 88.6 GiB. Downloads used `curl` with resume (`-C -`), stall-abort (`--speed-time 30 --speed-limit 10240`), 3-way parallelism, per-archive SHA-256 verification, and a persistent cumulative budget file that aborts before the limit.

## 3. The ranged `doc.zip` strategy (legacy Word OLE)

`doc.zip` was never downloaded. Instead:

1. The ZIP **central directory** was fetched remotely via HTTP Range (~7.2 MiB) and parsed directly (ZIP64-aware): **76,616 `.doc` members, 28.92 GiB uncompressed**.
2. A deterministic, evenly-spaced subset of **3,710 complete members (~1.238 GiB wire)** was fetched as individual files via ranged requests (local header → extra field → compressed data → CRC32 verification against the central directory → inflate).
3. Every byte fetched was counted in the same persistent budget. Only complete, CRC-verified member files were produced; no truncated archive exists anywhere.

## 4. Extraction counts

Hardened extraction (`phase3_extract.py`): entry-name validation (no absolute paths, no `..`, no NUL), per-file 512 MiB limit, 40 GiB total budget, zip-bomb ratio heuristic, no overwrites, archives preserved. Result:

| Archive | Entries | Extracted | Rejected |
|---|---:|---:|---:|
| `xls.zip` | 62,635 | 62,635 | 0 |
| `rtf.zip` | 1,125 | 1,125 | 0 |
| `pptx.zip` | 215 | 215 | 0 |
| `docx.zip` | 163 | 163 | 0 |
| `xlsx.zip` | 37 | 37 | 0 |
| `csv.zip` | 18,360 | 0 (CSV not a target type) | 0 |

**Total extracted Office documents: 64,175** (~31.2 GiB uncompressed). Nothing was opened by Office or executed; all inspection was byte-level/static.

## 5. Actual OLE-CFB vs OOXML distribution

Signature-based classification of all 67,153 inventoried files (including the `.doc` subset; original extensions preserved, mismatches kept in the inventory):

| Declared ext | ole_cfb | zip | rtf | unknown | Total |
|---|---:|---:|---:|---:|---:|
| `.xls` | 60,001 | 0 | 0 | 2,573 | 62,574 |
| `.doc` | 3,030 | 0 | 0 | 9 | 3,039 |
| `.docx` | 0 | 162 | 0 | 1 | 163 |
| `.xlsx` | 2 | 35 | 0 | 0 | 37 |
| `.pptx` | 0 | 215 | 0 | 0 | 215 |
| `.rtf` | 0 | 0 | 1,125 | 0 | 1,125 |

The 2,573 `.xls` classified `unknown` are files whose CFB directory could not be parsed within bounds (possible truncation/obfuscation) — quarantined, not silently corrected. The 2 `.xlsx` files that are actually OLE-CFB are kept as inventory mismatches.

## 6. Label quality and screening

**No AV engine is available on this host** (Windows Defender registered but not running; `MpCmdRun` absent; oletools installed for static analysis only). **Nothing was uploaded externally.** Consequently all labels are provisional:

- `provisional_benign_candidate` — 57,186: valid signature + static parse + **no macro/encryption indicators** + entropy ≤ 7.9 + `.gov`/`.edu` provenance.
- `suspicious` — 7,360: macro structures observed (VBA storage names in CFB, `vbaProject.bin`/macro-sheets/ActiveX in OOXML), encryption markers, or high entropy → quarantined.
- `unknown` — 2,607: CFB parse failure or inconclusive signature → quarantined.
- Quarantine moves: 8,829 files into `quarantine/` (original archives untouched).

**Benign status is provenance-based, NOT proven.** Govdocs1's own documentation warns some corpus files contain malware. A clean structural profile is not proof of benignness; this limitation applies to every number below.

Cross-corpus independence: **SHA-256 overlap with CIC-Trap4Phish 2025 = 0** across all 65,533 unique hashes. DikeDataset could not be cross-checked (no local hash list found) — documented gap.

Deduplication: 67,153 inventoried paths → **65,533 unique SHA-256** (1,620 duplicates removed).

## 7. Benign pools actually available (deduplicated, post-screening)

| Pool | Count |
|---|---:|
| Legacy OLE-CFB `.xls` | 51,504 |
| Legacy OLE-CFB `.doc` | 2,904 |
| OOXML `.docx` | 126 |
| OOXML `.xlsx` | 24 |
| OOXML `.pptx` | 72 |
| RTF | 1,125 |

## 8. Training configuration and results

Isolated experimental training only (production untouched). Features: production `extract_document_malware_features` (88 keys, schema `document_malware 0.1.0`, no `document_type_code`) extracted fresh for the Govdocs benign side; the CIC malicious side reused its existing feature matrix read-only. Malicious pools format-matched from the CIC manifest (bug fixed mid-run: an initial run mixed Word+Excel malicious pools; final results use per-format pools). Split: deterministic SHA-256-ordered 70/15/15 group split, seed 20261112; 3 fixed configs; class-balanced weights; validation-MCC threshold; single test read.

**legacy_excel** — benign 4,000 (Govdocs1) vs malicious 2,909 (CIC excel CFB-family):

| Candidate | Threshold | MCC | FPR | Recall | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|
| xgboost_binary | 0.9996 | 0.996 | 0.0000 | 0.995 | 1.000 | 1.000 |
| lightgbm_binary | 1.0000 | 1.000 | 0.0000 | 1.000 | 1.000 | 1.000 |
| random_forest_binary | — | 0.996 | 0.0033 | 1.000 | 1.000 | 1.000 |

Test split: 606 benign / 431 malicious. Baseline `exp-011` (DikeDataset-trained, its own threshold) on the same test: **MCC 0.393, recall 0.285, FPR 0.018** — it misses 71% of CIC's own excel-malicious test samples at its operating point.
FPR probe on 2,000 **untouched** Govdocs1 benign `.xls` (never in any split): pilot **FPR 0.000**, exp-011 FPR 0.0115.

**legacy_word** — benign 2,904 vs malicious 7,219 (CIC word CFB-family): all three configs MCC 1.000, FPR 0.000, recall 1.000, AUC 1.000 (test: 448 benign / 1,071 malicious). Baseline exp-011 on the same test: recall 0.000, MCC −0.04, AUC 0.995 (operating point mis-set for Word, consistent with the CIC report's exp-011 negative-transfer finding).

**ooxml_excel**: not trained — only 24–37 benign `.xlsx` exist; recorded as an FPR-probe-only population. OOXML Word (126 benign `.docx`) likewise too small to train.

## 9. Honest interpretation of the near-perfect scores

These results are **upper bounds under a curation asymmetry, not real-world performance**:

1. **Screening-policy artifact (main caveat).** The label policy quarantined every macro-bearing benign file, so the Govdocs benign pools are macro-free while the CIC malicious pools are macro-heavy. Feature-importance analysis of the excel candidate shows `activex_scripting_token_count_log1p` alone carries ~85% of split weight (`alpha_ratio`, `entropy_head_4096` next); the word candidate leans on generic byte statistics (`mean_byte`, `size_bytes_log1p`, `has_ole_magic`, `alpha_ratio`). A real-world benign macro-enabled `.docm`/`.xlsm` would likely be flagged malicious — exactly the false-positive failure mode this feature set must eventually be tested against, and the benign macro-enabled gap (documented in the dataset-research report) remains open.
2. Both classes are CFB (no container-format artifact like CIC-Word), so the confound here is content composition, not container magic.
3. Weak labels: benign = provenance-based only; no AV screening; malware could exist inside the benign pools (which would *deflate*, not inflate, these scores).
4. Time offset: Govdocs1 documents pre-date 2020; CIC malicious samples are 2025-era.

## 10. Does this improve MalGuard's experimental performance?

Yes, on this pilot's terms — with caveats:

- The pilot candidates detect CIC's format-matched malicious test split at ~100% recall with **zero measured FPR on real-world Govdocs1 benign legacy files** (Excel FPR probe n=2,000: 0.000), whereas the DikeDataset-trained baseline misses 71% (Excel) or all (Word, at its threshold) of the same malicious split.
- This demonstrates the concrete value the dataset-research report predicted: real benign legacy OLE-CFB data changes the Word/Excel picture from "container artifact" to a trainable signal.
- It does **not** demonstrate real-world robustness: macro-bearing benign documents, OOXML benign scarcity, and label weakness are unresolved. Next steps (out of scope here): obtain macro-enabled benign files, AV-screen the benign pools, and evaluate cross-dataset (train on CIC → test on Govdocs and vice versa) before any governance discussion.

## 11. Production integrity

No production model, threshold, routing, or GUI behavior was changed. Both new artifacts carry `is_active: false`, `experimental: true`. Nothing was committed or pushed. Original Govdocs1 archives are preserved unmodified; the CIC experiment artifacts were not modified (its feature matrix and manifests were only read).

## 12. Deviations from the task spec

- **I: → E:** — the task preferred `I:\MalGuard_Datasets\…`, but I: has 17.9 GiB free, insufficient for 9.99 GiB of archives plus ~31 GiB of extraction; E: (88.6 GiB free) was used instead. Directory structure preserved.
- `doc.zip` was not downloaded whole (16.4 GiB > budget); ranged member acquisition was used instead, yielding complete, CRC-verified files only.
- `csv.zip` was downloaded for provenance but its CSV entries were not extracted (non-Office target type).
- DikeDataset overlap cross-check could not be performed (no local hash list) — documented, not silently skipped.

---

## Addendum 2026-11-12 — Count reconciliation follow-up audit

A forensic reconciliation of all counts in this report was performed on 2026-11-12 (evidence: `experiments/govdocs1_pilot/audit/followup_2026-11-12/count_reconciliation.json`); the following statements in the original report are corrected or clarified:

1. **§5 `.xls` unknown 2,573 / inventory rows 62,574** — Clarified: `xls.zip` extraction produced exactly 62,635 files; all 62,635 are accounted for (53,064 inventoried on disk + 9,571 quarantined). 61 extracted entries received **no inventory row** because the first (killed) inventory run quarantined them after its final flush: 58 exist uniquely in quarantine, 3 were content-duplicates whose quarantine filename already existed. **No data was lost**; originals remain inside the preserved `xls.zip`.
2. **§6 "3,710 doc members; 3,646 on disk (64 quarantined)"** — **Incorrect; corrected accounting:** the ranged manifest has 3,710 complete rows = 3,708 unique SHA-256 (2 duplicate-content entries). On disk: 3,646 files (3,610 unique SHA, 36 duplicate-content copies). Quarantine: 99 `.doc`. One SHA is present both on disk and in quarantine. **Missing members: 0.** The earlier "64 quarantined" note was wrong.
3. **§7 benign pools** — 705 additional `.doc` members were fetched by the final ranged run *after* the inventory completed and were therefore absent from all inventory-based counts. They were screened on 2026-11-12 with the identical static policy (`doc_postinventory_705_screening.csv`): 680 provisional-benign, 21 macro-bearing, 4 unknown. Files were not moved (evidence-only screening).
4. **§6 "Quarantine moves: 8,829"** — that figure counts only the v2-run's moves; the quarantine directory contains **9,851 files** in total (including moves made by the killed first run).
5. The quarantine population additionally contains a large **macro-bearing** population (6,972 `.xls` with VBA structures etc.) — investigated separately in the macro-robustness report (`docs/reports/GOVDOCS1_MACRO_ROBUSTNESS_AND_DATA_RECONCILIATION_REPORT.md`). The original benign pools in this pilot remain macro-free by policy.
