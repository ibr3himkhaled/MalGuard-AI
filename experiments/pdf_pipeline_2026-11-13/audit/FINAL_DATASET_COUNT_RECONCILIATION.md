# Final Dataset Count Reconciliation — Dedicated PDF Pipeline

**Date:** 2026-11-13
**Scope:** Read-only evidence reconciliation of the CIC-Trap4Phish 2025 PDF subset and the integrated PDF dataset. No dataset, model, or code was modified.
**Evidence sources:** `features/cic_pdf_universal_features.npz`, `features/cic_pdf_extraction_report.json`, `dataset/pdf_integrated_dataset.npz`, `dataset/split_manifest.csv`, `dataset/preparation_summary.json`, the prior-mission manifest `experiments/cic_trap4phish_2025/manifest/dataset_manifest.csv` (80,197 rows), `experiments/cic_trap4phish_2025/audit/duplicate_report.json`, `experiments/cic_trap4phish_2025/audit/final_reconciliation/feature_extraction_accounting.json`, the prior-mission feature matrix `experiments/cic_trap4phish_2025/features/document_malware_features.npz`, and a read-only inventory of `I:\dataset CIC_Trap4Phish_2025_Dataset\Source Files\PDF`. All counts below were recomputed from SHA-256 identities in these artifacts.

---

## 1. Resolution of the 17,821 vs 17,824 discrepancy

Both numbers are real measurements, but they come from **different extraction runs with different file-acceptance behavior**:

| Quantity | Value | Derivation (SHA-verified) |
|---|---:|---|
| PDF rows in the historical global manifest | 19,997 | `dataset_manifest.csv`, `format_folder == "pdf"` |
| — benign rows | 9,997 | manifest labels |
| — malicious rows | 10,000 | manifest labels |
| Historical validation statuses | ok 19,993; extension_mismatch 3 (benign); signature_unrecognized_html_text 1 (benign) | manifest `validation_status` |
| **Prior mission** PDF vector keys (`document_malware_features.npz` ∩ PDF manifest SHAs) | **17,821** | SHA set intersection, recomputed |
| **This mission** fresh production-path extraction keys | **17,824** | `cic_pdf_universal_features.npz` keys, recomputed |

Exact SHA set algebra (recomputed):

- fresh_keys − prior_keys = **3 SHAs**, all benign, all present in the fresh npz:
  1. `02106393…` — `validation_status = ok` in the manifest, but the **prior mission's extractor produced no vector** for it;
  2. `b6ea601a…` — same: `ok`, no prior vector;
  3. `a35999da…` — `signature_unrecognized_html_text`: the prior validator rejected it as an HTML-text file; the fresh production-path PDF extraction processed it.
- prior_keys − fresh_keys = **0**. The fresh extraction is a strict superset.
- The prior mission's 17,821 also *included* the 3 `extension_mismatch` benign files (they were extracted as PDF vectors there) while excluding the 2 missed `ok` files — so the prior figure is neither "manifest-ok unique" nor "all-files unique".

**Authoritative count for this mission: 17,824 unique SHA-256** — the fresh production-path extraction succeeded on **every one of the 19,997 PDF files** (0 failures, per `cic_pdf_extraction_report.json`), including the 4 files the prior pipeline had treated as non-OK (3 extension mismatches + 1 HTML-text signature; all four are benign-labeled and are legitimate PDF-byte payloads this mission's extractor handles).

The Phase 1 audit's "17,821 unique PDF vectors" was the **prior mission's** vector coverage, quoted as an approximation ("~2,176 duplicate rows" = 19,997 − 17,821) — it was a historical-coverage figure, not this mission's inventory. This is a **reporting mixture of two extraction runs**, now resolved: 17,824 is the mission's authoritative count and is what the integrated dataset contains.

## 2. Authoritative CIC PDF accounting table

All values recomputed from the fresh npz and the integrated split manifest:

| Category | Count | Traceability |
|---|---:|---|
| Raw CIC PDF files listed | 19,997 (9,997 benign `.pdf` + 3 metadata files in `PDF_Benign`; 10,000 malicious) | source dir inventory; `PDF_Benign` holds 9,997 `.pdf` + 3 metadata/readme files |
| Files successfully extracted (this mission) | **19,997 / 19,997, 0 failures** | `cic_pdf_extraction_report.json` (`n_extracted=19997, n_failed=0`) |
| Extracted rows | 19,997 (9,997 benign rows + 10,000 malicious rows) | npz `labels`/`sources` |
| Duplicate rows removed (same SHA, first occurrence kept) | 2,173 (16 benign-extra + 2,157 malicious-extra) | npz SHA counter; recomputed |
| **Unique SHA-256 hashes** | **17,824** | npz `set(keys)` |
| — unique benign | 9,981 | recomputed |
| — unique malicious | 7,843 | recomputed |
| Within-PDF cross-label conflict hashes | **0** | recomputed from npz (no SHA carries both labels) |
| Historical global CIC cross-label conflicts belonging to PDF | **0 of 5** (all 5 are HTML-only, §3) | `duplicate_report.json` + manifest lookup |
| Other excluded samples | 0 | manifest ∩ npz = 17,824 exactly |
| **Final CIC PDF samples integrated** | **17,824** | `split_manifest.csv` (`source=cic_trap4phish_2025`, unique SHAs) |
| Final benign samples | **9,981** | split manifest label counter |
| Final malicious samples | **7,843** | split manifest label counter |

Note the label asymmetry is a real property of the corpus, not an error: the malicious directory contains 2,157 byte-identical duplicate files (10,000 rows → 7,843 unique), while the benign directory is nearly duplication-free (9,997 rows → 9,981 unique). Deduplication by SHA-256 is mandatory to prevent the same malicious sample appearing in train and test.

## 3. The five historical cross-label conflict hashes

The five conflict hashes recorded by the global CIC audit (`duplicate_report.json`, `cross_label_conflict_groups: 5`, explicit hash list in `feature_extraction_accounting.json`):

```
33a36d81a16a0b59b327f043937407834ab84d3fda0d6e250cc2522c062e3811
6065b98ea4452e54a76a936aea252209f18d019b732c75f3574559a3f9f9f8e9
994c19e2ca3aa7bd0f323c88df838da58fc630308c8509baeb1246fd7f7733fe
c0666e0d5cc168492de0cc083cf208715a68f37a94ac79b36e961c3bb8068735
fa2ba1a0eef5cb0d7d73c0dd4c5db503e26070cb120ac83b17db4dba21004a17
```

SHA-verified answers:

1. **Do any belong to the PDF subset? No — all five are HTML-only.** Manifest lookup shows every row carrying these hashes is under `HTML/Benign-HTML/` or `HTML/Malicious-HTML/`. (They are the benign↔malicious HTML duplicate clusters: the same HTML file was shipped in both label directories.)
2. Word/Excel/HTML attribution: conflicts belong to **HTML exclusively**; zero belong to Word or Excel; zero to PDF.
3. Were they excluded before PDF integration? They never needed exclusion for PDF: **none of the five appears in the fresh PDF npz** and **none appears in the integrated split manifest** (`cross_source_conflicts_excluded: []` is accurate — there were no cross-source conflicts *within the PDF integration*; the HTML conflicts are out of this mission's scope entirely).
4. Were they counted among the 17,824? **No.** 17,824 ∩ conflict_hashes = ∅.
5. Duplicated or excluded twice? No: the PDF integration contains each of its 17,824 SHAs exactly once (`split_manifest.csv` uniqueness verified).

**Corrected terminology for the final report:** the "5 conflicting hashes" are a **global CIC (HTML) figure**, not a PDF figure. The PDF subset has **0 conflicting-label hashes**. The earlier report's implication that 5 conflict hashes were excluded from the PDF integration is misleading and is corrected.

## 4. Integrated dataset totals and split verification

Recomputed from `split_manifest.csv` (81,824 rows) and cross-checked against the npz shapes:

| Split | Rows | Benign | Malicious | EMBER rows | CIC rows | Unique SHAs |
|---|---:|---:|---:|---:|---:|---:|
| train | 58,014 | 29,982 | 28,032 | 46,000 | 12,014 | 58,014 |
| validation | 8,853 | 4,499 | 4,354 | 6,000 | 2,853 | 8,853 |
| test | 8,957 | 4,500 | 4,457 | 6,000 | 2,957 | 8,957 |
| EMBER temporal holdout (eval-only, weeks 7–12) | 6,000 | 3,000 | 3,000 | 6,000 | 0 | 6,000 |
| **Total** | **81,824** | 44,981 | 39,843 | 64,000 | 17,824 | **81,824** |

- Every split's SHA set is unique within the split; **all ten cross-split SHA intersections are empty** (train/validation, train/test, train/holdout, validation/test, validation/holdout, test/holdout all 0).
- Grand total 81,824 rows = 81,824 unique SHA-256 identities = 64,000 EMBER unique + 17,824 CIC unique. **No sample omitted, none counted twice.**
- CIC split totals: 12,014 + 2,853 + 2,957 = 17,824 ✓. CIC labels per split (benign/malicious): train 6,982/5,032, validation 1,499/1,354, test 1,500/1,457 — sums 9,981/7,843 ✓.
- EMBER unique = 64,000 (128,000 rows read, every hash duplicated exactly 2×, 0 conflicts, 0 bad), split temporally: train weeks ≤46, validation weeks 47–52 (from train files), test weeks 1–6 of `*_test.jsonl`, temporal holdout weeks 7–12 (eval-only). Week position derived from sorted file position, not row `week_id`.
- The `external_holdout` label counts (3,000/3,000) were re-verified against the stored `y_external_holdout` array: 3,000 zeros + 3,000 ones ✓.

## 5. Corrections this reconciliation establishes for other documents

1. "17,821 unique PDF vectors" (Phase 1 audit §1.6) = **prior mission's** vector coverage; this mission's authoritative count is **17,824**.
2. "5 conflict hashes excluded" (final report §3) = **global CIC/HTML** conflicts; the PDF subset contains **0** conflict hashes, none excluded.
3. "Final CIC 9,997 benign + 10,000 malicious" must be stated as **rows** (19,997); the **integrated unique samples** are 9,981 benign + 7,843 malicious.
4. The holdout is an **EMBER temporal holdout (evaluation only)**, not an independent external dataset.
