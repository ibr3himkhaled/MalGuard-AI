# MalGuard — Office Dataset Provenance Audit

**Date:** 2026-11-18
**Scope:** MOD²SAD, CIC_Trap4Phish 2025, Govdocs1_Pilot_10GiB, Govdocs1_MacroBenign_Followup, and the derived `E:\MalGuard-data` Office corpus — acquisition → ingestion → feature extraction → training → evaluation → registration → activation → production route.
**Access:** read-only. `D:` access resumed only after the user confirmed the 2026-11-17/18 repair. No sample was executed; no dataset was modified; no model, threshold, schema, sidecar, route, or dataset was changed; no retraining; no downloads; no commits. The only writes are this report and the two JSON deliverables under `experiments\office_dataset_provenance_audit\`.

---

## 0. Direct answer

**Did the acquired Office datasets contribute to ML training? → YES — all four did, but none produced a DOCX/XLSX model.**

| Dataset | Trained? | What it actually trained | Serves a production route today? |
|---|---|---|---|
| **Govdocs1_Pilot_10GiB** | **YES** | Benign `.doc` (2,904) and `.xls` (4,000) sides of the **active** `word_candidate v0.3.0` / `excel_candidate v0.3.0`; also the inactive `govdocs1_pilot` pair; the 4,218-file macro holdout used for the Excel FPR | **YES** — `.doc` → `word v0.3.0`; `.xls` → `excel v0.3.0` |
| **CIC_Trap4Phish 2025** | **YES** | Malicious side of the same active pair: **7,219** Word and **2,909** Excel CFB-family files; four dedicated CIC candidates (word/excel/pdf/html), all inactive | **YES, indirectly** — only through `word/excel v0.3.0`; the CIC-named models were never registered |
| **MOD²SAD A-1** | **YES — PowerPoint only** | **112** malicious PPTX rows in the **active** `pptx_candidate v0.6.0` (112 of its 237 malicious rows) and in the inactive `office_shared v0.3.0` | **YES** — `.pptx/.pptm` → `pptx v0.6.0` (active, full enforcement) |
| **Govdocs1_MacroBenign_Followup** | **YES — small** | **27 of 2,000** macro-benign rows in the active `excel_candidate v0.3.0` (25 Apache POI + 2 Dike); 76 files entered the 6,218-file candidate pool | **YES, indirectly** — through `excel v0.3.0` |

**DOCX/XLSX status: static-only, ML-inconclusive.** No active model has a Word-OOXML or Excel-OOXML target; the executor's PresentationML gate withholds these packages before any vector is built; the only mixed OOXML model (`office_shared v0.3.0`) targets `powerpoint_ooxml` and is inactive/report-only; the one model designed for the job (`ooxml_candidate v0.1.0`) was never trained (`TRAINING_BLOCKED_INSUFFICIENT_DATA`). See §5.

### 0.1 Stage matrix (exact status per dataset)

| Dataset | Acquisition | Ingestion | Feature extraction | Training | Evaluation | Registration | Activation |
|---|---|---|---|---|---|---|---|
| Govdocs1_Pilot_10GiB | YES — 67,153 inventory rows, 10 GiB budget | YES — manifests + 62,635 `.xls` / 3,710 ranged `.doc` / OOXML members | YES — 88-key vectors; 4,000 benign `.xls`, 2,904 benign `.doc` | YES — active Word/Excel v0.3.0 + inactive pilot pair | YES — 4,218 macro holdout (3.34% FPR); test splits | YES — word/excel v0.3.0; pilot pair not registered | YES — `.doc`/`.xls` only |
| CIC_Trap4Phish 2025 | YES — 80,203 files / 11.46 GiB | YES — 80,197-row manifest | YES — 70,973 document vectors (Word 17,686; Excel 19,998) | YES — malicious sides of active Word/Excel; 4 dedicated CIC candidates | YES — CIC test splits; CIC candidates evaluated | PARTIAL — only via word/excel v0.3.0; CIC candidates not registered | YES via v0.3.0; CIC candidates never active |
| MOD²SAD A-1 | YES — 115 candidates / 115 files | YES — 112 corpus rows after 3 dedup removals | YES — 62-key PPTX vectors | YES — `pptx v0.6.0` (112/237 malicious) + `office_shared v0.3.0` | YES — pptx branch tests/slices | YES — `pptx v0.6.0`; `office_shared v0.3.0` inactive | YES — `pptx v0.6.0`; `office_shared` no |
| Govdocs1_MacroBenign_Followup | YES — 1,201 Office files | YES — 76 files entered the 6,218 candidate pool | YES — 27 rows in the 2,000 macro-benign training sample | YES — active `excel v0.3.0` (27/2,000 macro rows) | INDIRECT / NOT ISOLATED — holdout composition not persisted per row | YES — via `excel v0.3.0` | YES — via `excel v0.3.0` |

---

## 1. Method and terminology

The audit separates seven stages; a dataset can pass one and fail the next:

| Stage | Definition used here |
|---|---|
| **Acquisition** | Files exist on disk at the stated location and are counted/hashed. |
| **Ingestion** | Files are bound to a repo experiment by a manifest/inventory with stable identity (path/SHA-256). |
| **Feature extraction** | The repo's extractor produced a numeric vector for the file (successful, non-empty, deterministic). |
| **Training** | The vector was used to fit model parameters. |
| **Evaluation** | The vector was used to select a config/threshold, or to measure test/holdout metrics. |
| **Registration** | A model sidecar + artifact exists in the production registry (`models\*.json`). |
| **Activation** | The sidecar is top-level `is_active: true` and the executor can route uploads to it. |

Evidence rules:

- Counts are exact counts read from manifests, sidecars, and caches — no estimates.
- Where a fact was never persisted, the answer is **Unknown / Not recorded**, not an inference.
- Metrics are labelled with their evidence class. The repo uses class **C** for "recorded at registration; never independently reproduced."
- No AV engine was available on the host; Govdocs labels are **provisional** (`provisional_benign_candidate`), not confirmed benign ground truth.
- No document was opened, macro-executed, or uploaded. Macro detection is static (CFB directory/stream names, OLEVBA-style static parsing, OOXML part names).

---

## 2. Dataset-by-dataset findings

### 2.1 Govdocs1_Pilot_10GiB — **YES (dominant benign source)**

**Location:** `E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB\` (verified; read-only).

**Inventory (exact):**

| Item | Count |
|---|---:|
| Inventory rows | 67,153 |
| Labels: `provisional_benign_candidate` / `suspicious` / `unknown` | 57,186 / 7,360 / 2,607 |
| `.xls` CFB | 60,001 (52,893 provisional benign / 7,087 suspicious / 21 unknown) |
| `.doc` CFB | 3,030 (2,939 / 88 / 3) |
| `.docx` (ZIP) | 162 (131 / 31) |
| `.xlsx` (ZIP) | 35 (24 / 11) |
| `.pptx` (ZIP) | 215 (72 / 143) |
| `.rtf` | 1,125 benign |
| Extraction | 62,635 `.xls`; 163 `.docx`; 215 `.pptx`; 37 `.xlsx`; 1,125 `.rtf` |
| Ranged `.doc` members | 3,710 complete; 3,646 on disk / 99 quarantined; 0 missing |

**What it trained:**

1. **Active `word_candidate v0.3.0`** — benign population **2,904** legacy `.doc` (OLE CFB), all from this pilot; malicious **7,219** CIC Word files. Split 7,086 / 1,518 / 1,519. Validation MCC 1.0 (validation-only selection); test MCC 0.99842, FPR 0.0, recall 0.99907 on a **previously observed** test split.
2. **Active `excel_candidate v0.3.0`** — benign pool **6,000** = 4,000 macro-free Govdocs `.xls` + 2,000 macro-benign rows; of those 2,000, **1,968** are Govdocs quarantine `.xls`, 27 are follow-up-corpus files, 5 are unattributed. Malicious **2,909** CIC Excel CFB files. Split 6,236 / 1,336 / 1,337. Validation MCC 0.9846; test MCC 0.96915, FPR 1.6456% on the previously observed test split; **3.34% FPR (141/4,218)** on the independent macro holdout against provisional labels.
3. **Inactive `govdocs1_pilot` pair** — `legacy_excel` 4,000 benign / 2,909 malicious; `legacy_word` 2,904 / 7,219; all three configs reached MCC ≈ 1.0 / FPR 0.0. Status `TRAINED_EXPERIMENTAL_INACTIVE`; not in the registry.
4. **Macro-benign pool** — 6,218 candidates derived from the pilot quarantine: 6,133 `.xls` with VBA/XLM and 0 suspicious-API hits, 70 POI fixtures, 10 Govdocs `.doc`, 5 Dike CFB, 1 Dike OOXML. The 4,218 not sampled into training became the macro holdout.

**Why the metrics are not proof of capability:** benign = Govdocs crawl, malicious = CIC — two different source populations. Near-perfect MCC is consistent with corpus separability (source-specific structure), not necessarily malware semantics. The repo itself records test MCC 1.0 and labels the models experimental; the active models are nonetheless serving `.doc`/`.xls` under a graduation decision.

**Evidence:** `manifests\phase5_features_train.py` (`a2e53122…`), `logs\phase5_features_train.log` (`b19779cf…`), `manifests\file_inventory.csv` (`d2476894…`), `D:\MalGuard\experiments\govdocs1_pilot\training_results.json` (`c3b642af…`), `D:\MalGuard\experiments\govdocs1_macro_robustness\audit\validation_only_model_selection_2026-11-12\training_manifest.json` (`a8600d30…`) and `dataset_integrity.json` (`567652d0…`).

---

### 2.2 CIC_Trap4Phish 2025 — **YES (malicious source; two distinct uses)**

**Location:** `I:\dataset CIC_Trap4Phish_2025_Dataset\` (verified; spelling/spacing exactly as supplied; read-only).

**Inventory (exact):**

| Family | Benign | Malicious | Notes |
|---|---:|---:|---|
| Word | 10,200 `.docx` | 10,000 (8,191 `.docx` + 1,809 `.doc`) | Local benign exceeds the official 10,000 by 200: 51 redundant duplicate rows in 45 groups + 149 additional unique contents; 3 zero-byte files. Official-count decomposition not determinable locally. |
| Excel | 10,000 `.xlsx` | 10,000 (8,755 `.xlsx` + 1,245 `.xls`) | exact official counts |
| PDF | 9,997 | 10,000 | 3 benign companions (README etc.) explain −3 |
| HTML | 10,000 | 10,000 | exact official counts |
| **Total** | **40,197** | **40,000** | 80,203 source files / 11.46 GiB; 80,197 manifest rows |

**Critical container fact:** the CIC malicious `.docx`/`.xlsx` files are mostly **OLE-CFB containers with mismatched OOXML extensions**, not OOXML packages:

| Population | Count | Composition |
|---|---:|---|
| Word CFB-family (malicious) | 9,570 | 8,196 OLE-CFB (8,191 `.docx` + 5 `.doc`) + 1,374 legacy `.doc` |
| Excel CFB-family (malicious) | 2,909 | 1,670 OLE-CFB (1,665 `.xlsx` + 5 `.xls`) + 1,239 legacy `.xls` |
| OLE-CFB total | 9,866 | Word 8,196 + Excel 1,670 |
| OLE-CFB under mismatched OOXML extension | 9,856 | `.docx` 8,191 + `.xlsx` 1,665 |
| Encrypted OOXML-in-CFB | 553 | Word 2 + Excel 551 |
| CFB with VBA/macro structures observed | 10,662 | Word 9,563 + Excel 1,099 |
| Zero benign CFB-family | asserted | all 12,479 CFB-family samples are malicious |

**Use 1 — active legacy Word/Excel models (the production-relevant use):**

- **Word:** 7,219 of the 9,570 Word CFB-family files: **1,028 `.doc` + 6,191 `.docx`** (the `.docx` are CFB content). The remaining 2,351 CFB-family files were not used; the per-file reason is **Unknown / Not recorded** (feature-extraction eligibility vs overlap exclusion are the recorded mechanisms, but the split is not persisted per file).
- **Excel:** all **2,909** Excel CFB-family files: **1,245 `.xls` + 1,664 `.xlsx`** (CFB content). This matches the reconciliation exactly.
- Consequence: CIC trained **legacy `.doc`/`.xls`** behaviour; it did **not** train a DOCX/XLSX OOXML classifier. The mislabeled `.docx`/`.xlsx` files are ineligible for production routing because the executor's legacy gates are extension-strict.

**Use 2 — dedicated CIC experiment (`D:\MalGuard\experiments\cic_trap4phish_2025\`):** four candidates, all `experimental_candidate`, `is_active: false`, not in the production registry:

| Candidate | Features | Training pool | Test MCC | Test FPR | Test recall |
|---|---:|---:|---:|---:|---:|
| `cic_trap4phish_word_candidate v0.1.0` | 89 | 17,686 (12,379 / 2,652 / 2,655) | 1.000 | 0.000 | 1.000 |
| `cic_trap4phish_excel_candidate v0.1.0` | 89 | 19,998 (13,998 / 2,999 / 3,001) | 0.998 | 0.002 | 1.000 |
| `cic_trap4phish_pdf_candidate v0.1.0` | 89 | 17,821 | 0.986 | 0.00734 | 0.994 |
| `cic_trap4phish_html_candidate v0.1.0` | 45 | 15,463 | 0.850 | 0.0609 | 0.913 |

Feature extraction accounting: 70,973 document vectors; HTML appears in both matrices (same keys, two views) and must not be double-counted; 5 conflict hashes excluded. The CIC Word/Excel candidates' near-perfect metrics again reflect same-source separability.

**No `docm`/`xlsm`/`dotm` anywhere; `Final CSV\` contains only `Readme.txt` (no feature CSVs); no QR folder** (the readme lists one). These absences matter for the DOCX/XLSX explanation: the only macro-enabled Word/Excel OOXML data in the repo came from MalwareBazaar, not CIC.

**Evidence:** `I:\...\Source Files\readme.txt` (`bf8b73fa…`), `I:\...\Final CSV\Readme.txt` (`d3114cdb…`), `D:\MalGuard\experiments\cic_trap4phish_2025\manifest\dataset_manifest.csv` (`7fa3b2f0…`), `...\audit\final_reconciliation\ole_cfb_count_reconciliation.json` (`f5ec943f…`), `official_vs_local_counts.json` (`8d4be002…`), `feature_extraction_accounting.json` (`5bd7edaa…`), `evaluation\all_formats_summary.json` (`7f3f620a…`).

---

### 2.3 MOD²SAD A-1 — **YES, PowerPoint/PPTX only**

**Location:** `E:\MalGuard-data\powerpoint\` (manifests under `manifests\`; stored files under `malicious\mod2sad\`; read-only).

**Recorded figures vs evidence:**

| Claim | Verified |
|---|---|
| Lookup file "53,571" | The lookup has **53,624 rows** — 51,571 malicious + 2,053 benign. The 53,571 is the **malicious** count, not the total. |
| "115 confirmed candidates" | **115** (114 `.ppam` + 1 `.ppt`) — confirmed. |
| "115/115 downloaded" | **115 files, 3.56 MB** — 103 `.rejected`, 11 `.pptm`, 1 `.ole` — confirmed. |
| "112 new malicious PPTX rows" | **112** after 3 duplicate removals (1,939 → 1,936 corpus rows) — confirmed. |
| "125 → 237" | `pptx` malicious **237** = MalwareBazaar **125** + MOD²SAD **112** — confirmed. |

**Corpus:** 1,936 rows total — `ppt` 1,148 (976 benign / 172 malicious), `pptx` 788 (551 benign / 237 malicious).

**What it trained:**

- **Active `pptx_candidate v0.6.0`** — dataset identity: consolidated PowerPoint corpus, pptx branch, **benign 551 / malicious 237**; `dataset_manifest_digest = 5ea2abf2…`, byte-identical to `consolidated_corpus.jsonl`. The 112 MOD²SAD rows are therefore **47.3% of the malicious PPTX training population**. 62 features; threshold 0.995888; active/full enforcement since 2026-11-17T13:30:07Z.
- **Inactive `office_shared_candidate v0.3.0`** — 9,953 rows, including the same 112 MOD²SAD rows (pptx/malicious source count 112).

**Caveats (recorded, not resolved):** 101 of the 112 training rows are stored as `.rejected` yet were included in training; the per-row container mapping between the `.rejected` storage and the corpus `pptx` detection was never persisted in readable E: records. `mb_pptx_verified.json` has 126 entries but only 2 SHA overlaps with the 115 candidates — recorded as a manifest inconsistency.

**Evidence:** `consolidated_corpus.jsonl` (`5ea2abf2…`), `consolidated_report.json` (`00c11d7b…`), `mod2sad_ppt_candidates.json` (`9107b6f0…`), `mod2sad_mb_lookup.jsonl` (`f841863e…`), `mb_pptx_verified.json` (`dd52b37d…`), `D:\MalGuard\models\pptx_candidate_v0.6.0.json` (`ea629a6b…`).

---

### 2.4 Govdocs1_MacroBenign_Followup — **YES, 27 training rows**

**Location:** `E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\` (verified; read-only).

**Contents (exact):**

| Source | Office files | Detail |
|---|---:|---|
| Apache POI test-data | 1,096 | doc 160 · docx 130 · docm 4 · dotx 4 · xls 418 · xlsx 353 · xlsb 11 · xlsm 14 · xltx 1 · ods 1 (plus 1,152 total fixtures including images/text) |
| Zenodo XLSM | 5 | 5 `.xlsm` (2.82 MB; 4 with `vbaProject.bin`) |
| DikeDataset benign OLE | 100 | 100 `.ole` (60 OOXML / 40 CFB; author labels) |
| **Total Office files** | **1,201** | all benign by provenance/author label |

**What it actually contributed:**

- The macro-benign candidate pool is **6,218** files: 6,133 Govdocs quarantine `.xls` + **70 POI** + 10 Govdocs `.doc` + **5 Dike CFB** + **1 Dike OOXML**. So **76 follow-up files** entered the candidate pool.
- The active Excel model's **2,000** macro-benign training rows were sampled from that pool. Exact SHA-256 intersection: **27 follow-up files are in the 2,000** — **25 Apache POI** + **2 Dike**. That is **1.35% of the 2,000 macro rows** and **0.30% of the 8,909 Excel training rows**.
- 1,968 of the 2,000 are Govdocs quarantine `.xls` (`macro_benign` pool); 5 rows are attributable to neither the Govdocs inventory nor a follow-up file — **Unknown / Not recorded**.
- The 4,218-file macro holdout is the remainder of the same 6,218 pool. The release check describes it as "Govdocs1 macro-bearing `.xls` holdout"; its exact per-source composition was not persisted. The **3.34% FPR (141/4,218)** is therefore a holdout FPR, not an isolated follow-up-corpus metric.
- The 5 Zenodo `.xlsm` files were **not** in the 2,000 training sample (no SHA match); they remain in the acquired corpus.

**Verdict:** the folder was **not** a large independent benign-macro training source — the decisive benign-macro population came from the Govdocs quarantine (6,133 `.xls`). Its actual training contribution is 27 rows, dominated by 25 POI fixtures. It did **not** provide the DOCM/XLSM training data needed for a Word/Excel OOXML model: only 4 `.docm` and 14 `.xlsm` POI files exist, and no DOCM/XLSM model was trained from them.

**Evidence:** `dike_benign_ole_sha256.json` (`03f70fef…`), `zenodo_xlsm\manifest.json` (`9fe35c0a…`), `D:\MalGuard\experiments\govdocs1_pilot\audit\followup_2026-11-12\macro_population_inventory.csv` (`bec02bea…`), `D:\MalGuard\experiments\govdocs1_macro_robustness\audit\feature_order_repair_2026-11-12\split_manifest_excel.csv` (`546675f2…`), `D:\MalGuard\docs\reports\GOVDOCS1_MACRO_ROBUSTNESS_AND_DATA_RECONCILIATION_REPORT.md` (`652eaa16…`).

---

## 3. Dataset → model mapping (required table)

Counts are training rows unless stated. "CFB" = OLE/CFB container; "OOXML" = ZIP/OPC package.

| # | Dataset | Exact source path | Ingestion evidence | Experiment / model | Rows used | Status | Serving route |
|---|---|---|---|---|---|---|---|
| 1 | Govdocs1_Pilot_10GiB | `E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB` | 67,153-row `file_inventory.csv`; 3,710 ranged `.doc`; 62,635 `.xls` | `govdocs1_pilot / legacy_excel v0.1.0` | benign 4,000 `.xls` + malicious 2,909 CIC | **Inactive**, not registered | none |
| 2 | Govdocs1_Pilot_10GiB | same | same | `govdocs1_pilot / legacy_word v0.1.0` | benign 2,904 `.doc` + malicious 7,219 CIC | **Inactive**, not registered | none |
| 3 | Govdocs1_Pilot_10GiB | same | same + macro pool | `govdocs1_macro_robustness / excel v0.3.0` | benign 4,000 macro-free + 2,000 macro-benign (1,968 Govdocs + 27 follow-up + 5 unknown) + malicious 2,909 CIC | **ACTIVE** | `.xls` → `excel v0.3.0` |
| 4 | Govdocs1_Pilot_10GiB | same | same | `govdocs1_macro_robustness / word v0.3.0` | benign 2,904 `.doc` + malicious 7,219 CIC | **ACTIVE** | `.doc` → `word v0.3.0` |
| 5 | CIC_Trap4Phish | `I:\dataset CIC_Trap4Phish_2025_Dataset` | 80,197-row manifest; 70,973 vectors | `cic_trap4phish_2025 / word v0.1.0` | 17,686 (10,200 benign + 7,486 malicious feature-eligible) | **Experimental, inactive**, not registered | none |
| 6 | CIC_Trap4Phish | same | same | `cic_trap4phish_2025 / excel v0.1.0` | 19,998 (10,000 benign + 9,998 malicious) | **Experimental, inactive**, not registered | none |
| 7 | CIC_Trap4Phish | same | same | `cic_trap4phish_2025 / pdf v0.1.0` | 17,821 | **Experimental, inactive**, not registered | none |
| 8 | CIC_Trap4Phish | same | same | `cic_trap4phish_2025 / html v0.1.0` | 15,463 | **Experimental, inactive**, not registered | none |
| 9 | CIC_Trap4Phish | same | same | `govdocs1_macro_robustness / word v0.3.0` (malicious side) | 7,219 (1,028 `.doc` + 6,191 `.docx` CFB) | **ACTIVE** | `.doc` → `word v0.3.0` |
| 10 | CIC_Trap4Phish | same | same | `govdocs1_macro_robustness / excel v0.3.0` (malicious side) | 2,909 (1,245 `.xls` + 1,664 `.xlsx` CFB) | **ACTIVE** | `.xls` → `excel v0.3.0` |
| 11 | MOD²SAD A-1 | `E:\MalGuard-data\powerpoint` | 53,624-row lookup; 115 candidates; 115 files; 112 rows | `powerpoint_office_ml / pptx v0.6.0` | 112 of 237 malicious pptx rows (47.3%); benign 551 | **ACTIVE**, full enforcement | `.pptx/.pptm` → `pptx v0.6.0` |
| 12 | MOD²SAD A-1 | same | same | `powerpoint_office_ml / office_shared v0.3.0` | 112 of 9,953 rows | **Inactive**, report-only | none (wrong target: `powerpoint_ooxml`) |
| 13 | Govdocs1_MacroBenign_Followup | `E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup` | 1,201 Office files; 76 in the 6,218 pool | `govdocs1_macro_robustness / excel v0.3.0` | 27 of 2,000 macro-benign rows (25 POI + 2 Dike) | **ACTIVE** | `.xls` → `excel v0.3.0` |
| 14 | Derived PowerPoint corpus | `E:\MalGuard-data\powerpoint\manifests\consolidated_corpus.jsonl` | 1,936 rows; digest `5ea2abf2…` | `powerpoint_office_ml / pptx v0.6.0` | pptx 551 benign / 237 malicious | **ACTIVE** | `.pptx/.pptm` → `pptx v0.6.0` |
| 15 | Derived PowerPoint corpus | same | same | `office_shared v0.3.0` | 9,953 mixed Office rows (7,568 / 2,385) | **Inactive**, report-only | none |
| 16 | *(not trained)* | — | `exp-014-office-ooxml` dataset inventory | `ooxml_candidate v0.1.0` | 0 — `TRAINING_BLOCKED_INSUFFICIENT_DATA` | **No artifact, no model** | none |

**Reading the table:** rows 1–2 are the pilot's evidence that Govdocs + CIC can train legacy models; rows 3–4 and 9–10 are the **production lineage** actually serving today; rows 5–8 are CIC's own experimental models that never left the experiment directory; rows 11–12 and 14–15 are the two PowerPoint lineages; row 13 is the follow-up's exact 27-row contribution; row 16 is the DOCX/XLSX model that never existed.

---

## 4. Model → route mapping (required table)

### 4.1 Office models

| Model | Target analyzer | Active | Extensions | Route / gate | Threshold | Features | Training provenance | Production behaviour |
|---|---|---|---:|---|---:|---:|---|---|
| `word_candidate v0.3.0` | `legacy_word` | **YES** (top-level `is_active: true`) | `.doc` only | `legacy_office` → `_predict_legacy_word` (re-checks `.doc`) | 0.913139 | 88 | Govdocs 2,904 benign `.doc` + CIC 7,219 malicious | Scores `.doc`; `.docx/.docm` withheld |
| `excel_candidate v0.3.0` | `legacy_office` | **YES** | `.xls` only | `legacy_office` → `_score_legacy_document(..., "legacy_office")` | 0.005328 | 88 | Govdocs 4,000 + 2,000 macro-benign (27 follow-up) + CIC 2,909 malicious | Scores `.xls`; `.xlsx/.xlsm` withheld |
| `ppt_candidate v0.1.0` | `legacy_powerpoint` | **YES** | `.ppt .pps .ppa .ppam .pot` | `legacy_office` → `_predict_legacy_ppt` (`_LEGACY_PPT_SUFFIXES`) | 0.941010 | 45 | **Unknown / Not recorded** — sidecar has no dataset identity/digest; evidence class C | Scores the listed legacy PPT suffixes |
| `pptx_candidate v0.6.0` | `powerpoint_ooxml` | **YES**, full enforcement | `.pptx .pptm` | `ooxml` → `_predict_pptx_ooxml` → `_is_presentationml_package` | 0.995888 | 62 | Consolidated PPTX corpus 551 benign / 237 malicious; 112 MOD²SAD | Scores PowerPoint OOXML only |
| `office_shared_candidate v0.3.0` | `powerpoint_ooxml` | **NO** — inactive, report-only | — (target mismatch) | Registered but never routed | 0.105 | 89 | 9,953 mixed Office rows | **Cannot serve DOCX/XLSX even if activated**; target is `powerpoint_ooxml` |
| `cic_trap4phish_{word,excel,pdf,html} v0.1.0` | format-specific | **NO** — experimental | — | Not in registry | varies | 45/89 | CIC feature matrices | No route |
| `govdocs1_pilot legacy_{word,excel} v0.1.0` | `legacy_word` / `legacy_office` | **NO** — experimental | — | Not in registry | — | 88 | Govdocs + CIC pilot | No route |
| `ooxml_candidate v0.1.0` | `ooxml` (designed) | **NO** — never trained | — | No artifact | — | 87 (schema only) | `TRAINING_BLOCKED_INSUFFICIENT_DATA` | No route |

**Note on the nested `activation.is_active: false` field:** in both word/excel v0.3.0 sidecars, the nested `activation` object is a **registration-time** record (eligible, auto_activate false, activation performed by a reviewed script). The authoritative top-level field is `is_active: true`, confirmed by the route inventory, the integration report, and the API model listing.

### 4.2 Other serving models (unchanged, out of scope)

| Model | Target | Active | Scope |
|---|---|---|---|
| `win32_candidate v0.3.0` | `pe` (win32) | YES | native PE — not audited here |
| `win64_candidate v0.3.0` | `win64` | YES | native PE — not audited here |
| `dotnet_candidate v0.1.0` | `pe` (dotnet) | YES | managed PE — not audited here |
| `elf_candidate v0.2.0` | `elf` | YES | ELF — not audited here |
| `pdf_candidate v0.3.0` | `pdf` | YES | PDF — not audited here |
| `powershell_candidate v0.1.0` | script service | YES, experimental | PowerShell-eligible scripts — not audited here |
| `apk_candidate v0.3.0` | APK service | YES, experimental | APK — not audited here |

### 4.3 Route gate evidence

- `malguard\execution\executor.py`: `_is_presentationml_package` defined at line 96; `_predict_pptx_ooxml` calls it at line 1188 and raises `MLUnavailable("PowerPoint OOXML model scores PresentationML packages only")` at line 1197.
- `malguard\ml\compatibility.py`: the OOXML contract is `check("ooxml", "powerpoint_ooxml")`; there is no Word/Excel OOXML target contract.
- Successful live routing evidence (2026-11-13 integration): `.xls` → excel v0.3.0 (malicious fixture 0.99994), `.doc` → word v0.3.0 (malicious fixture 0.99993), `.docx`/`.xlsx` → ML withheld (`inconclusive`), `.ppt` legacy → withheld, `.pptx` → withheld in that pre-activation run. The P5 demo and route inventory record the later pptx v0.6.0 full-enforcement activation.

---

## 5. Why DOCX/XLSX remain static-only

This is a **deliberate release decision backed by six independent obstacles**. Removing any one would not be enough.

1. **No active model targets Word/Excel OOXML.** The registry's active Office targets are `legacy_word` (`.doc`), `legacy_office` (`.xls`), `legacy_powerpoint` (`.ppt` family), and `powerpoint_ooxml` (`.pptx/.pptm`). There is no `word_ooxml` or `excel_ooxml` target. The mixed candidate `office_shared v0.3.0` declares `target_analyzer: powerpoint_ooxml`, so even activation would route it to PowerPoint packages.
2. **The executor withholds non-PresentationML packages before scoring.** `_predict_pptx_ooxml` reads the package, calls `_is_presentationml_package`, and returns `MLUnavailable` with the reason "PowerPoint OOXML model scores PresentationML packages only" for DOCX/DOCM/XLSX/XLSM. No feature vector is built. This is a code-level gate, not a policy note.
3. **The compatibility matrix has no DOCX/XLSX ML contract.** The OOXML pairing is `ooxml → powerpoint_ooxml` only. There is no matrix entry that would authorize a Word/Excel OOXML model, so adding one would require a code and contract change — outside this audit's read-only scope.
4. **The only model designed for DOCX/XLSX was never trained.** `exp-014-office-ooxml / ooxml_candidate v0.1.0` stopped at `TRAINING_BLOCKED_INSUFFICIENT_DATA` (2026-11-10): 87-feature schema and extractor ready, but no DOCM/XLSM source, no benign macro-enabled documents, CIC registration-blocked at the time, MalwareBazaar API key unavailable, MOD²SAD not publicly accessible. No artifact exists; the experiment contains only inventory/config/readiness files.
5. **The data that did arrive is insufficient or mis-targeted for a Word/Excel OOXML model.** CIC has **no** `docm`/`xlsm` and its malicious `.docx`/`.xlsx` are CFB containers — they train legacy behaviour, not OOXML. The follow-up corpus has only 4 `.docm` + 14 `.xlsm`, and the Zenodo 5 `.xlsm` were not used. `office_shared v0.3.0` did assemble DOCX/XLSX rows (1,013 benign DOCX / 199 malicious; 1,017 benign XLSX / 42 malicious — with DOCM/XLSM collapsed into those detected types), but its per-format DOCX/XLSX test metrics were never persisted, and its target is PowerPoint OOXML.
6. **The P4 release decision chose static-only for the defense.** P4 (2026-11-17) verified DOCX/XLSX static analysis is real and tested (28-key OOXML vector, macro/embedded/external-relationship indicators, safe fail-closed fallback) and decided **option (a)**: ship DOCX/XLSX as *static-analysis-only, ML inconclusive*; activating the shared candidate (option b) is post-defense work. The decision is recorded in `MALGUARD_P4_DOCX_XLSX_COVERAGE_AUDIT.md` and `MALGUARD_FINAL_ROUTE_INVENTORY.md`.

**Net effect:** DOCX/XLSX get format recognition, static analysis, risk scoring, and an honest `inconclusive` verdict — but **no ML probability**. Presenting a DOCX/XLSX risk score as a learned verdict would be unsupported by the current registry and executor.

---

## 6. Evidence quality, limitations, and unresolved items

### 6.1 Metrics and evidence classes

| Claim | Value | Evidence class / caveat |
|---|---|---|
| Word v0.3.0 validation MCC | 1.0000 | Validation-only selection; validation split 1,518 rows. Near-perfect = likely corpus separability. |
| Word v0.3.0 test MCC / FPR | 0.99842 / 0.0 | **Previously observed** test (inspected during repair_v2); not a blind holdout. |
| Excel v0.3.0 validation MCC | 0.9846 | Validation-only selection; validation split 1,336 files. |
| Excel v0.3.0 test MCC / FPR | 0.96915 / 1.6456% | **Previously observed** test; not a blind holdout. |
| Excel v0.3.0 macro holdout FPR | **3.34% (141/4,218)** | Independent of train/validation; **provisional benign-candidate labels**, not confirmed ground truth. |
| pptx v0.6.0 test MCC / FPR / recall | 0.95952 / 0.0 / 0.94286 | Evidence class **C** — recorded at registration, not independently reproduced; split description "not recorded". |
| office_shared v0.3.0 test MCC / FPR / recall | 0.97465 / 0.5254% / 0.97808 | Evidence class **C**; inactive; no DOCX/XLSX per-format test metrics persisted. |
| CIC dedicated candidates | MCC 1.000 / 0.998 / 0.986 / 0.850 | Same-source benign vs malicious; not production. |

### 6.2 Recorded defects and unresolved items

1. **Corpus separability.** Govdocs benign vs CIC malicious; CIC benign vs malicious from different collection paths. MCC ≈ 1.0 is not evidence of real-world generalization. The repo's own activation reports label the models experimental and the test splits previously observed.
2. **Word macro robustness is not established.** The Word sidecar states the benign macro-bearing Word population is "effectively none (1 `.doc` in the 6,218-row macro-benign pool)". The Word model has no macro-positive benign training and therefore no validated macro robustness.
3. **Excel macro FPR is provisional.** 3.34% is against `provisional_benign_candidate` labels; the release check explicitly says this is an upper-bound estimate, not confirmed ground truth.
4. **MOD²SAD storage anomaly.** 103 of the 112 training rows are stored as `.rejected`; the per-row mapping to the corpus's `pptx` detection is **Unknown / Not recorded**. The training corpus digest is verified, but the storage semantics are not explained.
5. **`mb_pptx_verified.json` inconsistency.** 126 entries; only 2 SHA overlaps with the 115 candidates. Recorded, not resolved.
6. **CIC Word count gap.** 7,219 used of 9,570 Word CFB-family files. The 2,351-file difference is **Unknown / Not recorded** per file; feature-extraction eligibility and overlap handling are the recorded mechanisms.
7. **CIC benign Word excess.** 10,200 local vs 10,000 official: 51 redundant duplicate rows (45 groups) + 149 additional unique contents; the exact official subset cannot be identified from the delivered materials. PDF benign is 9,997 vs 10,000 (3 companion files).
8. **Follow-up attribution gap.** 27 of the 2,000 macro-benign rows are exact follow-up files; 5 rows are attributable to neither the Govdocs inventory nor a follow-up file. **Unknown / Not recorded.**
9. **`ppt_candidate v0.1.0` lineage.** The sidecar records no dataset identity/digest (evidence class C); its training population is **Unknown / Not recorded**. Do not claim it descends from the consolidated PowerPoint corpus without new evidence.
10. **D: repair.** The 2026-11-17/18 damage made model joblibs and caches unreadable; after the repair, the 43 D: files hashed in this audit are readable and match the artifact SHA-256 values recorded in their sidecars. This audit did not re-run the P5 freeze-manifest comparison; it verified the sidecar↔artifact bindings for the Office models it used.
11. **No AV engine.** All Govdocs/follow-up benign labels are provenance + static-policy labels; "benign" is not confirmed by an engine.
12. **No DOCX/XLSX per-format test metrics.** `office_shared v0.3.0` persists aggregate + PowerPoint slice metrics only. Any claim about its DOCX/XLSX accuracy would be unsupported.

---

## 7. Evidence register (key files and SHA-256)

Full register: `experiments\office_dataset_provenance_audit\evidence_index.json` (65 files: 43 D: + 22 E:/I:).

### 7.1 D: artifacts and sidecars

| File | Bytes | SHA-256 |
|---|---:|---|
| `models\word_candidate_v0.3.0.json` | 6,653 | `4904fe3c0e7fcd83dbf567cbc141b64315178bffe921af0a883aed87dadb398c` |
| `models\word_candidate_v0.3.0.joblib` | 252,998 | `d647b96123f79ce55aef0f8d418005169857818016d4a57a8a8ba505450e3398` |
| `models\excel_candidate_v0.3.0.json` | 6,476 | `42560dddcbe647113577634d5fc7decf4ed8771db2bd2b23432cd0cea800d08c` |
| `models\excel_candidate_v0.3.0.joblib` | 1,049,592 | `a60df075a063f15c919202043c5a32fc1cc5279535119604b7f61188628529fe` |
| `models\ppt_candidate_v0.1.0.json` | 12,978 | `30c619b965cdab85127c07f5292dc254f49a0184cf3b1b4b7ea147244b9e0085` |
| `models\pptx_candidate_v0.6.0.json` | 18,565 | `ea629a6bc58bd3c384fa17118eb945b12d8505c353d1fddc5dccbfb99ee0bf65` |
| `models\pptx_candidate_v0.6.0.joblib` | 397,412 | `9fd6055a7bf3198f4661853a38ff1d2adb201dce2095daf13e274c940835cf09` |
| `models\office_shared_candidate_v0.3.0.json` | 7,786 | `b1defde2caf42bbbfb34442518e91dab8fd1e3b3606e4315a679bd7080f982b8` |
| `models\office_shared_candidate_v0.3.0.joblib` | 933,636 | `1f08a3756f0d0b46c3760cd174d891fd38253d2b916fdf87dfcf7890dd1c5a0f` |
| `experiments\govdocs1_pilot\training_results.json` | 14,335 | `c3b642afc8a8b292c32b544034a5260d81e22fdcc19e5ba584d9d985a1cf0bcd` |
| `experiments\cic_trap4phish_2025\manifest\dataset_manifest.csv` | 19,570,980 | `7fa3b2f0ae87048a0294c4cf935d28b116713d2b0ee1b3f1a36c1375fbbf795b` |
| `...\audit\final_reconciliation\ole_cfb_count_reconciliation.json` | 5,725 | `f5ec943fa74e581355f2bcc5dac899b7cc66d8b43aa79ce8904d6001211d93fa` |
| `...\audit\final_reconciliation\official_vs_local_counts.json` | 5,971 | `8d4be0027e285a8209d8b834f55a569b30f9594e686cc3e2a01df8d7e240cb34` |
| `...\evaluation\all_formats_summary.json` | 1,768 | `7f3f620a8fe4262cc8b885ffa80348b9e04d4abce540375a6d6c598d47be3737` |
| `experiments\govdocs1_macro_robustness\...\training_manifest.json` | 9,760 | `a8600d308b9cba2a0c20dcaaf4a5a106af3020e049a14bb81a3bdef4ebe1da10` |
| `experiments\govdocs1_macro_robustness\...\dataset_integrity.json` | 2,651 | `567652d03e58a12c041fcd8ae141120cf7ff08d55fedad9cbf0a0ede0a40d236` |
| `experiments\govdocs1_macro_robustness\...\split_manifest_excel.csv` | 729,900 | `546675f2cb8df00794231f3df8f3578764974a05d7705ac4f3c588f5b02c72c4` |
| `experiments\govdocs1_macro_robustness\...\macro_holdout_evaluation.json` | 20,968 | `6d8d07841f9b920a8b8bff2adfcc0cc195adefc703dd0c6ee83f8ac9fdae9fc1` |
| `experiments\powerpoint_office_ml\office_shared_candidate_v0.3.0.sidecar.json` | 4,241 | `671b13ae66736ac2d8973a5c5f31b456eb9ebdcda5bf2faa2ab68078f050285d` |
| `experiments\powerpoint_office_ml\cache\rows_office_shared.json` | 2,824,410 | `7bb5c23ddcf5af6d952d7925e7add4ff285021b2b37e01c3f6f194e53b7871a5` |
| `experiments\exp-014-office-ooxml\evaluation\candidate_readiness.json` | 2,386 | `8208e43271264bf9615289a059af410680ba568f49a532a583dfd05d523d405e` |
| `malguard\execution\executor.py` | 67,130 | `f194fe5749c07a95a4b17dc160f4988bc8813f810bf66f4a797470c25aa579ba` |
| `malguard\ml\compatibility.py` | 15,222 | `547b6606781ea859a6c1f942ef20b2b6f5f1099c88ef7e87ee545b1eccb70238` |
| `docs\reports\MALGUARD_FINAL_ROUTE_INVENTORY.md` | 15,361 | `d4a58444f47da6884029b614c1fa4eeff5904b8bfc4d6d0beb5fc2a6f52b75ea` |
| `docs\reports\MALGUARD_P4_DOCX_XLSX_COVERAGE_AUDIT.md` | 28,944 | `99c68ba6850071dc7bbc3fc4b0f55f09293bb0ca9b33bf95f0b4c2dc609a9cb5` |

### 7.2 E:/I: dataset evidence

| File | Bytes | SHA-256 |
|---|---:|---|
| `E:\...\Govdocs1_Pilot_10GiB\manifests\phase5_features_train.py` | 16,303 | `a2e5312232e309fbb2f1b1f8e02a0c6df2d5132504102814d1ebaf0a3bed2e88` |
| `E:\...\Govdocs1_Pilot_10GiB\logs\phase5_features_train.log` | 49,074 | `b19779cf69776bb7960b84a247c5e907473e9eb2be40dbd80398a4e4f3f5d896` |
| `E:\...\Govdocs1_Pilot_10GiB\manifests\file_inventory.csv` | 18,864,285 | `d2476894c7baf83ebd06ba0addbd06e4a964ccafa3ef7c36e77f87b2f53e2ed5` |
| `E:\MalGuard-data\powerpoint\manifests\consolidated_corpus.jsonl` | 1,245,379 | `5ea2abf23e902508d1110d91baca59bce5d789d4f31acece2ceffa43e12271dd` |
| `E:\MalGuard-data\powerpoint\manifests\consolidated_report.json` | 835 | `00c11d7b5d05467b40e59a2654d9e02b9a46a99de0a24925903e2ec176f8ab25` |
| `E:\MalGuard-data\powerpoint\manifests\mod2sad_ppt_candidates.json` | 42,510 | `9107b6f0df004e213b127455e2b372bf7b530aa6c0333c7554d783cba513bb2e` |
| `E:\MalGuard-data\powerpoint\manifests\mod2sad_mb_lookup.jsonl` | 16,914,514 | `f841863e0cf831c2bebb9d8b51645d1c94769a77c8851a9caea3f4f0854f668a` |
| `E:\MalGuard-data\powerpoint\manifests\mb_pptx_verified.json` | 39,925 | `dd52b37deb8a165ae8819949724d0a0d8210475c43c918584026612c591ac0c1` |
| `E:\MalGuard-data\powerpoint\manifests\office_dataset_inventory.jsonl` | 3,653,126 | `cff08e1696ff2999faf3364531a4c3ce6c03146e38e8cac385d45b65264cb593` |
| `E:\...\Govdocs1_MacroBenign_Followup\dike_benign_ole_sha256.json` | 14,303 | `03f70fef8282e27704772341e96bdce0477848da9fd809d1afed5fb1608dccad` |
| `E:\...\Govdocs1_MacroBenign_Followup\zenodo_xlsm\manifest.json` | 1,271 | `9fe35c0a5b849d0727e2b33c533cad59a4928d59c67cd4dc26eb204b94862f01` |
| `I:\...\Source Files\readme.txt` | 5,791 | `bf8b73fa6f5beee4069f0ed10836389ff4c97731a0b86967f527514b893e426e` |
| `I:\...\Final CSV\Readme.txt` | 5,297 | `d3114cdb7b36f6d1090f3d74efa6ddff5a5de3c7caee3331da1949599ded2f17` |

---

## 8. Deliverables and scope compliance

| Deliverable | Path |
|---|---|
| This report | `D:\MalGuard\docs\reports\MALGUARD_OFFICE_DATASET_PROVENANCE_AUDIT.md` |
| Dataset → model mapping | `D:\MalGuard\experiments\office_dataset_provenance_audit\dataset_to_model_mapping.json` |
| Evidence index (65 files, SHA-256) | `D:\MalGuard\experiments\office_dataset_provenance_audit\evidence_index.json` |

**Scope compliance:** no dataset was moved, renamed, or reorganized; no sample was executed; no model was retrained, no threshold/schema/sidecar/route was changed; no download was made; no commit was created. The four dataset locations and `E:\MalGuard-data` were read only. D: was accessed only after the user's explicit confirmation; the only writes are the three deliverables above.

**Bottom line:** the acquisition effort was not wasted — every dataset reached training in some proportion. But the production gap for DOCX/XLSX is not a data-acquisition failure alone: it is the combination of a missing Word/Excel OOXML target, an executor gate that withholds those packages, a never-trained `ooxml_candidate`, and a deliberate P4 decision to ship static-only for the defense. The active legacy Word/Excel models are real and trained on Govdocs + CIC; they do not generalize to OOXML, and the report should never present them as if they do.
