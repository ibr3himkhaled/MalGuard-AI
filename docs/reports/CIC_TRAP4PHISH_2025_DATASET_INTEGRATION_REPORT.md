# CIC-Trap4Phish 2025 Dataset Integration Report

**Project:** MalGuard – AI-Assisted Intelligent Threat Detection & Risk Assessment
**Task:** Integration, analysis, and isolated AI model development on the CIC-Trap4Phish 2025 dataset
**Dataset location (external, untouched):** `I:\dataset CIC_Trap4Phish_2025_Dataset`
**Experiment artifacts:** `experiments/cic_trap4phish_2025/`
**Date:** 2026-11-12
**Status:** Complete — static analysis only; **no production model, threshold, routing, or artifact was changed; nothing was committed or pushed.**

---

## 1. Dataset Overview

- **Identity:** CIC-Trap4Phish 2025 (Nejati et al., Canadian Institute for Cybersecurity, University of New Brunswick). Official framing per the CIC dataset page: *"A Unified Multi-Format Dataset for Phishing and Quishing Attachment Detection"* — five formats (Word, Excel, PDF, HTML, QR codes; the QR-code subset referenced officially is **not present** in the delivered copy).
- **License:** Creative Commons Attribution-NonCommercial 4.0 (CC BY-NC 4.0), stated in the LICENSE sections of two bundled readmes (`Source Files/readme.txt`, `Feature Extraction Code/Readme.txt`); the official CIC page carries no license statement. Research/non-commercial use only with citation; see § Final Audit Reconciliation for implications and flagged ambiguities. This constrains any production use of models trained on it.
- **Delivered layout:** `Source Files/` (8 distribution ZIPs plus extracted trees), `Final CSV/` (the authors' own pre-extracted feature CSVs per format), `Feature Extraction Code/` (4 Jupyter notebooks + readme).
- **Labels:** carried exclusively by folder names (`Benign_*` / `Malicious_*`). No per-sample label CSV, no metadata channel, no threat-category field. **The dataset does not distinguish malware from phishing** — a limitation documented throughout this report.
- **Declared formats:** Word (`.doc/.docx`), Excel (`.xls/.xlsx`), PDF (`.pdf`), HTML (`.html`).

## 2. Verified Sample Counts (filesystem evidence, not estimates)

The audit pipeline (`scripts/ml/cic_trap4phish_audit.py`) hashed and structurally inspected every file under `Source Files/`:

| Item | Count |
|---|---|
| Sample files audited | **80,197** |
| Distribution ZIPs cross-checked | 8 |
| Total sample bytes | 12.30 GB |
| **Unique SHA-256 contents** | **70,987** |
| Exact-duplicate rows (extra copies) | 9,210 (5,789 duplicate groups) |
| Cross-label conflict hashes | **5** (see §7) |
| Non-sample companion files (desktop.ini, stray csv/txt) | 6 (excluded from samples) |

Extraction coverage (`scripts/ml/cic_trap4phish_extract.py`): **70,973 unique 88-key document-feature vectors across ALL four formats** (the HTML samples' 88-key document-schema rows are included in this matrix) plus a **separate 15,468 × 44 HTML-specific feature matrix over the same 15,468 HTML content hashes** (an additional feature view, not additional samples — see the accounting table in § Final Audit Reconciliation). **Zero extraction errors**; 19 samples not extracted (14 unsupported/corrupt, 3 empty, 2 oversized > 64 MB guard).

## 3. Benign / Malicious Distribution (original labels preserved)

| Format folder | Benign | Malicious |
|---|---|---|
| Word | 10,200 | 10,000 |
| Excel | 10,000 | 10,000 |
| PDF | 9,997 | 10,000 |
| HTML | 10,000 | 10,000 |
| **Total** | **40,197** | **40,000** |

Near-perfect class balance. The 3 benign-PDF shortfall is the authors' own extraction loss (their `Final CSV` shows the same 700-file benign-PDF gap source; 3 benign `.docx` are 0-byte empty files).

## 4. File-Format Distribution (content-based detection)

Detected via `malguard.core.file_type_detector` magic/container validation plus content-based recovery classes for files the strict detector honestly refuses:

| Detected content class | Files | Notes |
|---|---|---|
| OOXML (zip + [Content_Types].xml) | 27,280 | true `.docx`/`.xlsx` packages |
| PDF | 19,996 | |
| HTML (textual, no magic exists) | 19,992 | bounded text sniff |
| **OLE-CFB containers** | **9,866** | **9,856 carry mismatched OOXML extensions**: 8,191 `.docx` (Word) + 1,665 `.xlsx` (Excel); the other 10 carry correct legacy extensions (5 Word `.doc`, 5 Excel `.xls`) |
| Legacy OLE office (.doc/.xls) | 2,613 | |
| ZIP container in `.doc` | 346 | extension mismatch |
| RTF in `.doc` | 81 | extension mismatch |
| Truly unsupported/corrupt | 14 | |
| Empty (0-byte) | 3 | benign `.docx` |
| Archive-detected `.xlsx` | 6 | |

Validation statuses: `ok` 69,876 · `extension_mismatch` 10,302 · `unsupported_or_corrupt` 14 · `empty_file` 3 · html-text-recovered 2.

Size distribution: median ≈ 50 KB; p99 ≈ 1.1 MB; max sample ≈ 5 MB; only the 8 distribution ZIPs exceed 64 MB (up to 3.38 GB).

## 5. Label Semantics and Limitations

This is the most important finding of the audit. **The labels do not mean "malware".**

- **Malicious Word:** filenames are SHA-256-like hashes (MalwareBazaar naming), often with byte-identical `__1`-suffixed twins. The corpus is dominated by **OLE-CFB containers under `.docx`/`.doc` extensions** (8,196 files: 8,191 `.docx` + 5 `.doc`). Stream-level inspection (§ Final Audit Reconciliation) confirms **VBA/macro-related structures observed in 9,563 of the 9,570 Word CFB-family samples**; the remaining 7 are 2 with confirmed encryption streams and 5 plain OLE without macro or encryption markers observed. The dataset label is preserved verbatim; malice per sample is not independently re-verified.
- **Malicious Excel:** 1,670 OLE-CFB containers (1,665 under `.xlsx` + 5 `.xls`) plus 1,239 legacy-detected `.xls` — 2,909 CFB-family samples — alongside OOXML packages containing binary `workbook.bin` macro sheets (`xl/macrosheets/`).
- **Malicious PDF/HTML:** phishing-driven (the readme and the authors' notebooks describe link/credential indicators). HTML malicious samples are phishing pages; HTML benign samples are generic web pages.
- **Therefore: "malicious" conflates malware-bearing documents and phishing content.** The label is preserved verbatim; per-sample threat-category ground truth does not exist in the dataset. Any model trained on the combined label answers *"is this suspicious (malware OR phishing)?"*, which is exactly MalGuard's document-malware risk framing but must not be reported as pure malware detection for HTML/PDF.
- **Benign provenance is weak:** benign Word files are human-named documents (Ukrainian administrative/legal titles, consistent with a collected corpus); benign Excel files are synthetic (`benign_sample_N.xlsx`); benign HTML is anonymous (`sample_NNNNN.html`). Quality of the benign side cannot be fully vouched for (§14).

## 6. Dataset Integrity Findings

1. **Archive ↔ extracted-tree integrity verified:** all 8 ZIPs hashed in place; member counts match the extracted trees exactly (e.g. `Benign_Excel.zip` 10,001 members ↔ 10,001 files); 5-member SHA-256 spot checks all found in the extracted tree (`audit/archive_crosscheck.json`).
2. **Massive extension falsification is a feature of the malicious corpus, not corruption:** 9,856 malicious files carry OLE-CFB content under OOXML extensions (8,191 Word `.docx` + 1,665 Excel `.xlsx`; 9,866 OLE-CFB in total once the 10 files with correct `.doc`/`.xls` extensions are added); ~427 malicious `.doc` are ZIP or RTF; ~440 HTML files begin with `<!--` comment prologs (defeating naive signature sniffing). The audit's content-based recovery classes captured all of them; only 14 files remain truly corrupt, 3 are empty, and 2 exceed the 64 MB read guard.
3. **The authors' own `Final CSV` are lossy:** 700 benign PDFs and 2 benign HTML missing; duplicate filenames in `Word_All_Features.csv` (19,972 duplicated rows); inconsistent column layouts. Our pipeline re-extracted from raw sources instead of trusting them.

## 7. Duplicate and Conflicting-Label Statistics

- 5,789 duplicate groups; 9,210 redundant rows. Dominant pattern: malicious SHA-256-named files with `__1` byte-identical twins (MalwareBazaar ingestion artifact); 16 HTML benign files are byte-identical to each other.
- **5 cross-label conflict hashes**: identical HTML bytes appear under both `Benign-HTML` and `Malicious-HTML` (one group has 16 members). Per the task policy these were **excluded entirely from all training/evaluation — never relabelled** (`duplicate_report.json`; exclusion enforced in every split manifest).

## 8. MalGuard Architecture Compatibility Matrix

Verified against the live codebase (`malguard.ml.compatibility.MODEL_COMPATIBILITY`, analyzers, schemas, model registry):

| File Format | Existing Analyzer | Existing Feature Extractor | Existing AI Model | Dataset Compatibility | Recommended Action |
|---|---|---|---|---|---|
| Word | OOXML + legacy-office detection (yes) | `document_malware_features` (88 keys, schema `document_malware 0.1.0`) — yes | `document_malware_candidate v0.1.0` (exp-011, inactive) | Partial: benign corpus is 100% OOXML; malicious corpus is 82% OLE-CFB (8,196/10,000) | Static analysis is currently more appropriate; candidate training confounded (§11, §13) |
| Excel | OOXML + legacy-office detection (yes) | same extractor — yes | exp-011 (inactive) | Good for OOXML subsets | New format-specific candidate feasible (experimental only) |
| HTML | **None — `FileTypeDetector` refuses `.html` ("unrecognised content signature")** | **None** | **None** | Gap | Additional feature-extraction work required before any production path (experiment-local extractor built for this study only) |
| PDF | PDF analyzer + thrember byte extractor (yes) | `universal_features` (231 keys, EMBER2024) + `document_malware_features` | `universal.xgboost v1.0` (**active production**, PE+PDF) | Good | Existing AI model can be improved using this dataset |

No incompatible feature schemas were combined into one model; word/excel/pdf reuse the production 88-key document-malware extractor (its schema exists precisely for this label), HTML uses a dedicated experiment-local schema.

## 9. Feature Extraction Findings

- **Reuse, not duplication:** Word/Excel/PDF went through the production `extract_document_malware_features` (~11.4 ms/sample, deterministic, bounded, static bytes-only). The raw extractor emits 88 `REQUIRED_KEYS`; the trainer-encoded `document_type_code` is appended per-format (89 features total).
- **HTML gap filled experimentally:** `experiments/cic_trap4phish_2025/repro/html_static_features.py` v0.1.0 — 44 deterministic, bounded (≤ 2 MiB window) static features: script/obfuscation tokens, forms and password inputs, external/IP-literal/punycode URLs, meta-refresh, base64/hex blobs, phishing and brand token counts. ~5 ms/sample; never renders, executes, or fetches anything.
- Extraction run: 70,973 + 15,468 unique vectors, zero errors, zero all-zero vectors, 1,773 s total. Artifact provenance (script SHA-256s, matrix digests) in `features/feature_extraction_report.json` and `repro/`.
- All processing is static: nothing rendered, opened in Office/browser, executed, evaluated, or uploaded; per-sample error isolation; 64 MB read guard.

## 10. Training Experiment Configurations

Four isolated per-format experiments (`scripts/ml/cic_trap4phish_train.py`; per-format seeds 20262111/20263111/20264111/20265111):

- **Data:** unique content hashes only; 5 conflict hashes excluded; stratified **70/15/15 train/validation/test over hash groups** (duplicates can never straddle splits); test read exactly once.
- **Models:** three fixed configurations per format — XGBoost, LightGBM, RandomForest (no hyperparameter search); class-balanced sample weights from the training partition only; no oversampling before splitting.
- **Selection:** validation-MCC-optimal threshold; **no test-set threshold tuning**.
- **Uncertainty:** 95% bootstrap CIs, 1,000 resamples.
- **Schemas recorded** in every sidecar; all artifacts under `model/<format>/` with `is_active: false`, `experimental: true`, activation explicitly not eligible.

## 11. Training and Testing Results (held-out test, single read)

| Format | Selected model | Accuracy | Precision | Recall | F1 | Bal. Acc | ROC-AUC | PR-AUC | FPR | FNR | MCC |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Word | xgboost | **1.000** | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 1.000 |
| Excel | xgboost | 0.999 | 0.998 | 1.000 | 0.999 | 0.999 | 1.000 | 1.000 | 0.002 | 0.000 | 0.998 |
| PDF | xgboost | 0.993 | 0.991 | 0.994 | 0.992 | 0.993 | 0.9998 | 0.9998 | 0.007 | 0.006 | 0.986 |
| HTML | xgboost | 0.929 | 0.901 | 0.913 | 0.907 | 0.926 | 0.976 | 0.967 | 0.061 | 0.087 | 0.850 |

Split sizes (train/val/test): word 12,379/2,652/2,655 · excel 13,998/2,999/3,001 · pdf 12,474/2,672/2,675 · html 10,823/2,318/2,322.

95% bootstrap CIs (accuracy / ROC-AUC / FPR): word [1.000, 1.000]/[1.000, 1.000]/[0.000, 0.000] · excel [0.998, 1.000]/[1.000, 1.000]/[0.000, 0.004] · pdf [0.990, 0.996]/[0.9997, 0.9999]/[0.003, 0.012] · html [0.918, 0.938]/[0.970, 0.981]/[0.049, 0.074].

**Baseline cross-checks (read-only, own thresholds):**

| Baseline | Scored on | n | Accuracy | FPR | ROC-AUC | Verdict |
|---|---|---|---|---|---|---|
| `document_malware_candidate v0.1.0` (exp-011, DikeDataset-trained) | CIC word test | 2,655 | 0.161 | **1.000** | 0.334 | Negative transfer — flags every benign file; CIC benign Word is a different population |
| exp-011 on CIC excel test | 3,001 | 0.491 | 1.000 | 0.460 | Same failure mode |
| **Production `universal.xgboost v1.0`** (thrember, zero-fill per universal schema policy) | CIC pdf test | 2,675 | 0.901 | 0.098 | 0.948 | Works, clearly improvable — the dataset-specific PDF candidate beats it by ~9 pp accuracy and ~9 pp FPR |
| HTML | — | 0 | — | — | — | No existing model (gap confirmed) |

**Control experiment** (`scripts/ml/cic_trap4phish_control.py`, `evaluation/same_container_control.json`):

- **Word control is INFEASIBLE:** every one of the 10,148 benign `.docx` is OOXML while **zero** malicious `.docx` is OOXML (all 8,191 are OLE-CFB). The word model's perfect score is therefore a **container-format artifact** ("OLE magic = malicious"), not genuine content discrimination. It must not be read as a real detection capability.
- **Excel control (benign `.xlsx` vs malicious OOXML `.xlsx`, n=17,083)** remains near-perfect (acc 0.999, MCC 0.998) and is driven by real content markers — `xl/workbook.bin` binary macro sheets and `ole_mbd` streams. This is a genuine signal, though the benign Excel files are synthetic (`benign_sample_N`), a documented quality confound.

## 12. Confusion Matrices (test split; rows = true, cols = predicted; order: benign, malicious)

| Format | | Pred benign | Pred malicious |
|---|---|---|---|
| Word (2,655) | **benign** 1,523 | 1,523 | 0 |
| | **malicious** 1,132 | 0 | 1,132 |
| Excel (3,001) | benign 1,500 | 1,497 | 3 |
| | malicious 1,501 | 0 | 1,501 |
| PDF (2,675) | benign 1,498 | 1,487 | 11 |
| | malicious 1,177 | 7 | 1,170 |
| HTML (2,322) | benign 1,445 | 1,357 | 88 |
| | malicious 877 | 76 | 801 |

Per-class performance:

| Format | Malicious P/R/F1 | Benign P/R/F1 |
|---|---|---|
| Word | 1.000 / 1.000 / 1.000 | 1.000 / 1.000 / 1.000 |
| Excel | 0.998 / 1.000 / 0.999 | 1.000 / 0.998 / 0.999 |
| PDF | 0.991 / 0.994 / 0.992 | 0.995 / 0.993 / 0.994 |
| HTML | 0.901 / 0.913 / 0.907 | 0.947 / 0.939 / 0.943 |

## 13. Per-Format Performance Comparison and Outcome Classification

| Format | New candidate | Existing baseline | Phase 7 outcome |
|---|---|---|---|
| Word | 1.000 acc — **invalid as evidence** (control infeasible; pure container-format artifact) | exp-011 fails (FPR 1.0) | **Static analysis is currently more appropriate.** No honest same-container training pair exists in this dataset; production Word risk stays with the static OOXML/OLE analyzers. |
| Excel | 0.999 acc, survives same-container control (genuine `workbook.bin` macro-sheet signal) | exp-011 fails (FPR 1.0) | **A new format-specific AI model is recommended** (experimental); benign-side synthetic quality is the caveat. |
| PDF | 0.993 acc / 0.007 FPR | production universal 0.901 acc / 0.098 FPR | **Existing AI model can be improved using this dataset** — a dataset-specific PDF candidate materially outperforms the production baseline on this corpus. |
| HTML | 0.929 acc / 0.061 FPR with a 44-feature experiment-local extractor | none exists | **Additional feature-extraction work required**: promote the HTML extractor into production (`FileTypeDetector` support + analyzer + schema) before any model path can exist. |

Required integration changes if any candidate is ever considered for activation (none performed here): new capability contract per format, schema registration, inference-service routing entries, sidecar schema bindings, GUI capability presentation — plus explicit governance for the CC BY-NC 4.0 license.

## 14. Limitations and Potential Biases

1. **Label conflation (malware vs phishing)** — no per-sample threat category; models answer "suspicious", not "malware".
2. **Word result is a format artifact** — benign 100% OOXML vs malicious 82% OLE-CFB (8,196/10,000); proven infeasible to control; excluded from any positive claim.
3. **Benign-side provenance:** benign Excel appears synthetic (`benign_sample_N`), benign HTML anonymous; real-world benign diversity is likely higher, so reported FPRs are optimistic bounds, not deployment estimates.
4. **Container-format shortcuts generalize poorly** — a "OLE magic" rule catches old malware and false-flags legitimate `.doc/.xls`; the honest signals (macro sheets, script tokens, form behaviour) are the durable ones.
5. **Cross-label conflicts and duplicates** — excluded rather than relabelled; a relabeling decision would need external ground truth (e.g. VirusTotal-style multi-scanner consensus, explicitly out of scope: no sample was uploaded anywhere).
6. **License (CC BY-NC 4.0)** constrains commercial use of any derivative model.
7. **QCode/QR subset advertised in the readme is absent** from the delivered copy.
8. **Authors' CSVs are inconsistent and lossy** — all numbers here come from our own re-extraction.

## 15. Recommended Next Steps

1. **PDF (highest value, lowest risk):** extend the document-malware evaluation protocol to a production-grade PDF candidate trained on `document_malware` schema + CIC PDF corpus; evaluate against the active universal model on a combined corpus (DikeDataset + CIC) before any replacement decision.
2. **Excel:** keep the experimental candidate inactive; first improve benign-side realism (real-world benign xlsx corpus) to remove the synthetic-benign confound.
3. **HTML:** implement production HTML support — extend `FileTypeDetector` (textual sniffing), add an HTML analyzer, register the 44-feature schema, then revisit a format-specific candidate. Until then HTML remains static-analysis-only with the experiment-local extractor as the reference design.
4. **Word:** do not train on this dataset for Word; the corpus cannot support an honest same-container experiment. If Word AI is desired, a balanced OOXML-vs-OOXML corpus must be sourced.
5. **Label refinement:** acquire or construct per-sample threat-category metadata (malware/phishing) before claiming either capability separately.
6. **Governance:** any activation requires a license-compatibility review (CC BY-NC 4.0) and the standard activation gate; none of the four candidates is eligible or active.

---

## Final Audit Reconciliation (added 2026-11-12)

This section reconciles the report against the official CIC dataset description, the delivered archives, and the saved experiment artifacts. Supporting evidence: `experiments/cic_trap4phish_2025/audit/final_reconciliation/{official_vs_local_counts.json, feature_extraction_accounting.json, ole_cfb_structure_inspection.json, evaluation_artifact_verification.json}`.

### F.1 Official vs locally delivered sample counts

Official (https://www.unb.ca/cic/datasets/trap4phish2025.html, fetched 2026-11-12): 10,000 benign + 10,000 malicious per document format.

| Format | Label | Official | Local (delivered) | Δ | Explanation |
|---|---|---|---|---|---|
| Word | benign | 10,000 | 10,200 | **+200** | see F.2 |
| Word | malicious | 10,000 | 10,000 | 0 | — |
| Excel | both | 10,000 | 10,000 | 0 | — |
| PDF | benign | 10,000 | 9,997 | **−3** | see F.2 |
| PDF | malicious | 10,000 | 10,000 | 0 | — |
| HTML | both | 10,000 | 10,000 | 0 | — |

### F.2 Exact causes of the Word/PDF count differences

**PDF benign (−3), archive-attribution:** `Source Files/PDF/PDF_Benign.zip` contains **10,000 members, of which 3 are not PDFs** — `README.txt`, `desktop.ini`, and `lcwa_gov_pdf_metadata.csv`. The archive therefore carries only **9,997 PDFs**, and the extracted tree matches it exactly (0 tree-only files). The shortfall originates **inside the distributed archive itself** (companion files shipped in the benign-PDF ZIP), not in our extraction, hashing, or duplicate handling. The authors' own `Final CSV/PDF_All_features.csv` reflects the same shortfall.

**Word benign (+200), archive-attribution:** `Source Files/Word Document/Benign_Word.zip` contains **10,201 members, of which 1 is `desktop.ini` → 10,200 `.docx`**, and the extracted tree matches exactly. Composition of the +200 rows over the official 10,000:

| Component | Count |
|---|---|
| Byte-identical duplicate rows (45 duplicate groups) | 51 |
| Additional unique SHA-256 contents beyond 10,000 | 149 |
| **Total extra rows** | **200** |

The duplicate groups are benign documents stored under slightly different human filenames (recurring Ukrainian administrative/legal templates, e.g. `0-informatsiia-12-mis-2023.docx` / `1-informatsiia-12-mis-2023.docx`); they include the three 0-byte empty files sharing one hash. **Unresolved:** the delivered materials do not identify which subset CIC counts as its official 10,000 (unique-hash count is 10,149, row count 10,200 — neither equals 10,000), so the +200 cannot be decomposed to an official subset locally. The training pipeline is unaffected: it deduplicates by SHA-256 and therefore trained on the 10,149 **unique** benign Word contents (and the split operates on unique hashes).

**Delivered subset vs complete official dataset:** the local copy contains only the four document formats. The official description additionally defines a **QR-code image subset (1,000,000 images)** and a **URL-string subset (1,048,576 URLs)** — both **absent locally**. Official per-format feature counts also differ from ours by design (43/48/40/40 extracted, 10/13 selected by the authors' SHAP+importance pipeline; MalGuard used its own production schema instead).

### F.3 Reconciled feature-extraction accounting table

Verified directly against the NPZ key arrays, `feature_rows.csv`, and the split manifests:

| Quantity | Value | Definition |
|---|---|---|
| Document-feature matrix keys (`document_malware_features.npz`) | 70,973 | unique SHA-256 content hashes with a successful 88-key extraction, **across all four formats** |
| … of which Word | 17,686 | unique word hashes |
| … of which Excel | 19,998 | unique excel hashes |
| … of which PDF | 17,821 | unique pdf hashes |
| … of which **HTML** | **15,468** | unique html hashes — **included in the 70,973 total** |
| HTML-feature matrix keys (`html_static_features.npz`) | 15,468 | the **same 15,468 HTML hashes**, viewed through the experiment-local 44-feature extractor |
| Training+validation+test pool, word/excel/pdf | 55,505 | 70,973 − 15,468 (no exclusions; the 5 conflicts are all HTML) |
| Training+validation+test pool, HTML | 15,463 | 15,468 − **5 cross-label conflict hashes** (excluded) |
| Split totals (word 17,686 · excel 19,998 · pdf 17,821 · html 15,463) | **70,968** | 70,973 − 5 conflict hashes |
| Not extracted | 19 | 14 unsupported/corrupt + 3 empty + 2 oversized |

**The two matrices are two feature views over the same HTML samples** (identical SHA-256 key sets; verified subset relationship). They must never be added together: 70,973 already contains the 15,468 HTML rows. The discrepancy between the earlier prose ("70,973 + 15,468" read as disjoint) and the 70,968 training total is fully explained by (a) HTML rows being counted once inside 70,973, and (b) the 5 conflict-hash exclusion at training time.

### F.4 Corrected OLE-CFB terminology

The original report described the malicious OLE-CFB corpus as "encrypted or legacy-structured payloads". **Corrected:** an OLE Compound File Binary container alone proves neither encryption nor malice. A bounded stream-level inspection of all 12,479 CFB-family samples was performed with a minimal CFB directory-chain parser (`final_reconciliation/ole_cfb_structure_inspection.json`); the counts below are independently re-derived from the manifest and inspection artifact (`final_reconciliation/ole_cfb_count_reconciliation.json`).

**Population definitions (not interchangeable):**

| Population | Definition | Size |
|---|---|---|
| **CFB-family** (inspection population) | every sample whose content was detected as an OLE Compound File container, i.e. `detected_file_type ∈ {ole_cfb, legacy_office}` | **12,479** |
| **OLE-CFB** | CFB containers detected directly by signature+structure (`detected_file_type = ole_cfb`) | **9,866** |
| **OLE-CFB under mismatched OOXML extensions** | OLE-CFB subset whose extension claims OOXML (`.docx`/`.xlsx`) | **9,856** (8,191 Word `.docx` + 1,665 Excel `.xlsx`) |
| **Legacy Office** | `.doc`/`.xls` containers with CFB content matching their declared extension (`legacy_office`) | **2,613** (1,374 Word `.doc` + 1,239 Excel `.xls`) |
| Samples with VBA/macro-related structures observed | stream-level structural finding | 10,662 |
| Samples with confirmed encryption indicators | `EncryptedPackage`/`EncryptionInfo`/DataSpaces streams observed | 553 |

**A. By original format and label** (all CFB-family samples carry the dataset's *malicious* label; zero benign CFB-family samples exist locally — this is why benign Word is 100% OOXML):

| Format | Label | OLE-CFB | Other CFB-family (legacy Office) | Total |
|---|---|---:|---:|---:|
| Word | benign | 0 | 0 | 0 |
| Word | malicious | 8,196 (8,191 `.docx` + 5 `.doc`) | 1,374 `.doc` | 9,570 |
| Excel | benign | 0 | 0 | 0 |
| Excel | malicious | 1,670 (1,665 `.xlsx` + 5 `.xls`) | 1,239 `.xls` | 2,909 |
| PDF / HTML | benign/malicious | 0 | 0 | 0 |
| **Total** | | **9,866** | **2,613** | **12,479** |

**B. OLE-CFB by actual extension:** `.docx` 8,191 · `.doc` 5 · `.xlsx` 1,665 · `.xls` 5 · other 0. (No other extension was observed on an OLE-CFB sample.)

**C. Structural inspection result** (mutually exclusive by declared precedence — encryption assigned before VBA, so a file carrying both `EncryptedPackage` and macro markers is counted only as encrypted; zero samples were unreadable or inconclusive; the categories sum exactly to 12,479):

| Category | Word (mal.) | Excel (mal.) | Total | Share |
|---|---:|---:|---:|---:|
| VBA/macro-related structures observed | 9,563 | 1,099 | **10,662** | 85.4% |
| Confirmed encrypted OOXML streams | 2 | 551 | **553** | 4.4% |
| Plain OLE — neither observed | 5 | 1,259 | **1,264** | 10.1% |
| Unreadable/inconclusive | 0 | 0 | **0** | 0% |
| **Total** | **9,570** | **2,909** | **12,479** | 100% |

Note: the 1,264 plain-OLE files include both `ole_cfb`-detected containers (e.g. bare `Workbook`/`SummaryInformation` streams in `.xlsx`/`.xls`) and legacy `.doc`/`.xls` samples from the 2,613 legacy-Office population.

Confirmed observations vs interpretation, kept separate:

- **Confirmed:** container signature, extension mismatch (e.g. `.docx` containing CFB), stream/storage names, VBA structure presence, ECMA-376 encryption-stream presence, Word FIB `fEncrypted` bit and XLS `FILEPASS` record checks.
- **Interpretation (not independently verified):** that the VBA content is malicious, that encrypted payloads hide malicious content, or that the 1,264 plain-OLE files are malicious. The dataset's own labels are preserved verbatim; per-sample malice was **not** re-adjudicated (no de-obfuscation, no execution, no sandboxing — none permitted).
- The word "encrypted" is supported **only** for the 553 files with observed encryption streams (ECMA-376 `EncryptedPackage`/`EncryptionInfo` — direct encryption evidence), not for the corpus as a whole; the dominant confirmed finding is **macro-structure presence**, consistent with the official page's category description ("macro-enabled, embedded payloads" for Word; "formula injection, VBA macros" for Excel).
- **Count reconciliation:** Word OLE-CFB = **8,196** (8,191 `.docx` + 5 `.doc`); 9,856 = OLE-CFB under mismatched OOXML extensions only (8,191 + 1,665); the full OLE-CFB total is **9,866**; the CFB-family inspection population is **12,479** (9,866 + 2,613 legacy Office). The Word CFB-family population used as the denominator for the 9,563 VBA figure is **9,570**.

### F.5 Clarified dataset label semantics (aligned with the official description)

The official CIC page defines the scope as **phishing and quishing (QR-phishing) attachment detection**, with per-format categories:

| Format | Official "malicious" category |
|---|---|
| Word (DOC/DOCX) | macro-enabled documents, embedded payloads |
| Excel (XLS/XLSX) | formula injection, VBA macros |
| PDF | JavaScript, obfuscated streams, embedded links |
| HTML | phishing forms, obfuscated scripts, redirects |
| QR codes / URLs | phishing URLs (absent locally) |

Accordingly, the binary label used throughout this study must be read as **"malicious/phishing-related attachment" within the dataset's scope** — not as verified malware-family ground truth, and not as a per-sample malware-vs-phishing category. No per-sample threat categories were invented; the original labels are preserved unchanged.

### F.6 Evaluation-artifact verification (read-only)

All saved artifacts were re-verified without retraining or touching anything:

- **Confusion matrices ↔ metrics:** recomputed accuracy/precision/recall/FPR/FNR from the saved tp/fp/tn/fn match the stored metrics exactly for all four formats; test-set sizes match the split-manifest `test_sha256` counts and class splits (`evaluation_artifact_verification.json`, all checks pass).
- **Sidecars:** all four candidates carry the recorded feature schema, n_features matching the evaluation reports, their original thresholds, and `is_active: false`, `experimental: true`, `status: experimental_candidate`, activation not eligible.
- **Claim audit:** the Word model's perfect score remains classified as a **dataset/container artifact** (word same-container control infeasible: 10,148 benign OOXML `.docx`, 0 malicious OOXML `.docx`); the Excel result retains its **synthetic-benign caveat** (`benign_sample_N`) despite passing the same-container control; PDF numbers remain **held-out performance on this dataset only**, not proof of general real-world superiority over the production universal model; HTML results remain **experimental** because production HTML support (detector/analyzer/schema) is not implemented.

### F.7 License verification

- **CC BY-NC 4.0 is documented in two bundled readmes** (`Source Files/readme.txt`: "released under the Creative Commons Attribution-NonCommercial 4.0 (CC BY-NC 4.0) license… non-commercial research with proper citation"; `Feature Extraction Code/Readme.txt`: same terms). No standalone LICENSE file ships with the dataset, and the official CIC page states no license.
- **Implications (per the documented terms only; no legal determination):** academic research — permitted with attribution; redistribution — CC BY-NC 4.0 permits sharing/adaptation with attribution under the same license; **commercial use — not permitted** by the documented NonCommercial term; derivative model artifacts — the readmes govern the dataset, and **do not explicitly address trained weights as adaptations**; whether a model trained on the data inherits the NonCommercial constraint is **flagged as ambiguity for review** before any production or commercial consideration.
- **Citation discrepancy flagged:** the bundled readmes cite *"A Comprehensive Multi-Format Malicious Attachment Dataset for Email Threat Detection"* (DOI `to_be_assigned`), while the official page cites *"CIC-Trap4Phish: A Unified Multi-Format Dataset for Phishing and Quishing Attachment Detection"* (arXiv:2602.09015, Feb 2026). Two titles circulate for the same artifact; confirm the canonical citation with the authors before use.

### F.8 Final limitations and generalization caveats

1. Word results: container-format artifact — not evidence of detection capability (unchanged, now with F.4's corrected terminology).
2. Excel benign side is synthetic; reported FPR is a lower bound, not a deployment estimate.
3. PDF: held-out performance on this corpus only; no claim of general superiority over the production universal model.
4. HTML: experimental only; production HTML support does not exist.
5. Labels: binary malicious/phishing-related attachment within dataset scope; no per-sample threat category.
6. Delivered copy ≠ complete official dataset (QR/URL subsets absent; Word benign over-count unresolved against the official 10,000).
7. License: CC BY-NC 4.0 per bundled readmes; commercial use excluded; trained-weights status ambiguous — flagged.
8. 1,264 plain-OLE malicious-labeled files show no macro/encryption structure at stream level; their malice rests solely on the dataset's labels (preserved, not re-verified).

---

| Artifact | Path |
|---|---|
| Audit pipeline | `scripts/ml/cic_trap4phish_audit.py` → `manifest/dataset_manifest.csv`, `audit/{inventory_report,duplicate_report,archive_crosscheck}.json`, `repro/audit_repro.json` |
| Extraction pipeline | `scripts/ml/cic_trap4phish_extract.py` → `features/document_malware_features.npz` (70,973×88), `features/html_static_features.npz` (15,468×44), `features/feature_rows.csv`, `features/feature_extraction_report.json` |
| Training pipeline | `scripts/ml/cic_trap4phish_train.py` → `training/split_manifest_<fmt>.json`, `model/<fmt>/…joblib + …sidecar.json`, `evaluation/model_evaluation_<fmt>.json`, `evaluation/all_formats_summary.json` |
| Control experiment | `scripts/ml/cic_trap4phish_control.py` → `evaluation/same_container_control.json` |
| HTML extractor (experiment-local) | `experiments/cic_trap4phish_2025/repro/html_static_features.py` v0.1.0 |
| Production-artifact protection | `experiments/cic_trap4phish_2025/repro/production_artifacts_before.json` — post-task verification: **all 14 production artifacts byte-identical (unchanged)** |
| Tests | `tests/unit/test_ml/test_cic_trap4phish_pipeline.py` — 20 passed |

## Appendix B — Test and Production-Integrity Summary

- New tests: **20/20 passed** (file/label/hash handling, duplicate & conflict exclusion, HTML extractor incl. empty/malformed/determinism/bounds, leakage-free splits, reproducibility, candidate inference round-trips, production-artifact protection).
- Existing `tests/unit/test_ml`: 1,645 passed, **14 failed — all 14 verified pre-existing** by stash-isolated baseline re-run (test_pe_sprint3 ×1, test_pe_sprint5 ×1, test_script_language_routing ×8, test_subtype_candidates ×2, test_win32_model_routing ×2, test_win64_candidate ×1); identical failures with this task's work stashed.
- Production: **no model activated, no threshold changed, no routing changed, no artifact modified** (hash-verified). All four experimental candidates are `is_active: false`. Nothing was committed or pushed. The original dataset was never modified or deleted; no malicious sample was copied into the repository.
