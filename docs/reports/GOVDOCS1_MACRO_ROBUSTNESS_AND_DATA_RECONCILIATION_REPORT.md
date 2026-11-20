# Govdocs1 Macro Robustness and Data Reconciliation Report

**Date:** 2026-11-12 · **Status:** complete; all new models **experimental and inactive**; nothing committed, pushed, or activated
**Audit evidence:** `experiments/govdocs1_pilot/audit/followup_2026-11-12/`
**New experiment artifacts:** `experiments/govdocs1_macro_robustness/`
**Data locations:** `E:\MalGuard_Datasets\Govdocs1_Pilot_10GiB\` (existing), `E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\` (new, 0.106 GiB of 2 GiB budget)
**Safety:** static analysis only; no document executed; no Office launched; no external upload; no contact with dataset authors

---

## 1. XLS and DOC count discrepancies — RESOLVED (no data loss)

Full member-level evidence: `count_reconciliation.json`, `count_reconciliation.csv`, `xls_missing_quarantine_link.json`, `doc_discrepancy_analysis.json`, `doc_member_accounting.csv`, `missing_member_analysis.csv`.

### Discrepancy A — XLS (62,635 extracted vs 62,574 inventoried; 61 files)

**Resolved.** Exact accounting (verified by filesystem enumeration, SHA-16-prefix and exact-size matching):

| Category | Count |
|---|---:|
| `xls.zip` extracted entries (archive-entry inventory) | 62,635 |
| Files on disk in `extracted/` | 53,064 |
| Files in quarantine | 9,571 |
| **Identity: 53,064 + 9,571** | **= 62,635 ✓** |
| Inventory rows declared `.xls` (unique basenames) | 62,574 |
| Inventory rows on disk / gone (quarantined) | 53,064 / 9,510 |
| Quarantine `.xls` with **no** inventory row | 58 |
| Extracted entries missing from inventory | 61 |
| Of the 61, linked to quarantine by exact uncompressed size | 58 |
| Remaining 3 | content-duplicates (see below) |

**Root cause:** the first inventory run (`phase4_inventory.py`) was killed mid-batch; it quarantined files but only flushed inventory rows every 500 records, so the last (up to 499) processed files never got rows. The 3 remaining entries (`xls__177443.xls`, `xls__179985.xls`, `xls__181243.xls`) had **identical content** to already-quarantined files (identical SHA-256 → identical `sha256[:16]` quarantine filename → destination already existed); the v1 quarantine step removed them without writing a row. Their content exists in quarantine under the colliding name, and every original entry remains inside the preserved `xls.zip`. **Data loss: none.** The report's 62,574 was the *inventory* count, not an extraction shortfall.

### Discrepancy B — DOC (3,710 manifest vs 3,039 inventory rows)

**Resolved; zero missing members.** SHA-256 matching across `ranged_doc_manifest.csv`, `doc_subset/`, `quarantine/`, and `file_inventory.csv`:

| Category | Count |
|---|---:|
| Manifest entries (status `complete`) | 3,710 |
| Unique member SHA-256 | 3,708 (2 duplicate-content entries) |
| Files present on disk (`doc_subset/`) | 3,646 (3,610 unique SHA; 36 duplicate-content copies) |
| Successfully inventoried (unique SHA on disk) | 2,905 |
| Downloaded **after** the inventory ran; screened in this follow-up | 705 |
| Quarantined `.doc` files in quarantine dir | 99 (98 unique SHA; 1 SHA in both disk and quarantine) |
| Missing files | **0** |
| Unclassified/unresolved | **0** (all 705 now screened) |

The earlier note "64 quarantined" was **wrong** — it came from a filename (not SHA) matching error. The 3,646-vs-3,039 gap decomposes exactly into: 705 members fetched by the final ranged run *after* the inventory completed + 36 duplicate-content copies + 99 quarantined + double-counted manifest rows. The 705 post-inventory members were screened on 2026-11-12 with the identical static policy (`doc_postinventory_705_screening.csv`): **680 provisional-benign, 21 macro-bearing, 4 unknown**; files were *not* moved (evidence-only screening).

### Other totals reconciled

- `extracted/` now holds 54,423 files (.xls 53,064, .rtf 1,125, .docx 131, .pptx 76, .xlsx 27) — lower than the §4 extraction table because phase-4 screening quarantined 32 `.docx` + 139 `.pptx` + 10 `.xlsx` after extraction; extraction-time counts were correct.
- Quarantine directory: 9,851 files total (the pilot report's "8,829 moves" counted only the v2 run's moves).
- Inventory: 67,153 rows; 9,790 rows reference files since moved to quarantine.
- Unique SHA-256: 65,533.
- **DikeDataset cross-check (previously impossible, now closed):** the DikeDataset `labels/*.csv` hash list (11,923 hashes, MIT-licensed repo) was obtained. **CIC ∩ Dike = 549** (536 word-malicious, 13 excel-malicious — the two corpora are *not* fully independent); **Govdocs1 ∩ Dike = 0**.

Report corrections were applied via a dated addendum in `GOVDOCS1_10GIB_PILOT_REPORT.md` (original sections left intact).

## 2. The existing Govdocs1 macro-bearing population (Phase 2)

Static analysis (CFB directory walk + oletools `olevba` **static** parsing; no macro executed) of all 9,851 quarantined files (`macro_population_inventory.csv`, `macro_static_analysis_summary.json`):

| Category (kept strictly separate) | Count |
|---|---:|
| Legacy Excel `.xls` with VBA projects | **6,972** |
| Legacy Excel `.xls` with XLM `Macros` stream | 20 |
| Legacy Excel `.xls` with ActiveX/Forms indicators (no confirmed VBA) | 5 |
| Legacy Word `.doc` with VBA | 22 |
| Legacy Word `.doc` with XLM `Macros` stream | 18 |
| OOXML `.docm` (quarantine) | 0 |
| OOXML `.xlsm` (quarantine) | 0 |
| Encrypted Office documents | 0 |
| Corrupt/unparseable | 2,561+ (the `unknown`-quarantined files) |

VBA source was statically extractable from 6,992 files. Suspicious-API static scan (Shell/WScript/URLDownloadToFile/ADODB.WinInet/winmgmts/PowerShell/process injection markers): **6,132 files have zero hits**; 569 have one; a small tail up to 13.

### Label policy applied (no auto-benign reclassification)

- `benign_macro_candidate` — VBA/XLM/ActiveX structures + **0** suspicious-API hits + not encrypted → **6,218 files** (6,133 quarantine `.xls`, 70 POI fixtures, 10 govdocs `.doc`, 5 Dike CFB, 1 Dike OOXML)
- `macro_present_unresolved` — structures present but ≥1 suspicious-API hit → 954 (839 govdocs `.xls`, 21+21 govdocs `.doc`, 94 Dike)
- `encrypted_unresolved` — 0 found in quarantine
- `invalid_or_corrupt` — parse failures retained as such

**Verdict: yes, the existing Govdocs1 pilot data contains a large legitimate macro-bearing population (~6,100 high-consistency `.xls` + `.doc` candidates), which the pilot's screening policy had thrown away.** This directly answers the "is there enough data?" question — no large external benign-macro corpus needed to exist.

## 3. Legitimate macro-enabled dataset research (Phase 3)

Full record: `dataset_source_research.json`. **Key conclusion: no large public dataset of labeled benign macro-enabled Office *documents* exists**; the well-known research corpora (Macaron/ICICS-2020 and similar) describe VBA *source-snippet* collections that are not raw documents and were excluded per the task definition. Acquired sources (budget used: 113,639,820 bytes of 2,147,483,648 — 0.11 of 2 GiB):

| Source | License | What | Verdict |
|---|---|---|---|
| DikeDataset `files/benign` (sparse clone) | MIT | 100 `.ole` Office docs (60 OOXML + 40 CFB) + labels + `vt_data.csv` (13.3 MB hash list) | acquired — independent probe set; weak author labels |
| Apache POI `test-data/{spreadsheet,document}` | Apache-2.0 | 1,152 curated fixtures (835 spreadsheet, 317 document; 14 `.xlsm`, 4 `.docm`, plus VBA-bearing `.xls`/`.doc`) | acquired — best OOXML macro source |
| Zenodo macro-enabled research tools (5 records) | CC BY 4.0 ×3, CC BY-NC-ND ×2 | 5 `.xlsm` workbooks (2.82 MB), 4 with `vbaProject.bin` | acquired — tiny but high-confidence |
| Govdocs1 quarantine (existing, no download) | public corpus | 6,972 VBA `.xls` etc. | discovered — the decisive source |

Rejected/not acquired: SheetJS `test_files` (unclear per-file provenance), MalwareBazaar macro pulls (malicious-only), LibreOffice QA docs (multi-GB repo, sparse macro fixtures), author-contact corpora (external contact prohibited).

## 4. Additional downloads and sizes

- DikeDataset sparse clone (blobs: benign `.ole` + labels + `vt_data.csv`) — ~110.6 MB of `.ole` files
- Apache POI sparse test-data — ~97.9 MB
- Zenodo `.xlsm` ×5 — 2,815,805 bytes
- All under `E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\`, outside the Git repo; SHA-256 manifests created (`dike_benign_ole_sha256.json`, `zenodo_xlsm/manifest.json`, follow-up `sha256_manifest.csv` with 10,661 unique hashes).

## 5. Provenance and label-quality assessment

| Population | Label basis | Confidence | Notes |
|---|---|---|---|
| Govdocs1 quarantine macro `.xls` (6,133) | provenance (.gov/.edu crawl) + static: VBA present, 0 suspicious-API hits, not encrypted | **Medium** | no AV engine on host; benignness not proven |
| Govdocs1 macro `.doc` (10) | same + 0 hits | Medium | small |
| Apache POI fixtures (70 macro-bearing) | curated library test corpus, CI-tested daily | High | some fixtures are intentionally corrupt (flagged) |
| Zenodo `.xlsm` (4 VBA) | peer-reviewed institutional research tools | High | CC licenses documented |
| DikeDataset `.ole` (6 macro-bearing) | author-assigned benign; DuckDuckGo-collected | Low | weak labels |
| `macro_present_unresolved` (954) | ≥1 suspicious-API static hit | Unresolved | excluded from all benign training pools |

No provisional label was converted into confirmed ground truth; populations are kept separate by source and container family throughout.

## 6. Feature importance and ablation results (Phase 5)

Existing pilot artifacts were loaded **read-only**. New variants trained from scratch under `experiments/govdocs1_macro_robustness/model/` (all `is_active: false`), same protocol as the pilot (deterministic SHA-ordered 70/15/15 group split, validation-MCC threshold, 3 fixed configs, class-balanced weights), with the added hygiene that all 549 DikeDataset-overlapping CIC malicious hashes were **excluded** from the malicious pools.

| Variant (legacy_excel) | Benign pool | Best config | Test MCC | Test FPR |
|---|---|---|---:|---:|
| `pilot_repro_full` | 4,000 macro-free | lightgbm | 1.000 | 0.0000 |
| `pilot_repro_no_activex` | 4,000 macro-free (minus `activex_scripting_token_count_log1p`) | xgboost | 1.000 | 0.0000 |
| `pilot_repro_no_macro_core` | 4,000 macro-free (minus 11 macro-core features) | lightgbm | 1.000 | 0.0000 |
| `macro_benign_included` | 4,000 macro-free **+ 2,000 benign-macro** | lightgbm | 1.000 | 0.0000 |
| `no_activex_plus_macro_benign` | 6,000 mixed | lightgbm | 1.000 | 0.0000 |
| `no_macro_core_plus_macro_benign` | 6,000 mixed | lightgbm | 1.000 | 0.0000 |

Legacy word variants (ablations only — benign macro `.doc` population is far too small to retrain with): all three ablations MCC 1.000 / FPR 0.0000 on the pilot-style test.

**Ablation finding:** the decision boundary is brittle without `activex_scripting_token_count_log1p`. The `pilot_repro_no_activex` xgboost variant collapsed its threshold to ~0.0005 and consequently flags 0.3–63% of *benign* files that produce any nonzero score (e.g., 62.8% of the 94 Dike no-VBA files, all 5 Zenodo `.xlsm` at its collapsed threshold) even though its own test-split metrics look perfect. Re-adding benign macro data (`no_activex_plus_macro_benign`) restored a healthy boundary (FPR 0.0000 on every benign population). The 11-feature `no_macro_core` ablation retained good behavior.

## 7. False-positive performance on benign macro-enabled files (Phase 6)

**Headline result: the near-perfect pilot models do NOT flag legitimate macro-bearing documents** on every population tested — including the 4,218-file macro-benign **holdout** never used for any threshold or model selection:

| Population | n | Pilot model FPR | Best variant FPR | Max score (pilot) |
|---|---:|---:|---:|---:|
| **VAL-A holdout: govdocs macro `.xls`** (benign-macro candidates beyond the 2,000 training cap) | **4,218** | **0.0000** | 0.0000 (all variants) | 0.000 |
| VAL-A train-side macro candidates | 2,000 | 0.0000 | 0.0000 | 0.000 |
| VAL-B unresolved macro `.xls` (≥1 suspicious-API hit) | 839 | 0.0000 (2 flagged at ≥0.5, 839·0.0%) | 0.0000–0.0000 | 0.999 |
| VAL-C govdocs macro `.doc` | 9 | 0.0000 | 0.0000 | 0.000 |
| VAL-D Dike CFB VBA / OOXML VBA / no-VBA | 5 / 1 / 94 | 0.0000 / 0.0000 / 0.0000 | 0.0000 | 0.000 |
| VAL-E POI `.xls`+VBA / `.xlsm`+`.xlsx`-VBA / word VBA / `.docm` | 48 / 14 / 5 / 3 | 0.0000 across all | 0.0000 | ≤0.002 |
| VAL-F Zenodo `.xlsm` (independent, high confidence) | 5 | 0.0000 | 0.0000 | 4.3e-05 |
| Macro-free govdocs probe (regression check) | 2,000 | 0.0000 | 0.0000 | 0.000 |

Context: the DikeDataset-trained exp-011 baseline, scored read-only on 1,500 macro-benign holdout files, has FPR 3.1% (79 files ≥0.5) — the pilot candidates are also better *on* macro-bearing benign data than the previous baseline.

Label-confidence distribution of every population is recorded per row in `robustness_evaluation.json`.

## 8. Do the existing models generalize beyond macro-free benign data?

**On the evidence available: yes — the specific failure mode hypothesized in the pilot report's §9 ("a real-world benign macro-enabled document would likely be flagged") is empirically refuted for ~7,100 benign macro-bearing documents across four independent sources.** The pilot Excel model scores 0.000 for essentially every benign macro-bearing file: benign VBA in these corpora does not trigger the `activex_scripting_token_count` feature (which separates ActiveX-scripting payloads, not VBA per se). Two honest qualifications:

1. **Temporal/provenance confound remains untested.** Govdocs1 macro documents pre-date 2020; the CIC malicious pool is 2025-era. A modern `.docm`-dropper-vs-modern-legitimate-macro boundary is not evaluated by this data.
2. **Brittleness without the ActiveX feature is real** (see §6): a naive feature ablation destroys the operating point. Any future feature-set change must be paired with macro-bearing benign data in training.

**Retraining decision (Phase 7):** justified and performed — but only as *new experimental candidates* (`experiments/govdocs1_macro_robustness/model/`, all inactive). Rationale: ≥6,000 credible unique benign macro-enabled documents with acceptable provenance; labels supported by static evidence; format-compatible malicious pool (Dike-overlapping hashes excluded); duplicates controlled by SHA-256; independent 4,218-file holdout + Dike/POI/Zenodo evaluation untouched by threshold selection. The `macro_benign_included` variants match the pilot's test metrics while immunizing the boundary against the ablation brittleness. The pilot artifacts remain untouched; nothing was activated.

## 9. Production integrity verification (Phase 8)

`production_integrity_check.json`: all 14 production artifacts hash-verified against the pre-task snapshot — **unchanged**. No activation, no threshold/routing/GUI/pipeline changes. Nothing committed or pushed (new experiment dirs are untracked). Original datasets, existing experiments and reports unmodified (the pilot report received only a dated addendum).

## 10. Remaining blockers and recommended next steps

1. **No AV screening** of any benign population (no engine on host) — labels remain provenance+static based; recommend acquiring an offline AV/EDR scan capability or a hash-reputation feed before any governance discussion.
2. **Modern macro corpora**: the macro-benign data is pre-2020 `.xls`/`.xlsm` research tools; a 2023–2026-era benign `.docm`/`.xlsm` population would close the temporal confound.
3. **Word macro population is tiny** (10–30 files) — legacy Word robustness on benign macros is effectively untested; a targeted benign `.docm` collection is needed.
4. **XLM/Excel-4.0 populations** (38 files) too small for conclusions.
5. **Cross-dataset round-trip eval** (train CIC→test Govdocs and vice versa) still open; note now that CIC∩Dike = 549, so cross-dataset claims must exclude that overlap.
6. Recommended next step: adopt the `macro_benign_included` lineage as the reference for any future experimental work, and evaluate against a modern macro corpus before considering any production discussion.

---

## Addendum 2026-11-12 — feature-order defect found at pre-activation validation

Final pre-activation validation (`docs/reports/GOVDOCS1_FINAL_PRE_ACTIVATION_VALIDATION_REPORT.md`, evidence in `experiments/govdocs1_macro_robustness/audit/final_pre_activation_2026-11-12/`) found that the training matrices in this experiment (and the original pilot) mixed two column orders: benign rows were assembled in alphabetically sorted key order while the CIC npz malicious rows are in canonical `FEATURE_NAMES` schema order (85 of 88 positions differ). The artifacts' declared `feature_names` (sorted order) therefore do not describe the malicious-side semantics; scored in the declared order, real malicious CIC files receive ~0 score (0/60 flagged). All **benign-side** results in this report (Sections 6–8: FPR 0.0000 on the macro holdout, Dike, POI, Zenodo, VAL-B) remain valid, but the reported test MCC 1.000 was measured on self-consistently permuted malicious rows and does not certify malicious-side inference. **All candidates in this experiment must be treated as FAIL for activation** until retrained with aligned column orders. The pilot artifacts carry the same defect.

---

## Addendum 2026-11-12 (2) " feature-order repair completed

The defect documented in the previous addendum has been **fixed and retrained** under experiments/govdocs1_macro_robustness/repair_v2/ (all artifacts inactive + experimental; original defective artifacts untouched). Full report: docs/reports/GOVDOCS1_FEATURE_ORDER_REPAIR_REPORT.md; evidence: experiments/govdocs1_macro_robustness/audit/feature_order_repair_2026-11-12/.

Key outcomes:

- Every training block is now assembled name-based in canonical order (malguard.ml.document_malware_schema.FEATURE_NAMES[:88], schema 21ea8c11811f05a1), guarded by 
epair_lib.concatenate_aligned() which raises on any mixed permutation. The CIC npz stores no feature names (provenance sha matches no current serialization) and was **not** used; malicious features were re-extracted fresh, hash-verified, in canonical order from the same samples (excel 2,909 / word 7,219 " identities preserved exactly, 0 extraction failures).
- 9 candidates retrained (6 excel + 3 word), seed 20261112, same configs/splits/threshold methodology.
- **Primary acceptance: 60/60 real malicious CFB .xls files detected** via the declared canonical inference path (median score ~0.99997) " vs 0/60 for both defective baselines. Regression tests 8/8 pass.
- Benign-side regression was recomputed fresh: the previous 0% FPR figures are **superseded** " they were an artifact of the defect (degenerate constant ~1.6e-05 benign scores from destroyed macro features). Repaired macro_benign_included variants: FPR 2.04% on the 4,218-file macro holdout, 11.3% on VAL-B (839 unresolved), 1.00% on the 2,000-file macro-free probe. Repaired macro-free pilot_repro variants flag most macro-bearing benign files (by design; that is why the macro_benign_included lineage exists). The macro holdout remains excluded from training and threshold selection (0 overlap).
- Correction to Section 4 of this report: the claim that all 549 CIC " Dike hashes were excluded from the malicious pools does not match the artifacts" recorded pools (the experiment's own pre-activation evidence records dike_overlap_excluded_from_malicious_pool: 0, pool 2,909). The repair preserves the original selection (no silent removal); see data_integrity.json metric note.
- Production integrity re-verified after the repair: production snapshot unchanged, exp-011 unchanged, all 11 original defective artifacts untouched, nothing activated/committed/pushed.

Decision: **PASS " ready for independent review** (experimental artifacts only; no activation authorized). The "0% FPR" claims in Sections 6"8 of this report are now historical (defect-condition) results and must not be cited as current performance.
