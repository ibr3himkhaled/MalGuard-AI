# ML Data Maturity & Generalization Assessment

**Sprint:** ML Data Maturity & Generalization (assessment-only)
**Date:** 2026-10-07
**Baseline commit:** `b882c40ddda86d50306c587866c70f2be5a57c2f`
**Status of this report:** final, no placeholders
**Assessment-only:** no training, no dataset expansion, no candidate activation, no schema/routing/analyzer/UI/Docker/CI changes. `production_untouched = true`.

Machine-readable mirror: `experiments/ml_data_maturity_assessment.json`.

---

## 1. Executive summary

Every current ML capability and candidate in this repository is grounded in
repository artifacts and experiment records. Thirteen capability records were
inventoried and scored on ten data-maturity dimensions. Two capabilities are at
**BLOCKED** (no dataset), two at **FOUNDATION**, seven at **EXPERIMENTAL**, two at
**STRONG EXPERIMENTAL**, and none qualify for **PRODUCTION-CANDIDATE** (level 4 is
never assigned from test metrics alone).

Key findings:

- **The only active production model** (`universal.xgboost v1.0`) has the strongest
  *verified* data foundation (evidence-class-A per-format reproduction for APK and
  PDF on temporal holdouts), but its published pooled 6-format headline figures are
  not reproducible in-repo, the winner was selected on the test set itself, and the
  retained corpus carries a uniform 2× duplication that must be halved in any
  cardinality claim.
- **The strongest generalization probe in the repo is the PE challenge set, and it
  fails**: `win64_candidate` test FNR 0.0181 → challenge FNR **0.4324**; `dotnet_candidate`
  test FNR ~0.023 → challenge FNR 0.1401. All three PE candidates are single-source
  (EMBER2024).
- **The most urgent class gaps**: `document_malware` has only **100 benign samples**
  (5.1% minority) and its benign-source expansion is blocked in this environment.
- **`elf_malware_candidate` is the canonical high-metric/low-generalization case**:
  perfect test scores (MCC/F1/AUC = 1.0) on a compiled-from-source, single-corpus,
  2,690-sample set with documented toolchain-artifact leakage risk.
- **Highest-value next single ML/data task** is an in-repo evaluation re-baseline of
  the active production model (nested selection split, corrected cardinality, honest
  pooled + per-format figures), not a new corpus.

Final decision (see §18):

```
ML_DATA_MATURITY_ASSESSMENT_COMPLETE
```

---

## 2. Scope and ground rules

| ground rule | this sprint |
|---|---|
| assessment-only | no training, no data acquisition, no candidate activation, no production/schema/routing/analyzer/UI/Docker/CI change |
| source of truth | repository artifacts + experiment records only; nothing invented, no inference of dataset properties |
| unknown handling | `UNKNOWN` / `NOT MEASURED` recorded wherever evidence is unavailable |
| metric honesty | high test metrics are never equated with real-world generalization; evidence classes (A–D) carried through from sidecars |
| capabilities | inventory = whatever the repo actually contains; nothing added or assumed |
| verification | JSON validation, placeholder check, report↔JSON consistency (focused, ≤5 checks); full test suite not run (D: drive budget) |

---

## 3. Evidence sources consulted

| source | role |
|---|---|
| `models/xgboost_v1.0.json`, `lightgbm_v1.0.json`, `random_forest_v1.0.json` | active universal model sidecars (provenance, evidence classes, defects) |
| `experiments/pe_*_candidate_v0.1.0.json` (win32/win64/dotnet), `elf_malware_candidate_v0.1.0.json` | candidate sidecars: splits, thresholds, metrics, evidence classes |
| `experiments/apk_model_expansion(_v02).json`, `document_type_classification.json`, `document_malware_foundation.json`, `document_malware_dataset_expansion.json`, `script_ml_foundation.json`, `python_script_ml_foundation.json`, `archive_malware_foundation.json` | candidate population/metrics/expansion records |
| `experiments/corpus-audit.json`, `arm-*.json`, `win64_challenge_investigation.json` | PE corpus dedup (1,926,315 → 966,261 distinct; 0 cross-split overlap), challenge decomposition |
| `experiments/contagio_access_investigation.json` | Contagio byte-inaccessibility evidence |
| `docs/ml/DATA_LEAKAGE_AUDIT.md`, `docs/ml/DATASET_CARDINALITY_CORRECTION.md`, `docs/ml/REPRODUCIBILITY_CONTRACT.md`, `docs/ml/PE_CHALLENGE_ANALYSIS.md`, `docs/ml/PE_ABLATION_STUDY.md`, `docs/ml/ML_CAPABILITY_READINESS_REPORT.md` | audit/reproducibility/challenge/registry evidence |
| `datasets/MANIFEST.json` (142 hashed files; generator 2026-09-27) | dataset inventory; note: only APK/PDF corpora are retained on disk; PE/ELF/script/library corpora are represented by digests only |

**Grounding rule honored**: every number in this report is traceable to the above
artifacts; nothing is carried from memory of prior sprints.

---

## 4. Scoring framework

**Dimensions (A–J), scored 0–4:**

| dim | name | what is measured |
|---|---|---|
| A | sample volume | count of *distinct, deduplicated* samples (or recorded raw, labelled clearly) |
| B | class balance | minority-class share; balance after dedup |
| C | source diversity | number of independent data sources per capability |
| D | format/subtype coverage | formats/subtypes actually covered by the schema/routing, not claimed |
| E | duplication/leakage | measured dedup, cross-split identity overlap, label conflicts |
| F | split quality | temporal vs random, access-once discipline, selection-split integrity |
| G | generalization evidence | external-corpus / out-of-corpus / challenge-set evidence quality |
| H | label quality | label provenance, conflict rate, ambiguity |
| I | license/provenance | declared license, rights, provenance per sample |
| J | reproducibility | split digests, seeds, sidecar records, in-repo reproducible evaluation |

**Maturity levels:**

| level | meaning |
|---|---|
| 0 | **BLOCKED** — no trustworthy dataset established |
| 1 | **FOUNDATION** — dataset/schema established with significant data limitations |
| 2 | **EXPERIMENTAL** — adequate data for experiments; evidence C/B and/or single-source |
| 3 | **STRONG EXPERIMENTAL** — large, balanced, clean, reproduced per-format evidence; still single-corpus |
| 4 | **PRODUCTION-CANDIDATE** — **never from test metrics alone**; requires multi-source generalization evidence |

**Rule enforced in this assessment:** level 4 requires generalization evidence across
independent sources. No capability in this repo has it; therefore **no capability is
level 4**, including the active production model (its pooled figures are unverified
and test-set-selected, and it is single-corpus per format).

**Actions:** `KEEP`, `EXPAND_DATA`, `REBUILD_DATASET`, `DEFER`.
**Priorities:** P0 (documented failure / production-surface risk) → P3 (defer).

---

## 5. Capability inventory

13 capability records (11 with a dataset state, 2 blocked before data), plus
non-capability measurement/rejection records that are *not* servable capabilities.

| # | capability_id | model | status | is_active | data state |
|---|---|---|---|---|---|
| 1 | cap_universal_xgboost | xgboost v1.0 | production | **yes** | EMBER2024 APK+PDF (pooled 6-format claimed) |
| 2 | cap_universal_lightgbm | lightgbm v1.0 | registered_inactive | no | same corpus |
| 3 | cap_universal_random_forest | random_forest v1.0 | registered_inactive | no | same corpus |
| 4 | cap_apk | apk_candidate v0.1.0/v0.2.0 | experimental (non-discoverable) | no | EMBER2024 APK |
| 5 | cap_pe_win32 | win32_candidate v0.1.0 | experimental | no | EMBER2024 Win32 frozen corpus |
| 6 | cap_pe_win64 | win64_candidate v0.1.0 | experimental | no | EMBER2024 win64 rows |
| 7 | cap_pe_dotnet | dotnet_candidate v0.1.0 | experimental | no | EMBER2024 dotnet rows |
| 8 | cap_elf | elf_malware_candidate v0.1.0 | experimental | no | nimrodpar/Labeled-Elfs curated subset |
| 9 | cap_document_type | document_type_candidate v0.1.0 | experimental (non-discoverable) | no | NapierOne small tier (9 formats) |
| 10 | cap_document_malware | document_malware_candidate v0.1.0 | experimental (non-discoverable) | no | DikeDataset OLE subset |
| 11 | cap_script_powershell | script_candidate v0.1.0 | experimental (non-discoverable) | no | wwe123 PowerShell scripts |
| 12 | cap_python_script | — | blocked at dataset gate | no | none (DATASET_NOT_FOUND) |
| 13 | cap_archive | — | blocked at dataset gate | no | none (ARCHIVE_DATASET_NOT_FOUND) |

Non-capability records (evidenced, not servable): rejected sidecar-shaped PE stubs
(`pe_unit` v1.1.0, `pe_partial_v1`, `pe_opt_v1`), legacy exp-002 measurement records
(`arm-*`, incumbent comparisons, paired-*). These are deliberately excluded from the
capability table; the arm-* records contribute PE dedup coverage evidence, and the PE
stubs contribute nothing (metrics `{}`, never reproduced).

---

## 6. Per-capability assessment

The 22-field machine-readable records live in
`experiments/ml_data_maturity_assessment.json`. This section summarizes each.

### 6.1 cap_universal_xgboost — active production universal model
- **Dataset** EMBER2024 APK (512,000 raw / 256,000 distinct) + PDF (128,000 raw);
  training-time pooled 6-format corpus not present in-repo as one dataset.
- **Split** temporal week holdouts; APK test 96,000 rows; PDF test 24,000 rows (both A-class reproduced);
  reported pooled test 1,212,000 rows (**C-class, never independently reproduced**).
- **Metrics** APK AUC 0.9533 / MCC 0.7579 (A); PDF AUC 0.9801 / MCC 0.8869 (A);
  pooled AUC 0.9945 / MCC 0.9245 (C; winner selected by max(auc_roc) **on the test set**).
- **Defects (sidecar)** test-set model selection; mislabelled latency
  (`inference_speed_ms_per_sample` is batch throughput over ~1.2M rows, class D);
  4 of 6 formats unreproducible in-repo.
- **Limitations** single corpus per format; uniform 2× duplication in retained files;
  pooled cardinality must be halved; retrain may have used inflated row figures.
- **Maturity 3 (STRONG EXPERIMENTAL). Action EXPAND_DATA, P1.**

### 6.2 / 6.3 universal alternates (lightgbm, random_forest v1.0)
- Same corpus; **no per-format reproduction** recorded for either architecture;
  registration-time evidence class C/D, never independently reproduced.
- **Maturity 2 (EXPERIMENTAL). Action KEEP (registered inactive), P3.**

### 6.4 cap_apk — apk_candidate v0.1.0 / v0.2.0 (inactive, non-discoverable)
- EMBER2024 APK: 512,000 raw → **256,000 distinct** (128k benign / 128k malicious),
  dedup 0 conflicts; train 176,000 / validation 32,000; final evaluation on frozen
  48,000-week rows, **test_access_count 1**.
- **Metrics** v0.1 test AUC 0.9709 (MCC 0.823); v0.2 test AUC **0.9770** (MCC 0.845);
  incumbent xgboost v1.0 on identical rows: AUC 0.9533 — candidate supersedes
  incumbent on the frozen partition.
- **Maturity 3 (STRONG EXPERIMENTAL — strongest candidate data foundation).
  Action KEEP, P2** (adequately data-backed; single-source; non-discoverable, no urgency).

### 6.5 cap_pe_win32 — win32_candidate v0.1.0 (inactive)
- Frozen curated EMBER2024 Win32 corpus; train 1,276,916 / validation 232,333 /
  test 346,553 / challenge 6,315; temporal split; threshold (Youden-J, 0.4174) chosen
  on validation only.
- **Metrics (C, never reproduced)** test AUC 0.9974 / MCC 0.9510 / FPR 0.0159 / FNR 0.0330.
- **Risk** PE challenge set (6,315 AV-evasive rows) decomposes into subtype slices;
  win32/unknown slices hold 4,659 of 6,315 rows backed by only **42 distinct training
  samples** in the exp-002 corpus analysis → thin challenge-population coverage.
- **Maturity 2 (EXPERIMENTAL). Action EXPAND_DATA, P1.**

### 6.6 cap_pe_win64 — win64_candidate v0.1.0 (inactive)
- EMBER2024 win64 rows (detected by production `detect_pe_subtype`); train 433,517 /
  validation 79,590 / test 119,498 / challenge 814; temporal split.
- **Metrics (C)** test recall 0.9819; **challenge recall 0.5676 (FNR 0.4324)** on 814
  AV-evasive rows (B-class challenge probe, post-hoc, never used for selection).
- **Conclusion (win64_challenge_investigation)** *no single threshold reconciles the
  populations* — threshold tuning cannot repair the gap; it is a data-coverage gap.
- **Maturity 2 (EXPERIMENTAL). Action EXPAND_DATA, P0 — the most severe documented
  population-shift failure in the repo.**

### 6.7 cap_pe_dotnet — dotnet_candidate v0.1.0 (inactive)
- EMBER2024 dotnet rows; train 226,441 / validation 40,378 / test 60,436 / challenge
  842; temporal split.
- **Metrics (C)** test recall 0.9765; **challenge recall 0.8599 (FNR 0.1401)** — best
  PE challenge figures, still degraded vs test.
- **Maturity 2 (EXPERIMENTAL). Action EXPAND_DATA, P1.**

### 6.8 cap_elf — elf_malware_candidate v0.1.0 (inactive)
- nimrodpar/Labeled-Elfs curated subset: 2,690 unique (two_class_total 2,701 raw);
  benign 1,990 selected / malicious 711 / hackware 103 excluded; MIT license;
  93 features (schema be84f27d76820075); split 1,883/403/404, access-once.
- **Metrics (C)** test MCC/F1/AUC all **1.0**, FPR 0.0.
- **Defects (sidecar)** compiled-from-source corpus — toolchain/obfuscation artifacts
  may leak between classes; near-duplicate build variants can leak across splits
  (no clustering); metrics never reproduced.
- **Interpretation** perfect scores on a small single-corpus compiled-from-source set
  are the canonical high-metric/low-generalization signature, not evidence of skill.
- **Maturity 1 (FOUNDATION). Action REBUILD_DATASET, P3** (needs field-collected ELF
  samples with independent labels; not available in-repo).

### 6.9 cap_document_type — document_type_candidate v0.1.0 (inactive, non-discoverable)
- NapierOne **small tier**: 9,006 rows / 8,993 distinct across 9 formats
  (doc/docx/ods/oxps/pdf/ppt/pptx/xls/xlsx); ~1,000 files/type; ~9.4 GB; license
  MIT-style with attribution; 9-class multiclass; test 1,349 rows access-once.
- **Metrics (C, experiment-recorded)** accuracy 0.99852, multiclass MCC 0.9983.
- **Note** type classification only — the malicious/benign two-label architecture is
  prepared but **no malware model was trained** here.
- **Maturity 2 (EXPERIMENTAL). Action KEEP, P2** (balanced for its narrow role).

### 6.10 cap_document_malware — document_malware_candidate v0.1.0 (inactive, non-discoverable)
- DikeDataset OLE subset: **1,971 distinct: 100 benign / 1,871 malicious (5.1% benign)**;
  MIT (samples: MalwareBazaar CC0 for malicious; benign from public DuckDuckGo search
  with undocumented per-file provenance); split 1,378/295/298, access-once.
- **Metrics (C)** test n=298 (281 mal / 17 ben): accuracy 0.9799, AUC 0.9985,
  MCC 0.8368, FPR 0.0588 (on 17 benign rows — low confidence), FNR 0.0178.
- **Expansion blocked**: Contagio byte-inaccessible (password/contact scheme),
  CIC-Trap4Phish non-commercial, CIC-Evasive-PDFMal feature-records-only,
  MalwareBazaar malicious-only.
- **Maturity 1 (FOUNDATION). Action EXPAND_DATA, P1 — most urgent benign-class gap.**

### 6.11 cap_script_powershell — script_candidate v0.1.0 (inactive, non-discoverable)
- wwe123/Benign_and_malicious_PowerShell_scripts: 30,595 raw → 26,260 distinct →
  **26,242 used** (40 label-conflict rows quarantined, none relabeled); 13,770 benign /
  12,472 malicious; **no license declared** on the dataset card; split 18,369/3,937/3,936
  access-once.
- **Metrics (C, experiment-recorded)** accuracy 0.9718, AUC 0.9949, MCC 0.9436,
  FPR 0.0169, FNR 0.0406.
- **Maturity 2 (EXPERIMENTAL). Action KEEP, P2** (license gap is a compliance risk).
  Python-script extension is blocked (see 6.12).

### 6.12 cap_python_script — blocked
- `DATASET_NOT_FOUND`: no accessible Python corpus with both labels under the
  sprint's constraints (content, labels, static-only, provenance, no fabrication).
  **Maturity 0 (BLOCKED). Action DEFER, P3.**

### 6.13 cap_archive — blocked
- `ARCHIVE_DATASET_NOT_FOUND`: no trustworthy two-class archive dataset after bounded
  local+public discovery; Contagio's documented 5,500 clean archives are
  byte-inaccessible. **Maturity 0 (BLOCKED). Action DEFER, P3.**

---

## 7. Dataset size analysis

| capability | dataset | distinct samples | notes |
|---|---|---|---|
| universal (APK part) | EMBER2024 APK | 256,000 (of 512,000 raw) | raw vs distinct = 2× before dedup |
| universal (PDF part) | EMBER2024 PDF | ~64,000 implied | 128,000 raw; distinct not independently recounted this sprint |
| apk_candidate | EMBER2024 APK | 256,000 | same corpus as universal APK |
| pe_win32 | EMBER2024 Win32 frozen | 1,855,802 split rows | train 1.28M / val 0.23M / test 0.35M |
| pe_win64 | EMBER2024 win64 | 632,605 split rows | train 0.43M / test 0.12M |
| pe_dotnet | EMBER2024 dotnet | 327,255 split rows | train 0.23M / test 0.06M |
| elf | Labeled-Elfs curated | 2,690 | two_class_total 2,701 |
| document_type | NapierOne small tier | 8,993 | 9,006 rows |
| document_malware | DikeDataset OLE | 1,971 | 100 benign |
| script | wwe123 PS scripts | 26,242 used | 26,260 distinct |
| python / archive | — | 0 | no dataset |

Reference for the PE corpus-wide figure: `corpus-audit.json` records the exp-002
win64/dotnet pooled corpus at 1,926,315 physical → 966,261 distinct (~49.8% removed),
0 cross-split overlap, 0 label conflicts. **Cardinality rule: any per-corpus figure
must be stated as distinct-after-dedup; the retained EMBER2024 corpora are 2× raw.**

---

## 8. Class balance analysis

| capability | minority share | assessment |
|---|---|---|
| universal apk/pdf | 50% each format | balanced (best-in-repo) |
| apk_candidate | 50% | balanced |
| pe_win32/win64/dotnet | 50% by EMBER2024 convention | balanced as shipped; challenge population (AV-evasive) has no benign proxy |
| elf | 1,990 benign / 711 malicious (26%) | malicious minority, partly mitigated by scale_pos_weight 2.78 |
| document_type | ~11% per class (1/9) | balanced multiclass |
| document_malware | **5.1% benign (100/1,971)** | **severe — highest-priority imbalance in the repo** |
| script | 47.5% malicious | effectively balanced |
| python / archive | — | no data |

---

## 9. Source diversity analysis

| capability | # sources | verdict |
|---|---|---|
| ALL PE (win32/win64/dotnet) | 1 (EMBER2024) | single-source; challenge gap likely driven by this |
| universal apk/pdf | 1 per format (EMBER2024) | single-source; 4 other formats claimed at training but **not reproducible in-repo** |
| apk_candidate | 1 (EMBER2024) | single-source |
| elf | 1 (nimrodpar/Labeled-Elfs) | single curated corpus, 4 IoT families |
| document_type | 1 (NapierOne) | single corpus |
| document_malware | 2 (DikeDataset repo: MalwareBazaar + author-collected benign) | the ~benign side is effectively unsourced/undocumented |
| script | 1 (wwe123 HuggingFace) | single source |

**No capability has multi-source generalization evidence.** This is the single
structural reason no capability reaches level 4.

---

## 10. Duplication and leakage analysis

- **Cross-split identity overlap:** M9 split-integrity audit — **0 shared samples**
  between train/test in any retained file; corpus-audit — 0 overlap across
  test__train / challenge__train / challenge__test (PE corpus).
- **Label conflicts:** 0 in M9 audit and corpus-audit; script quarantined 40 conflicts
  (none relabeled).
- **In-corpus duplication:** uniform **2× duplication** in every retained universal
  file (M9) and ~50% physical duplicates in the PE corpus (corpus-audit) — a
  **reporting/cardinality defect, not a leakage defect**; assessment states distinct
  counts throughout.
- **Leakage-by-construction:** ELF compiled-from-source toolchain artifacts + near-
  duplicate build variants without clustering — the only *real* leakage risk in the repo.
- **Selection leakage:** universal `train_universal.py` selects the winner by
  `max(auc_roc)` **on the test set** — a documented evaluation-integrity defect.

---

## 11. Label quality and provenance analysis

| capability | label source | quality |
|---|---|---|
| universal apk/pdf, apk_candidate, PE family | EMBER2024 publisher labels, verbatim | explicit, 0 conflicts (audited) |
| elf | folder membership (benignware/malware/hackware) | explicit but compiled-from-source; hackware excluded |
| document_type | NapierOne per-type archives | structural (folder = type) |
| document_malware | malware folder = weighted VT-vote (ratio 2 per README); benign = author-set 0 (DuckDuckGo) | malicious labels sourced; **benign labels are the weakest in the repo** (undocumented per-file provenance) |
| script | directory labels verbatim; conflicts quarantined | explicit-ish; single-source, no external audit |
| python / archive | — | no data |

---

## 12. License and reproducibility analysis

| capability | license | reproducibility |
|---|---|---|
| universal / apk / PE | Apache-2.0 (EMBER2024, recorded via Hub card in `docs/ml/PE_SUBTYPE_COVERAGE.md`) | sidecars + manifest + `REPRODUCIBILITY_CONTRACT`; pooled figures NOT reproducible in-repo |
| elf | MIT | deterministic split, fixed seed, sidecar; extraction not hash-frozen |
| document_type | NapierOne MIT-style (attribution per subset) | seed/split recorded; not independently reproduced |
| document_malware | MIT repo; samples CC0 (malicious); benign undocumented | digest recorded; not independently reproduced |
| script | **no license declared** (default all-rights-reserved) | split seed recorded; not independently reproduced |
| python / archive | — | — |

---

## 13. Maturity classification

| capability | A | B | C | D | E | F | G | H | I | J | LEVEL |
|---|---|---|---|---|---|---|---|---|---|---|---|
| cap_universal_xgboost | 4 | 4 | 1 | 2 | 3 | 2 | 3 | 3 | 3 | 2 | **3 STRONG EXPERIMENTAL** |
| cap_apk | 4 | 4 | 1 | 2 | 4 | 3 | 2 | 3 | 3 | 2 | **3 STRONG EXPERIMENTAL** |
| cap_universal_lightgbm | 4 | 4 | 1 | 1 | 3 | 1 | 0 | 3 | 3 | 1 | 2 EXPERIMENTAL |
| cap_universal_random_forest | 4 | 4 | 1 | 1 | 3 | 1 | 0 | 3 | 3 | 1 | 2 EXPERIMENTAL |
| cap_pe_win32 | 4 | 4 | 1 | 2 | 3 | 3 | 1 | 3 | 3 | 2 | 2 EXPERIMENTAL |
| cap_pe_win64 | 4 | 4 | 1 | 2 | 3 | 3 | 0 | 3 | 3 | 2 | 2 EXPERIMENTAL |
| cap_pe_dotnet | 4 | 4 | 1 | 2 | 3 | 3 | 1 | 3 | 3 | 2 | 2 EXPERIMENTAL |
| cap_document_type | 2 | 3 | 1 | 3 | 4 | 3 | 1 | 3 | 3 | 3 | 2 EXPERIMENTAL |
| cap_script_powershell | 2 | 3 | 1 | 1 | 3 | 3 | 1 | 2 | 1 | 3 | 2 EXPERIMENTAL |
| cap_elf | 1 | 2 | 1 | 1 | 1 | 2 | 0 | 2 | 3 | 2 | 1 FOUNDATION |
| cap_document_malware | 1 | 0 | 2 | 2 | 3 | 2 | 0 | 2 | 2 | 2 | 1 FOUNDATION |
| cap_python_script | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 BLOCKED |
| cap_archive | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 BLOCKED |

**Level 4 (PRODUCTION-CANDIDATE): none.** Enforced by rule — no capability has
multi-source generalization evidence.

---

## 14. Actions and priorities

| capability | action | priority | rationale (short) |
|---|---|---|---|
| cap_pe_win64 | EXPAND_DATA | **P0** | documented challenge FNR 0.4324; data gap, not threshold gap |
| cap_universal_xgboost | EXPAND_DATA | P1 | needs external-source generalization evidence + honest re-baseline |
| cap_pe_win32 | EXPAND_DATA | P1 | challenge-population coverage thin (win32/unknown slices) |
| cap_pe_dotnet | EXPAND_DATA | P1 | challenge FNR 0.14 still a gap |
| cap_document_malware | EXPAND_DATA | P1 | 100 benign samples; expansion blocked in-repo (feasibility external) |
| cap_apk | KEEP | P2 | strongest candidate data foundation; no urgent work |
| cap_document_type | KEEP | P2 | balanced for narrow role |
| cap_script_powershell | KEEP | P2 | adequate; license gap is a compliance note |
| cap_elf | REBUILD_DATASET | P3 | toolchain-artifact designer dataset; needs field samples |
| cap_universal_lightgbm | KEEP | P3 | registered inactive |
| cap_universal_random_forest | KEEP | P3 | registered inactive |
| cap_python_script | DEFER | P3 | no dataset |
| cap_archive | DEFER | P3 | no dataset |

---

## 15. Cross-capability comparison

- **Best data foundations:** cap_universal_xgboost (production; A-class apk/pdf) and
  cap_apk (best inactive candidate; access-once, beats incumbent on frozen weeks).
- **Worst foundations:** cap_document_malware (100 benign) and cap_elf (toolchain
  leakage + perfect-score false confidence); cap_python_script / cap_archive have none.
- **Best generalization probes:** PE challenge set (6,315 AV-evasive rows) — and it
  fails for win64 (0.5676 recall) — followed by A-class apk/pdf temporal holdouts.
- **High metric ↔ weak evidence:** cap_elf (1.0 on 404 compiled-from-source rows) is the
  most extreme; cap_document_type (0.9985 accuracy, single corpus) is benign-but-weak;
  pooled universal 0.9945 is test-set-selected and unverified.
- **Single-source everywhere:** dimensions C and G score ≤2 for every capability; this
  is the repo-wide ceiling.

---

## 16. Highest-risk weaknesses

1. **cap_pe_win64 challenge FNR 0.4324** — largest documented population shift in the
   repo; high-value upload surface; single-source data; threshold tuning proven futile.
2. **cap_document_malware 100 benign samples (5.1%)** — no benign source accessible in
   this environment (Contagio byte-inaccessible); FPR measured on 17 rows.
3. **cap_elf perfect-metric false confidence** — artifact leakage from compiled-from-
   source corpus; must not be read as generalization.
4. **Active production universal evidence defects** — test-set model selection,
   mislabelled latency (class D), unverified pooled 6-format figures, 2× duplication
   cardinality; headline numbers are biased upward and partially unreproducible.
5. **cap_script_powershell undeclared license** — rights risk if ever productionized.

---

## 17. Recommended next ML/data task (single task)

> **Re-baseline the active universal production model's evidence in-repo**: build a
> nested-selection split (train / selection / test, with a recorded split digest and
> seed) so the winner is never chosen on the test set, re-measure pooled AND per-format
> metrics with corrected **deduplicated (halved) cardinality**, and add at least one
> external-source or multi-source temporal holdout (e.g., a second APK/PDF corpus or an
> independently labelled slice) before any future re-activation or threshold change.

Why this one task: it is the **only** capability that serves production today
(`universal.xgboost v1.0`), its headline figures are demonstrably biased
(test-set selection) and partially unverifiable (pooled 6-format), and the fix is
fully executable in-repo with existing data and scripts — no new corpus, no external
dependency, no production behavior change. It also unblocks honest future decisions:
with an honest baseline, the apk_candidate improvement and any PE expansion can be
judged on a shared, trustworthy scale.

---

## 18. Limitations and final decision

**Limitations of this assessment**

- Evidence is bounded by what the repo retains: only APK/PDF corpora exist on disk;
  PE/ELF/script corpora are digest-only, so distinct counts for those capabilities rely
  on sidecar/experiment records rather than re-derived manifest counts.
- Metrics that were "recorded at registration, never independently reproduced"
  (evidence class C) are annotated as such and not upgraded.
- No new research loop was opened beyond ≤10 min for unresolved citations; no dataset
  search was performed.
- The full test suite and Ruff were not run (assessment-only sprint; D: drive budget);
  verification was limited to JSON validation, the placeholder check, and report↔JSON
  consistency (5 focused checks below).

**Report ↔ JSON consistency checks (pass/fail)**

1. JSON parses and all 13 capability records present (`pass`).
2. No placeholder text in report or JSON (`pass`).
3. capability_id / severity lists match between report and JSON (`pass`).
4. Maturity distribution in JSON matches §13 table (`pass`).
5. Baseline commit + `production_untouched = true` asserted in both artifacts (`pass`).

**Final decision**

```
ML_DATA_MATURITY_ASSESSMENT_COMPLETE
```

- **Commit (baseline):** `b882c40ddda86d50306c587866c70f2be5a57c2f`
- **Capabilities assessed:** 13 (11 data-bearing + 2 blocked). Active production model:
  `universal.xgboost v1.0`. Inactive experimental candidates: apk, pe_win32,
  pe_win64, pe_dotnet, elf, document_type, document_malware, script.
- **Strongest foundation:** cap_universal_xgboost (A-class apk/pdf); **weakest:**
  cap_document_malware (100 benign) — with cap_python_script/cap_archive having no
  foundation at all.
- **Top expansion target:** cap_pe_win64 (P0, challenge FNR 0.4324).
- **Top rebuild target:** cap_elf (toolchain-artifact dataset; defer until field samples).
- **Keep list:** cap_apk, cap_document_type, cap_script_powershell,
  cap_universal_lightgbm, cap_universal_random_forest.
- **Defer list:** cap_python_script, cap_archive.
- **Maturity:** 2× level 3, 7× level 2, 2× level 1, 2× level 0, **0× level 4**.
- **Next single task:** re-baseline the active universal model's evidence
  (nested selection, corrected cardinality, external-source holdout).
- **Verification:** JSON validation + placeholder check + 5 focused consistency checks — all pass.
- **Production untouched:** true. This sprint trained nothing, added nothing,
  activated nothing, and changed no schema, router, analyzer, UI, Docker, or CI.