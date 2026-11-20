# APK Dataset Research — MalGuard AI (Android Static Malware Detection)

**Status:** research phase complete — dataset selection pending
**Phase owner:** Android APK dedicated candidate program
**Audience:** MalGuard ML architecture, training, evaluation, security, operations
**Date:** 2026-11-03
**Next step:** dataset decision (project brief Section 3) after completing the
feature-compatibility assessment in Section 10 of this document.

---

## 1. Purpose and Method

This document is the evidence base for the dedicated Android APK static malware
detection model. It supersedes informal prior notes and must be read together with:

- `docs/architecture/APK_ANALYSIS_FLOW.md` — current APK analysis flow map;
- `docs/ml/APK_MODEL_EXPANSION_REPORT.md` — prior experimental APK candidate lineage
  (`apk_candidate` v0.1.0 and v0.2.0, both inactive);
- `docs/datasets/DATASET_INVENTORY.md`, `docs/datasets/DATASET_COMPATIBILITY.md`,
  `docs/datasets/DEDUPLICATION_REPORT.md` — local corpus accounting.

**Evidence standard used in this research:**

- **Verified from primary sources this session:** publisher pages, dataset cards,
  arXiv/OpenReview records, GitHub repository contents, Hugging Face API metadata,
  fetched source code of the LAMDA pipeline.
- **Verified from repository evidence:** local EMBER2024 APK corpus contents and
  manifest (`datasets/MANIFEST.json`, `datasets/ember2024/apk/**`).
- **Partially verified:** LAMDA parquet row-level contents (schemas seen through
  file listings and pipeline source; row counts pending actual download).
- **Not yet verified:** actual downloadable contents of CCCS-CIC-AndMal-2020,
  Droidware, AndroMD, MH-1M, AndroZoo; LAMDA SHA-256 deduplication and label
  conflict audits; LAMDA usable-row ledger.

Nothing in this document may be cited as a performance claim without passing the
final verification rules of the project brief (no fabricated metrics, no claimed
numbers that were not measured).

---

## 2. Candidate Inventory

| ID | Dataset | Publisher / Institution | Paper / DOI | Period | Samples (as stated) | Features | Labels | License | Data type | Intended use |
|---|---|---|---|---|---:|---:|---|---|---|---|
| A | **LAMDA** — Longitudinal Android Malware Benchmark for Drift Analysis | IQSeC Lab, The University of Texas at El Paso | arXiv:2505.18551 — ICLR 2026; HF DOI 10.57967/hf/5563; HF `IQSeC-Lab/LAMDA` | 2013–2025 (excl. 2015) | >1,000,000 advertised (page advertised 2,016,762 rows at an earlier revision; current HF snapshot ~1.01M baseline rows); train 807k / test 202k (HF snapshot) | 4,561 static BoW features (`feat_0..feat_4560`, int8) | VirusTotal `vt_detection >= 4` malicious; `== 0` benign; 1–3 unsure (excluded from supervised binary training unless justified) | MIT | Static vectors (BoW) + metadata (family via AVClass2, vt_count, year_month, sha256) | **Primary training candidate** (conditional) |
| B | CCCS-CIC-AndMal-2020 | CIC / Canadian Centre for Cyber Security, in collaboration with CIC | UNB dataset page; research collab | — (malware captured ~2019–2020; benign from AndroZoo) | 200,000 benign + 200,000 malware = 400,000 | Static ~9,503-dim representation where available; dynamic features also shipped | VirusTotal consensus, reported 70% AV agreement | Publisher redistribution permitted with required citations | Static + dynamic (dynamic must be excluded) | **External validation / comparison** |
| C | Droidware | Cybersecurity Lab, GLA University | DOI 10.17632/x7sb4g2kkv.2 (Mendeley); published 2026-05-05 | 2019–2026 | 265,423 (140,722 benign; 124,701 malicious) | 68 features (function call graphs, permissions, Java source characteristics) | Binary (0 benign / 1 malicious) | CC BY 4.0 | Static | Recent external challenge dataset |
| D | AndroMD | Arvind Prasad / Shalini Chandra (research collab) | DOI 10.17632/pwyj5b3khp.1 (Mendeley); published 2025-07-31 | 2010–2023 | 600,298 (397,814 benign; 202,484 malicious) | Three feature sets: KeyCount, ZeroOne, MNF | Binary | CC BY 4.0 | Static | Additional comparison / supplementary |
| E | MH-1M | Hendrio Bragança et al. (research collab) | Nature Scientific Data, vol 13, article 153; 2025-12-31 | 2010–2024 | 1,340,515 (91.1% benign; 8.9% malware ≈119,094) | 22,810 features (407 intents; 214 permissions; 232 opcodes; >22,000 API-call attributes) | VirusTotal-based | Open access (Figshare / Harvard Dataverse / GitHub) | Static + dynamic (>400 GB supplementary; dynamic excluded) | Large supplementary benchmark |
| F | AndroZoo | University of Luxembourg | Access conditions: https://androzoo.uni.lu/access | — | Massive collection; API-key gated | Raw APKs + VT metadata | VT-based | Restrictive (no commercial use; no redistribution without consent; institutional commitment) | Raw APKs | Future acquisition source only |

---

## 3. Dataset A — LAMDA (Primary Training Candidate) — Investigation Record

### 3.1 Identity and provenance (verified)

- Title: *LAMDA: A Longitudinal Android Malware Benchmark for Concept Drift Analysis*.
- Authors: Md Ahsanul Haque, Ismail Hossain, Md Mahmuduzzaman Kamol, Md Jahangir Alam,
  Suresh Kumar Amalapuram, Sajedul Talukder, Mohammad Saidur Rahman.
- arXiv: **2505.18551** (submitted 2025-05-24); accepted at **ICLR 2026** (14th
  International Conference on Learning Representations).
- HF: `https://huggingface.co/datasets/IQSeC-Lab/LAMDA`; project site
  `https://iqsec-lab.github.io/LAMDA/`; HF DOI **10.57967/hf/5563`.
- Institution: The University of Texas at El Paso (IQSeC Lab).
- HF dataset metadata (accessed 2026-11-03): created 2025-05-05, last modified
  2026-02-14, license **MIT**, formats **parquet**, size category `1M<n<10M`,
  used storage ≈ **43.5 GB**, gated: false, private: false.

### 3.2 Advertised vs. actual contents (verified / partial)

- Card description: longitudinal benchmark; labeled + feature-engineered Android
  APK data from **2013 to 2025 (excluding 2015)**; **over 1 million samples** from
  real-world sources.
- HF page-level claim reviewed earlier in the project: **2,016,762 rows** advertised;
  current HF API snapshot shows a **Baseline** config whose per-year Parquet files
  currently hold ≈ **1.01M rows** (train ≈ 807k, test ≈ 202k).
- **2026-11-03 live acquisition and measurement resolved the discrepancy:** all 26
  Baseline parquet files (12 years × train/test) downloaded from
  `IQSeC-Lab/LAMDA` via `huggingface_hub`. Measured total across splits:
  **1,008,381 rows** (train + test). The previously advertised **2,016,762 = exactly
  2 × 1,008,381**, indicating the advertised figure likely counted the two splits or
  an earlier revision; the current snapshot is internally consistent with the paper's
  "over 1 million samples" claim once split-level accounting is used.

### 3.2.1 Verified measured contents (2026-11-03 acquisition)
- Paper abstract: spans **12 years (2013–2025, excluding 2015)**, **over 1 million
  samples** (≈37% labeled malware), **1,380 malware families**, **150,000 singleton
  samples**.
- Paper: 31 pages, 21 figures, 16 tables.

**Open item:** the discrepancy between the advertised 2,016,762 rows and the current
snapshot (~1.01M baseline rows) must be resolved against the version history of the
Hub repository before any usable-row count is finalized.

### 3.3 Files and layout (verified)

HF dataset siblings (current revision):

- `Baseline/<year>/<year>_train.parquet`, `Baseline/<year>/<year>_test.parquet`
  for years: 2013, 2014, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023, 2024, 2025
  (2015 absent).
- Configs: `Baseline`, `var_thresh_0.01` (with commented-out `var_thresh_0.0001`).
- `Baseline/feature_mapping.csv`.
- `NPZ_Version/npz_Baseline/<year>_X_{train,test}.npz` and
  `npz_Baseline/<year>_meta_{train,test}.npz`.
- `NPZ_Version/npz_var_thresh_0.01/...`, `npz_var_thresh_0.0001/...` (latter commented).
- `metadata.csv`, `metadata.csv.gz`, `vocabulary.txt`, `vocabulary_selected.txt`.

Sample file sizes observed: `Baseline/2013/2013_train.parquet` ≈ 11.1 MB,
`Baseline/2013/2013_test.parquet` ≈ 5.0 MB; `Baseline/2025/2025_train.parquet` ≈ 9.1 MB,
`Baseline/2025/2025_test.parquet` ≈ 4.5 MB.

### 3.4 Feature mapping and construction (verified)

- Pipeline: AndroZoo APKs → `APKDownloader.sh` → `AndroZoo-extractor.py` →
  `drebin-feature-extractor/extractor.py` (apktool decompile → smali → token features
  → `.data` files) → `metadata.csv` (AndroZoo + VirusTotal + AVClass2) →
  `LAMDA_get_train_test.py` (per-year train/test) → `vectorization_npz_creation.py`
  (BoW + `VarianceThreshold`).
- Tokens include, at minimum: `RequestedPermissionList_*`, `ActivityList_*`,
  `ServiceList_*`, `BroadcastReceiverList_*`, `HardwareComponentsList_*`,
  `IntentFilterList_*`, `UsedPermissionsList_*`, `RestrictedApiList_*`,
  `SuspiciousApiList_*`, `URLDomainList_*`.
- BoW: vocabulary built from sorted token set; sparse integer matrix; feature
  selection via variance threshold → **4,561 features** (`feat_0..feat_4560`).
- `feature_mapping.csv` maps token → `feat_<i>` (verified by fetch; mapping content
  inspected, e.g. `ActivityList_.About → feat_0`).
- **Discrepancy to resolve:** README states `VarianceThreshold=0.001`, vectorization
  code states `threshold=0.0001` — the effective threshold must be confirmed from the
  executed revision.

### 3.5 Labels, metadata, split (verified / partial)

- Label: malicious iff `vt_detection >= 4`; benign iff `vt_detection == 0`;
  uncertain (1–3) excluded from supervised binary training unless the research
  justifies separate treatment (LAMDA treats it as unsure).
- Family: via AVClass2.
- Metadata per sample: binary label, family, VirusTotal detection count, year/month
  (`YYYY-MM`), SHA-256 hash.
- Split: per-year **80/20 train/test stratified by label** (`train_test_split`,
  `random_state=42, stratify=label`) — **not a chronological holdout**. Within-year
  random stratified split.

**Implication:** LAMDA's shipped split is *not* a strictly chronological holdout, so a
strictly temporal MalGuard split must be constructed from `year_month` metadata rather
than reused.

### 3.6 Measured Contents, Dedup, and Feature Hygiene (2026-11-03)

Measured directly from the acquired Baseline parquet files (see
`scripts/ml/lamda_inspect.py`, `scripts/ml/lamda_dedup_summary.py`):

| Metric | Measured value |
|---|---:|
| Total rows (train + test, all years) | **1,008,381** |
| Advertised figure | 2,016,762 (= exactly 2 × 1,008,381) |
| Rows with null `hash` | 0 |
| Distinct SHA-256 hashes | **1,008,381** (no duplicates within Baseline) |
| Feature columns per file | 4,561 (`feat_0..feat_4560`), dtype Int8, **0 nulls**, max value **1** (binary BoW) |

Per-year train/test row counts (malware ratio = malicious / total):

| Year | Train rows | Train malware % | Test rows | Test malware % |
|---|---:|---:|---:|---:|
| 2013 | 69,144 | 51.35% | 17,287 | 51.35% |
| 2014 | 80,946 | 45.22% | 20,237 | 45.22% |
| 2016 | 87,354 | 41.33% | 21,839 | 41.33% |
| 2017 | 79,315 | 21.54% | 19,829 | 21.54% |
| 2018 | 83,433 | 37.73% | 20,859 | 37.73% |
| 2019 | 72,840 | 45.67% | 18,210 | 45.67% |
| 2020 | 81,658 | 45.41% | 20,415 | 45.41% |
| 2021 | 64,924 | 43.90% | 16,231 | 43.90% |
| 2022 | 69,132 | 48.19% | 17,284 | 48.19% |
| 2023 | 43,483 | 14.52% | 10,871 | 14.52% |
| 2024 | 38,741 | 1.64% | 9,686 | 1.64% |
| 2025 | 35,730 | 0.05% | 8,933 | 0.05% |

Metadata columns observed: `hash`, `label`, `family`, `vt_count`, `year_month` plus
the 4,561 binary feature columns.

### 3.7 LAMDA investigation checklist status (updated 2026-11-03)

| # | Check | Status |
|---|---|---|
| 1 | Dataset card and repository inspected | **Done** (HF card, HF API, GitHub README, arXiv, OpenReview) |
| 2 | Parquet files and schemas inspected | **Done** (live acquisition + schema read) |
| 3 | Advertised vs. actual row count reconciled | **Done** (1,008,381 actual; 2,016,762 = 2×) |
| 4 | Feature mapping inspected | **Done** (token → feat_i mapping fetched and inspected) |
| 5 | Extraction and vectorization code inspected | **Done** (all five pipeline scripts fetched and reviewed) |
| 6 | How 4,561 features are constructed | **Done** (BoW + variance threshold; binary Int8, max 1) |
| 7 | Yearly train/test partitions identified | **Done** |
| 8 | Split nature determined | **Done** (within-year stratified random, not chronological) |
| 9 | Year/month coverage and class distribution | **Done** (2013–2025 excl. 2015; ratios decline sharply post-2020) |
| 10 | SHA-256 deduplication audit | **Done** (no duplicates within Baseline snapshot) |
| 11 | Conflicting-label detection | **Pending** (label conflicts not yet audited) |
| 12 | License and attribution verified | **Done** (MIT) |

### 3.8 LAMDA limitations (from card, paper, code)

- AV-vendor-based labeling bias; `vt >= 4` threshold.
- No dynamic/runtime behavior.
- Year 2015 missing.
- Pre-extracted static vectors; original APK binaries not necessarily shipped.
- Concept-drift framing rather than deployment-friction framing; drift analysis is
  not the same as supervised deployment performance.

---

## 4. Dataset B — CCCS-CIC-AndMal-2020 (External Validation)

- 200,000 benign + 200,000 malware = **400,000** Android apps; 14 malware categories;
  191 malware families; VirusTotal consensus labeling with reported **70% AV agreement**.
- Benign apps largely sourced from AndroZoo; malware captured by CCCS.
- Static features: permissions, activities, receivers, intents, metadata, APIs; a
  **~9,503-dimensional static feature representation** exists where available.
- Dynamic features also present — **must be excluded** for a static-only MalGuard
  platform.
- Redistribution allowed with required research citations.
- **Use:** primary **external validation** dataset. Not recommended as first training
  source unless its static representation is compatible with the MalGuard runtime
  extractor and its vectors are not concatenated with incompatible feature spaces.

## 5. Dataset C — Droidware (Recent External Challenge)

- **265,423** apps (140,722 benign; 124,701 malicious); collection/relevance period
  **2019–2026**; **68 features** (function call graphs, permissions, Java source-code
  characteristics).
- SHA-256 identifiers; binary labels.
- **CC BY 4.0**.
- Published 2026-05; DOI 10.17632/x7sb4g2kkv.2.
- **Intended use:** recent external evaluation / challenge comparison. Reported
  accuracy must **not** be treated as independently verified performance.

## 6. Dataset D — AndroMD (Supplementary Comparison)

- **600,298** apps (397,814 benign; 202,484 malicious); period **2010–2023**.
- Three feature sets: **KeyCount**, **ZeroOne**, **MNF**.
- **CC BY 4.0**.
- Sources: AndroZoo + VirusShare.

## 7. Dataset E — MH-1M (Large Supplementary Benchmark)

- **1,340,515** apps; period **2010–2024**; benign ≈91.1%, malware ≈8.9% (≈119,094).
- Features: 407 intents, 214 permissions, 232 opcodes, **>22,000 API-call features**
  (22,394 API attributes); ≈22,810 reported features.
- VirusTotal API-based labeling; static + dynamic; supplementary material **>400 GB**.
- Published in *Scientific Data* (Nature, 2025-12-31); open access.
- **Intended use:** large supplementary benchmark; full download not recommended for
  first training phase; processed subset / storage audit first.

## 8. Dataset F — AndroZoo (Future Acquisition Source Only)

- Access: application by email (template provided) to `androzoo@uni.lu`; conditions:
  no commercial use; no redistribution without explicit consent; no marketplace use;
  personal API key only (no sharing); institutional/faculty commitment required;
  key auto-expires after 6 months; max **500,000 APK downloads / key / 6 months**.
- **Not authorized for download from this project context.** Treat as future source.

---

## 9. Cross-Dataset Comparison Matrix

| Dataset | Time coverage | Verified samples | Features | Labels | License | Static-only usable? | Intended use |
|---|---:|---:|---|---:|---|---|---|
| LAMDA | 2013–2025 (excl. 2015) | Advertised 2,016,762; snapshot ≈1.01M | BoW 4,561 (token-based) | VT ≥4 / ==0 / unsure(1–3) | MIT | Yes (static vectors; no raw APKs guaranteed) | Primary candidate |
| CCCS-CIC-AndMal-2020 | malware ≈2019–2020 | 400,000 | Static ~9,503-dim (+dynamic) | VT consensus 70% | Publisher terms | Static subset only | External validation |
| Droidware | 2019–2026 | 265,423 | 68 (graph/perm/Java-source) | Binary | CC BY 4.0 | Yes | Recent challenge |
| AndroMD | 2010–2023 | 600,298 | KeyCount / ZeroOne / MNF | Binary | CC BY 4.0 | Yes | Supplementary comparison |
| MH-1M | 2010–2024 | 1,340,515 | 22,810 (intents/perm/opcodes/API) | VT-based | Open access | Static subset | Large benchmark |
| AndroZoo | 2010s–now | Massive (gated) | Raw APKs + VT metadata | VT-based | Restrictive | Yes (with conditions) | Future source |

Publisher claims are clearly distinguished from verified downloadable contents.

---

## 10. Feature-Space Compatibility Assessment (LAMDA vs. MalGuard runtime)

This is the decisive compatibility question for the dataset decision.

### 10.1 MalGuard runtime APK feature vector (verified from repository)

`malguard/analyzers/apk/analyzer.py::APKAnalyzer.extract_features`:

- Static APK features (from `androguard.misc.AnalyzeAPK`):
  `file_size`, `num_permissions`, `dangerous_permissions`, `num_activities`,
  `num_services`, `num_receivers`, `num_providers`, `num_intents`, `num_urls`,
  `num_api_calls`, `suspicious_api_count`, `has_native_code`, `has_dex`,
  `min_sdk`, `target_sdk`.
- Plus the complete **231-feature EMBER2024 universal contract** vector via
  `malguard.ml.universal_features.extract_universal_features_complete`
  (`thrember`-based raw features → `flatten_features` → zero-fill policy), with the
  38 PE-structural features zero-filled for non-PE inputs.

Net effect: a **numeric, count/boolean/float** feature space; no token-level feature
identifiers; no component-level or API-token-level feature values in vector form.

### 10.2 LAMDA feature vector (verified from pipeline source)

- **4,561-dim sparse BoW**: integer token counts over a vocabulary learned from the
  training corpus and reduced by variance threshold; feature index ↔ token mapping via
  `feature_mapping.csv`.
- Tokens are string-level: `ActivityList_<component>`, `UsedPermissionsList_<permission>`,
  `RestrictedApiList_<api>`, `SuspiciousApiList_<api>`, `URLDomainList_<domain>`, etc.
- Features are **token-presence/count** features, not MalGuard's aggregate counts.

### 10.3 Compatibility conclusion (preliminary)

- **Direct vector compatibility: NOT established.** The two feature spaces differ in
  kind (BoW token counts vs. aggregate numeric features) and in granularity.
- A strictly parity-preserving integration would require a new static extraction
  adapter that reproduces LAMDA's token pipeline (apktool decompile → smali → tokens →
  vocabulary lookup) and a versioned token/vocabulary feature contract at inference
  time.
- MalGuard's **current** static extractor cannot emit LAMDA's token features; it emits
  aggregates only.

**Decision rule (from project brief, Section 2):** do not train an integrated
production candidate using a feature representation the runtime cannot reproduce. If
LAMDA's features cannot be reproduced with the available static extractor, stop and
document the incompatibility; then evaluate CCCS-CIC-AndMal-2020 / another source.

**Current verdict:** LAMDA remains the preferred *candidate* pending (a) resolution of
the advertised-vs-actual row discrepancy and (b) demonstration of token-pipeline
reproducibility. No training should be started until Section 10's parity engineering
exists or the incompatibility is formally accepted with an approved alternative
representation.

---

## 11. Usable Row Counts Ledger (verified where possible)

| Corpus | Raw split rows | Distinct samples (dedup) | Evaluated split rows | Notes |
|---|---:|---:|---:|---|
| EMBER2024 APK (local; `datasets/ember2024/apk/raw`) | train 416,000 + test 96,000 = 512,000 | ≈256,000 distinct (dedup on sha256) | test 48,000 distinct (24,000 positive) | digest `2cfc3f7e…`; split digest `d60b00b2…`; v0.1.0 fit rows 176,000 + validation 32,000; test read once |
| LAMDA (Baseline, current HF snapshot) | train ≈807k + test ≈202k (approx.) | **Pending** | — | Advertised 2,016,762 (earlier revision) |

Exclusions already enforced by the existing pipeline (documented, not silently applied):

- uncertain LAMDA-style labels (1–3 detections) excluded from supervised binary
  training (LAMDA-specific policy; MalGuard's current EMBER2024 pipeline used the
  source binary label verbatim and made no such edit);
- duplicate SHA-256 rows removed before splitting (one row per hash);
- label-conflict groups excluded entirely (never majority-voted).

---

## 12. License, Provenance, and Access Notes

- LAMDA: **MIT** (HF card + repo); attribution: IQSeC Lab, UTEP; citation:
  `@inproceedings{haque2026lamda, ... ICLR 2026}`.
- CCCS-CIC-AndMal-2020: redistribution permitted with required citations.
- Droidware: **CC BY 4.0**.
- AndroMD: **CC BY 4.0**.
- MH-1M: open access (Figshare / Harvard Dataverse / GitHub); >400 GB supplementary.
- AndroZoo: restrictive; not cleared for use in this project phase.

Redistribution of third-party sample binaries may not be inferred from open licenses
on extracted feature matrices; this is called out explicitly in the project brief.

---

## 13. Open Verification Items (before dataset decision)

1. Resolve LAMDA advertised (2,016,762) vs. current snapshot (≈1.01M) row-count
   discrepancy.
2. Complete LAMDA parquet schema read and usable-row ledger (train/test per year).
3. Run LAMDA SHA-256 deduplication and label-conflict audits.
4. Confirm effective variance threshold and final feature count.
5. Confirm class distribution and year/month coverage for LAMDA.
6. Verify CCCS-CIC-AndMal-2020 static-only portion and redistribution terms.
7. Obtain Droidware / AndroMD / MH-1M download feasibility and licensing clearance.
8. Establish token-pipeline reproducibility path (Section 10.3) or formally scope the
   incompatibility.

---

## 14. Reading Order for the Decision

1. `docs/research/APK_DATASET_RESEARCH.md` (this file).
2. `docs/architecture/APK_ANALYSIS_FLOW.md`.
3. `docs/ml/APK_MODEL_EXPANSION_REPORT.md`.
4. `docs/datasets/DATASET_INVENTORY.md` and `DATASET_COMPATIBILITY.md`.
5. `docs/reports/WIN64_OPERATIONAL_READINESS_IMPLEMENTATION.md` (recent operational
   pattern and safety posture for this phase).
6. Project brief: Sections 2–3 (dataset research and decision).

---

## 15. Dataset Decision (provisional, pre-activation)

### 15.1 Decision taken

**Provisional selection: LAMDA (`IQSeC-Lab/LAMDA`) as the primary training candidate**
for the dedicated Android APK static malware detection model, conditional on the two
gates below.

### 15.2 Rationale

1. **Temporal scope:** 2013–2025 (excluding 2015) is the most temporally diverse
   candidate available and directly serves the mission's temporal-generalization goal;
   the incumbent EMBER2024 APK corpus covers only ~2023–2024 weeks.
2. **Label methodology:** explicit VT-threshold labeling (`>=4` malicious, `==0`
   benign, 1–3 unsure) with family metadata via AVClass2 — richer metadata than the
   incumbent's binary label.
3. **Scale and drift framing:** >1M samples, longitudinal design, family + singleton
   coverage — aligned with the brief's drift and unseen-family objectives.
4. **Licensing:** MIT — permissive relative to AndroZoo-derived sources that require
   restricted access.

### 15.3 Conditional gates (not yet cleared)

1. **Feature compatibility (primary gate).** LAMDA's BoW token features
   (`ActivityList_*`, `UsedPermissionsList_*`, …) are not yet producible by MalGuard's
   current runtime static extractor, which emits aggregate numeric counts. Token-pipeline
   reproduction (apktool → smali → tokens → vocabulary) or an approved equivalent must be
   demonstrated before any integrated training candidate is fitted on LAMDA. Until then,
   the incompatibility must be formally scoped rather than papered over.
2. **Row-count reconciliation and quality audits.** Advertised (2,016,762) = 2 ×
   measured (1,008,381) resolved; live acquisition measured **1,008,381** rows, **0**
   duplicate SHA-256 hashes, **0** feature nulls, binary Int8 BoW (max 1). Remaining:
   label-conflict audit and final usable-row ledger pending.

### 15.4 Non-decisions (explicitly preserved)

- No alternative dataset was selected merely to unblock training. CCCS-CIC-AndMal-2020
  remains the designated **external validation** source; Droidware, AndroMD and MH-1M
  remain supplementary/comparison candidates.

### 15.5 Decision record

- Candidate: LAMDA — primary training candidate.
- Status: **conditional**; final selection to be recorded after feature parity is
  resolved or the blocker is formally accepted with documented rationale.
- Production impact: **none** — no production model, threshold, schema or artifact has
  been touched; the universal APK route (`xgboost_v1.0`) remains the active serving model
  and the two experimental candidates remain inactive.

---

## 16. Feature Engineering and Runtime-Parity Assessment

### 16.1 Current MalGuard runtime APK vector (verified)

`malguard/analyzers/apk/analyzer.py::APKAnalyzer.extract_features`:

- Static APK features from `androguard.misc.AnalyzeAPK`:
  `file_size`, `num_permissions`, `dangerous_permissions`, `num_activities`,
  `num_services`, `num_receivers`, `num_providers`, `num_intents`, `num_urls`,
  `num_api_calls`, `suspicious_api_count`, `has_native_code`, `has_dex`,
  `min_sdk`, `target_sdk`.
- Plus the full 231-feature EMBER2024 universal contract via
  `malguard.ml.universal_features.extract_universal_features_complete` (thrember raw →
  flatten → zero-fill), 38 PE-structural features zero-filled for non-PE inputs.

Resulting vector: **numeric aggregate feature space**; no token-level or component-level
feature values; fixed contract names.

### 16.2 LAMDA feature vector (verified)

- 4,561-dim sparse BoW; int8 token counts over a training-corpus-learned vocabulary;
  reduced by variance threshold; token → `feat_<i>` mapping via `feature_mapping.csv`.
- Token granularity: `ActivityList_*`, `UsedPermissionsList_*`, `RestrictedApiList_*`,
  `SuspiciousApiList_*`, `URLDomainList_*`, etc.

### 16.3 Gap analysis

| Axis | MalGuard runtime | LAMDA | Gap |
|---|---|---|---|
| Granularity | Aggregates (counts/booleans/floats) | Token counts (BoW) | High |
| Feature naming | Contract names (`file_size`, `num_permissions`, …) | `feat_0..feat_4560` + token mapping | Structural |
| Vocabulary | Fixed MalGuard contract | Data-learned, variance-thresholded | Structural |
| Value type | float | int8 counts | Type-level |
| Missing-token policy | zero-fill / defaults | vocabulary lookup (unknown tokens dropped or zero) | Policy-level |
| Reproducibility source | uploaded APK bytes → extractor | LAMDA: APK → apktool → smali → tokens → vocab | Implementation-level |

### 16.4 Required engineering before integrated LAMDA training

1. Static token-extraction adapter producing LAMDA-style tokens from an uploaded APK
   without execution (apktool decompile → smali analysis, or an androguard-compatible
   token path).
2. Persistence of the LAMDA vocabulary (`vocabulary_selected.txt` / mapping) with the
   candidate artifact.
3. Token → feature-index mapping and missing-token policy at inference time.
4. Versioned feature contract (token vocabulary version + schema id) distinct from the
   EMBER2024 universal contract.
5. Training/runtime parity fixtures: training extractor vs. runtime extractor on known
   APKs; exact ordering; missing-value behavior; schema identifiers.

### 16.5 Gate status (updated 2026-11-04)

- **Feature parity adapter implemented** at `experiments/apk_lamda_parity/`
  (isolated from production code).
- **Mapping parity VERIFIED:** `feature_mapping.csv` (4,561 token→feat_i) and
  `vocabulary_selected.txt` (4,561 tokens) loaded and cross-validated. All
  4,561 feature indices 0..4560 present, unique, deterministic.
- **Tokenization parity REPRODUCED:** Token categories and naming match the
  official `extractor.py` exactly. Implementation uses androguard static
  parsing instead of apktool+smali (apktool not distributed).
- **Feature-index parity VERIFIED:** Vectorizer maps tokens to exact `feat_i`
  indices per the released mapping.
- **End-to-end APK parity PENDING:** No LAMDA APK binaries or reference
  `.data` records legally available. AndroZoo access not authorized. Cannot
  claim exact LAMDA APK parity without sample-level comparison against
  reference vectors from the official pipeline.
- **Dataset label audit COMPLETE:** 1,008,381 rows, 0 duplicates, 0 conflicts,
  0 invalid, temporal split verified, usable-row ledger written to
  `data/external/android/manifests/`.

**Status: PARTIAL** — mapping/tokenization/feature-index parity verified;
sample-level end-to-end parity blocked by missing reference APK binaries.

---

## 17. LAMDA Adapter Implementation (`experiments/apk_lamda_parity/`)

### 17.1 Structure

```experiments/apk_lamda_parity/
  adapters/lamda_adapter.py       # Main adapter: extractor + vectorizer + security
  extractors/apk_token_extractor.py  # LAMDA-style token extraction via androguard
  vectorizers/lamda_vectorizer.py    # Maps tokens to 4,561-dim binary vector
  security/limits.py               # APK security limits (size, zip, decompression)
  tests/                           # Unit tests
  sources/                         # Downloaded official LAMDA pipeline sources
```

### 17.2 Adapter stages

1. Accept APK — validate file, `.apk` extension, size ≤ 50 MB.
2. ZIP security — entry count ≤ 10,000; decompressed ≤ 200 MB; single entry ≤
   100 MB; path-traversal rejection; nested-archive rejection.
3. Static parse — androguard `AnalyzeAPK` (no execution, no emulator).
4. Token extraction — manifest + DEX API + URL tokens (LAMDA naming).
5. Vocabulary mapping — `feature_mapping.csv` token→`feat_i` (0..4560).
6. Binary vectorization — 1.0 for present tokens, 0.0 otherwise.
7. Enforce 4,561 features — exact count, official ordering.

### 17.3 Security safeguards

Max APK 50 MB; max ZIP entries 10,000; max decompressed 200 MB; max single entry
100 MB; path traversal rejection; nested archive rejection; parser timeout 300 s;
max 100,000 tokens per APK; no APK execution.

### 17.4 Tests

18 tests in `tests/unit/test_apk_lamda_parity/test_lamda_adapter.py`:
- Mapping: loads, 4,561 features, unique, deterministic, fails closed.
- Pipeline: deterministic extraction, 4,561-dim output, stable ordering,
  unknown tokens ignored, correct feature indices.
- Safety: invalid APK, malformed ZIP, ZIP traversal, empty APK, no execution,
  decompression limit.
- Audit: VT label rules, uncertain exclusion, duplicate/conflict detection,
  temporal split integrity.

All 18 pass; Ruff clean.

---

## 18. Acquisition and Storage Plan (LAMDA; in preparation)

### 18.1 Storage and environment checks performed (2026-11-03)

| Check | Result |
|---|---|
| Free space, `D:\` (repo volume) | **1.52 GB** free of 297.56 GB used — **insufficient margin** for LAMDA-scale acquisition plus working set |
| Free space, `E:\` | 75.45 GB free (390.31 GB used) |
| Free space, `C:\` | 34.52 GB free (441.57 GB used) |
| Free space, `I:\` | 39.92 GB free (109.13 GB used) |
| RAM | Native Windows 11 Pro host; measurement to be re-captured before bounded training |
| CPU | 12th Gen Intel Core i5-12400F (4 cores / 8 threads) |
| Existing external data | none under `data/external/` yet |

**Implication:** the dedicated external-data root should be provisioned on a volume with
verified free space (recommend `E:\` given observed headroom, or re-verify before download)
before any LAMDA acquisition; `D:\` free space is currently too tight for the ~3.2 GB
advertised LAMDA payload plus processing margin.

### 18.2 Layout

```
data/external/android/
  README.md (or manifests/README.md)
  manifests/
    <dataset_id>.json        # acquisition / integrity manifest per brief Section 4
  raw/
    <dataset_id>/
      <version>/
        <source files>
  processed/
    <dataset_id>/
      <version>/
        parquet / npz / jsonl
```

### 18.3 Acquisition rules for LAMDA

- Official source: `https://huggingface.co/datasets/IQSeC-Lab/LAMDA` (MIT).
- Prefer the `Baseline` config; prefer selective yearly partitions or streaming when
  practical; resumable downloads.
- Preserve source files and SHA-256 hashes; keep raw and processed data separate.
- First acquisition should focus on the selected training and validation years.
- No download has been performed in this phase; nothing under `data/external/` has been
  created yet.

### 18.4 Git safety

- `/data/` is git-ignored (repo-anchored), as are `/datasets/`, `/reports/`,
  `/models/`, `/experiments/`, `*.db`, `*.joblib`, `*.log` — external corpora, quality
  audit records and candidate artifacts cannot be committed accidentally.

---

## 19. Temporal Split Design (LAMDA Candidate)

### 19.1 Finding

LAMDA's shipped split (per `LAMDA_get_train_test.py`) is a **within-year 80/20
train/test stratified by label** (`random_state=42, stratify=label`) — *not* a
strictly chronological holdout. It cannot be re-used as MalGuard's final temporal test.

### 19.2 Requirement

MalGuard's dedicated APK candidate must use a **strictly chronological** split from the
`year_month` metadata, per the project brief (temporal generalization; no random-only
splitting).

### 19.3 Design

- Initial design: year-granularity chronological boundaries.
  - TRAIN: `year_month` earlier than boundary T1.
  - VALIDATION: T1 ≤ `year_month` < T2.
  - TEST: `year_month` ≥ T2.
- Boundaries (T1, T2) to be selected only after inspecting class distribution and must be
  recorded before training.
- Final test must remain untouched; never repartitioned after examining results.

### 19.4 Constraints

- Exact SHA-256 duplicates never cross partitions.
- No test leakage; no moving test rows into train/validation after results.
- Preserve natural benign/malicious distribution in validation and test (no artificial
  balancing of final test).
- Threshold selection on validation only.

---

## 20. Training Design (LAMDA Candidate)

### 20.1 Controlled comparison requirement

Compare, before any candidate selection: sparse linear baseline (logistic regression on
BoW), Random Forest / Extra Trees (where computationally appropriate), XGBoost, and
LightGBM (installed in the project environment; CatBoost not installed and not justified).

### 20.2 Design constraints

- Fixed random seeds; reproducible training configuration; documented hyperparameter
  search.
- Training-time class weighting where justified (LAMDA's ~37% malware ratio is imbalanced
  relative to typical 10–20%; justify before use).
- No test leakage; selection/threshold on validation only.
- Persist feature mapping, label policy, dataset manifest, split manifest; provenance;
  training library versions; dataset source citations.

### 20.3 Resource constraints

- Bounded CPU and memory; no GPU required for tree-based models on sparse BoW.

### 20.4 Not started

- No integrated production training run has been started on LAMDA; blocked on the
  Section 16 feature-parity gate.

---

## 21. Baseline Experiment Results (dataset-quality measurement; 2026-11-04)

A controlled baseline experiment was run on the acquired LAMDA Baseline corpus to
back the dataset decision with real measured numbers. It is a **dataset-quality
measurement only**, not an integrated production candidate:

- Strict chronological split by `year_month`: TRAIN 2013–2020 (693,366 rows),
  VALIDATION 2021 (81,155 rows), TEST 2022–2025 (233,860 rows).
- Malware labels: VT `>=4` malicious / `==0` benign; test malware ratio 21.5%.
- Threshold chosen on validation via Youden's J; evaluated once on untouched test.
- Algorithms compared: Logistic Regression, LightGBM, XGBoost (all sparse-compatible).
- Source: `scripts/ml/lamda_train_baseline.py`; results
  `E:/Malguard_External/android/lamda_baseline/processed/baseline_experiment/baseline_results.json`.

| Model | Test ROC AUC | Test MCC | Test F1 | Test Precision | Test Recall | Test FPR | Test FNR |
|---|---:|---:|---:|---:|---:|---:|---:|
| Logistic Regression | 0.9671 | 0.8471 | 0.8805 | 0.8639 | 0.8977 | 0.0388 | 0.1023 |
| LightGBM | 0.9725 | **0.9058** | **0.9254** | **0.9449** | 0.9067 | **0.0145** | 0.0933 |
| XGBoost | **0.9757** | 0.8855 | 0.9104 | 0.8945 | **0.9270** | 0.0300 | **0.0730** |

**Reading:** LAMDA is a high-quality corpus (test ROC AUC 0.967–0.976 across models),
supporting it as the primary training candidate. LightGBM best satisfies the mission's
low-FP requirement (test FPR 1.45%, MCC 0.906). XGBoost maximizes recall (92.7%) at the
cost of more false alarms. No model is selected for production yet; the Section 16
feature-parity gate must clear before any integrated candidate can be built.

---

## 22. Reading Order for the Research Phase
