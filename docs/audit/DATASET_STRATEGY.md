# DATASET STRATEGY — MalGuard AI

**Audit date:** 2026-09-25
**Status of local data:** 13.42 GB present; **only EMBER2024 APK and EMBER2024 PDF are populated.** Eight of ten registered dataset adapters have zero samples.

---

## 1. What Is Actually Present

| Path | Content | Size | Notes |
| --- | --- | --- | --- |
| `datasets/ember2024/apk/raw/` | 50 `*_APK_train.jsonl` + 12 `*_APK_test.jsonl`, `APK_train.zip` (765 MB), `APK_test.zip` (173 MB) | 8.87 GB | Source JSONL |
| `datasets/ember2024/apk/flat/` | **Byte-identical copies** of the same JSONL, plus `X_train.dat` (4.17 GB), `X_test.dat` (963 MB), `y_*.dat` | 13.3→ see below | Verified `raw == flat` via SHA-256 of `2023-09-24_2023-09-30_APK_train.jsonl` |
| `datasets/ember2024/pdf/raw/`, `.../pdf/flat/` | 62 JSONL files + duplicate ZIPs | ~0.6 GB | |
| `datasets/ember2024/pdf/flat/{train,test}/` | **Third copy** of the same JSONL | ~0.6 GB | Pure duplication |
| `datasets/ember2024/pe/` | **Empty** | 0 | PE training data missing |
| `datasets/ember2024/ember2024/` | **Empty nested directory** | 0 | Artefact of a path bug |
| `datasets/ember2024/_hfcache/` | Truncated HuggingFace blob `…​.incomplete` (0 B) | 0 | Abandoned download |
| `datasets/{bodmas,ember,sorel,drebin,cic_maldroid,contagio_pdf,powershell}` | **All empty** | 0 | Adapters only |

**Estimated recoverable space:** ~9 GB of duplicated JSONL (raw vs flat vs flat/train+test) plus 938 MB of already-extracted ZIPs.

---

## 2. Dataset-by-Dataset Assessment

Legend for *Availability*: **PRESENT** / **ABSENT (adapter only)**.

### 2.1 PE / Windows

| Dataset | Source | License | Availability | Local size | Feature structure | Compatibility with current model |
| --- | --- | --- | --- | --- | --- | --- |
| **EMBER2024** (joyce8/EMBER2024 on HuggingFace) | `https://huggingface.co/datasets/joyce8/EMBER2024` | See HF dataset card — research use; must be verified before redistribution | **ABSENT for PE** (`datasets/ember2024/pe/` empty); APK + PDF present | 0 | thrember feature v3 JSONL: `general, histogram, byteentropy, strings, datadirectories, header, section, imports, exports, authenticode, richheader, pefilewarnings` | **This is the source of the registered model's 231-name schema** (via `flatten_features`) |
| **EMBER / EMBER2018** | `https://github.com/elastic/ember` | Apache-2.0 (EMBER2018) | ABSENT | 0 | 2381-dim `featurize_esem` vector, `feature_0..feature_2380` | Incompatible naming with the 231-name schema |
| **BODMAS** | `https://github.com/whyisyoung/BODMAS` | Research agreement — **check before use** | ABSENT | 0 | CSV/parquet, 235 PE features + labels | Adapter expects `label`/`class` column |
| **SOREL-20M** | `https://sorel-20m.s3.amazonaws.com/` (Sophos/recur) | Custom research license | ABSENT | 0 | 2351-dim features + 20M samples | Too large for the target hardware without streaming |
| **Microsoft Malware Classification (BIG 2015)** | Kaggle `microsoft-malware-classification-challenge` | Kaggle competition rules — **redistribution restricted** | ABSENT | 0 | Raw `.bytes`/`.asm` per family, 9 classes | Not a feature dataset; requires its own featurization; label space is *family*, not binary |

**Assessment:** PE is the platform's headline format and it has **no training data on this machine**. The only surviving PE evidence is the metric block inside `models/*.json`.

### 2.2 Android

| Dataset | Source | License | Availability | Local size | Notes |
| --- | --- | --- | --- | --- | --- |
| **EMBER2024 APK** | HF `joyce8/EMBER2024` | per HF card | **PRESENT** | ~13 GB (incl. duplicates) | 62 weekly JSONL + thrember vectorized `X_*.dat` |
| **Drebin** | `https://www.sec.cs.tu-bs.de/~danarp/drebin/` (form required) | **Access-request required** | ABSENT | 0 | Adapter expects `drebin.{parquet,feather,csv}` with `label`; 215 features |
| **CICMalDroid 2020** | Canadian Institute for Cybersecurity | **Research license, registration required** | ABSENT | 0 | Adapter exists (`cic_maldroid_adapter.py`) |
| **AndroZoo** | `https://androzoo.uni.lu` | Academic use; API key required | ABSENT | 0 | **No adapter exists** |

**Assessment:** the APK adapter path works, but `androguard` is broken locally (see `GAP_ANALYSIS.md` H5), so even *consuming* the present APK data to build inference features is impossible right now.

### 2.3 PDF

| Dataset | Source | License | Availability | Local size | Notes |
| --- | --- | --- | --- | --- | --- |
| **EMBER2024 PDF** | HF `joyce8/EMBER2024` | per HF card | **PRESENT** | ~0.6 GB (x3 copies) | Weekly JSONL |
| **Contagio PDF Collection** | `https://contagiodump.blogspot.com/` | Mixed / **no formal license** | ABSENT | 0 | Adapter expects `contagio_pdf.{csv,parquet}` |
| **CIC PDF Malware** | UNB CIC | Research license, request | ABSENT | 0 | **No adapter exists** |

### 2.4 Script

| Dataset | Source | License | Availability | Notes |
| --- | --- | --- | --- | --- |
| **PowerShell malicious-detection (das-lab)** | `https://github.com/das-lab/malicious-powershell-detection` | Repository license — **verify** | ABSENT | Adapter expects `powershell.{csv,parquet}` with `label` |
| **PSMalware / arbitrary PowerShell corpora** | various | mixed | ABSENT | No adapter |
| **JavaScript / VBScript / Batch labeled corpora** | — | — | ABSENT | **No adapter, no dataset identified** |

**Assessment:** scripts are one of five supported analyzer families and have **zero labeled data**. This is the largest capability gap after the PE data.

### 2.5 Office documents

**No datasets, no adapters, no analyzer.** Office formats are also not accepted by the upload sanitizer (`ALL_EXTENSIONS` omits them), so this capability does not exist at any layer.

---

## 3. Adapter Quality Review

All eight non-EMBER adapters follow the same pattern (verified for `drebin_adapter.py`, `powershell_adapter.py`, and by execution for `bodmas`, `drebin`, `powershell`, `contagio_pdf`):

- `download()` **does not download anything** — it logs "must be downloaded manually … place data in `<dir>`".
- `load()` returns `(pd.DataFrame(), pd.Series(dtype=int))` when data is missing — no exception.
- `validate()` correctly reports `status="unhealthy"` with `total_samples=0`.
- `metadata()` returns `file_count=0`, `feature_names=[]`.

**But** `api/routes/datasets.py` ignores all of this and hardcodes:

```python
DatasetInfo(..., healthy=True)          # list endpoint
DatasetInfo(..., healthy=True)          # detail endpoint
```

So the API reports **every** dataset as healthy, including eight that contain nothing. This is a confirmed misrepresentation (finding **H2**).

Additional adapter issues:

| Issue | Evidence |
| --- | --- |
| `Ember2024Adapter.metadata()` reports `file_count=0`, `malware_count=0`, `benign_count=0` unconditionally, and `feature_names = f0..f2567` which contradicts the registered model's 231 names | `ember2024_adapter.py:245-258` |
| `Ember2024Adapter.download()` imports `thrember` at line 54 and never uses it | dead import |
| `Ember2024Adapter._flatten_jsonl_files()` copies files rather than moving → permanent duplication | `ember2024_adapter.py:95-118` |
| `Ember2024Adapter._ensure_vectorized()` only vectorizes when `X_train.dat` is absent; for `pe` it will silently produce nothing | `ember2024_adapter.py:115-136` |
| `DatasetManager.prepare_for_training()` splits with `train_test_split(stratify=...)` — **random** split on chronologically-ordered data; also never called by any code | `manager.py:35-55` |
| `datasets/pipeline/balancer.py` **cannot be imported** (`imblearn` missing, not declared) | confirmed by import smoke test |
| `datasets/pipeline/{validator,preprocessor,deduplicator,health_report}.py` — no call sites | `grep` |

---

## 4. Cross-Cutting Data Risks

| Risk | Status | Detail |
| --- | --- | --- |
| Duplicate samples across train/test | **Not controlled** | No SHA-256 de-dup anywhere in the training path, despite `datasets/pipeline/deduplicator.py` existing |
| Label inconsistency between datasets | **Not analysed** | EMBER2024 uses `label` 0/1; adapters accept `label` or `class`; no schema validation |
| Collection bias | **Not documented** | EMBER2024 weekly windows span 2023-09 → 2024-12; older malware families under-represented |
| Feature schema mismatch across sources | **Confirmed** | Three incompatible schemas (231 / 2568 / analyzer-native) — see `ML_AUDIT.md` §7 |
| Combining datasets directly | **Unsafe** | Do not concatenate. Different feature spaces, label definitions, and collection periods |
| Redistribution | **Restrictive** | Most candidate datasets (Drebin, CICMalDroid, BIG2015, SOREL) require registration; EMBER2024's card must be read before publishing derived artifacts |
| Storage | **13.42 GB for 2 usable datasets** | ~9 GB recoverable from duplication |

---

## 5. Recommended Multi-Dataset Strategy

### Principle

Do not build a "combine everything" pipeline. Build **one adapter per dataset → one validated feature schema → one model per (schema × file-type family)**, with a per-dataset evaluation report.

### Phase D1 — Recover and protect what exists (effort: small)

1. Delete the duplicated JSONL (`apk/flat`, `pdf/flat`, `pdf/flat/{train,test}`) and the extracted ZIPs, keeping one canonical copy; regenerate `X_*.dat` on demand.
2. Record SHA-256 + row count + label histogram for every retained file into a `datasets/MANIFEST.json`.
3. Remove `datasets/ember2024/ember2024/` and the stale `_hfcache` blob.
4. Stop git-ignoring the manifest (and start using git at all).

### Phase D2 — Recover PE training data (effort: medium, network)

1. Re-download EMBER2024 **PE** (`Win32`, `Win64`, `Dot_Net` zips) from HF via the existing `Ember2024Adapter.download()`.
2. Verify the flattened schema matches `models/xgboost_v1.0.json → feature_names` **exactly** before any retraining.
3. Keep chronological `*_train.jsonl` / `*_test.jsonl` splits; never re-split randomly across time.

### Phase D3 — Add one non-EMBER dataset for cross-dataset validation (effort: medium)

Priority order for this project:

1. **BODMAS** — PE, well documented, moderate size, gives an honest "does the model generalize off-EMBER" number.
2. **A labeled PowerShell corpus** (das-lab) — closes the biggest analyzer gap.
3. **Drebin or CICMalDroid** — only if access is granted; otherwise document the restriction.

For each: run the adapter's `validate()`, persist a `DatasetHealthReport`, and surface the **real** status in the API (fixing H2).

### Phase D4 — Deduplication & leakage control (effort: small)

1. Compute SHA-256 per sample where raw files exist; for feature-only rows, hash the feature vector.
2. Enforce: no hash present in both train and test.
3. Wire `datasets/pipeline/deduplicator.py` into the training path (it already exists).
4. Install `imbalanced-learn` **or** delete `datasets/pipeline/balancer.py` — one or the other, currently it is a broken import.

### Phase D5 — Honest multi-dataset reporting (effort: medium)

- One evaluation table **per dataset**, never a single pooled number.
- Cross-dataset testing: train on EMBER2024-PE, evaluate on BODMAS-PE (same schema only).
- Publish `DATASET_STRATEGY` results as a machine-readable `reports/benchmark/*.json` produced by a script that also records the data hashes.

---

## 6. What Must NOT Be Done

- Do not train on APK/PDF data and label the result "PE" or "universal" without stating the composition.
- Do not report a metric for a dataset that is not present on disk.
- Do not combine EMBER2024 with Drebin/BODMAS feature rows — the schemas are incompatible.
- Do not download live malware samples as part of any automated step in this repository.
- Do not mark a dataset `healthy` in the API without running its `validate()`.

---

## 7. Dataset Findings Summary

| ID | Severity | Finding | Evidence |
| --- | --- | --- | --- |
| **DS-1** | CRITICAL | No PE training data on disk; training script points at `E:/EMBER2024` | `train_universal.py:38`, `datasets/ember2024/pe/` empty |
| **DS-2** | HIGH | 8 of 10 registered datasets contain zero samples | executed `metadata()` → `file_count=0` for bodmas/drebin/powershell/contagio_pdf |
| **DS-3** | HIGH | API hardcodes `healthy=True` for all datasets | `api/routes/datasets.py:26,47` |
| **DS-4** | HIGH | No script or Office datasets exist at all | §2.4, §2.5 |
| **DS-5** | MEDIUM | ~9 GB of byte-identical dataset duplication | SHA-256 equality check on `apk/raw` vs `apk/flat` |
| **DS-6** | MEDIUM | No SHA-256 de-duplication between train and test | `train_universal.py` has no hash step; `deduplicator.py` unused |
| **DS-7** | MEDIUM | Adapter-declared schema (2568 `f{i}`) contradicts model schema (231 names) | `ember2024_adapter.py:245` vs `models/*.json` |
| **DS-8** | MEDIUM | `imblearn` import fails; module undeclared in `pyproject.toml` | import smoke test |
| **DS-9** | MEDIUM | `prepare_for_training()` performs a random split on chronological data and is never called | `manager.py:35` |
| **DS-10** | LOW | Abandoned HF cache blob and empty nested dataset directories | `datasets/ember2024/_hfcache/…incomplete`, `datasets/ember2024/ember2024/` |
