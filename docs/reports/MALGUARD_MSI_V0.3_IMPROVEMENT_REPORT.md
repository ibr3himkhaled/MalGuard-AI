# MalGuard MSI Candidate v0.3.0 Improvement Report

**Report-only candidate investigation.**  `msi_candidate v0.2.0` remains the active,
report-only model.  **No v0.3.0 model is registered, activated, or deployed.**
This report documents the v0.3.0 exploration and the evidence-based decision to
retain v0.2.0.

---

## 1. Executive summary and decision

| Question | Answer |
|---|---|
| Is v0.3.0 registered? | No. |
| Is v0.3.0 active? | No. |
| Is v0.3.0 report-only? | N/A — no candidate was built. |
| Active model | `msi_candidate v0.2.0`, report-only |
| Decision | **Retain v0.2.0.** v0.3.0 exploration did not produce a defensible improvement that survives the label-standard, frozen-test, and group-aware evaluation rules. |

### Why v0.3.0 is not adopted

The v0.3.0 exploration (schema v2, derived features, model comparison, optional local benign data) produced three robust findings:

1. **`msi_stream_count` dominates v0.2.0.** It carries ~37% of XGBoost gain share and a 0.4485 ROC-AUC permutation drop. The model is effectively a stream-count threshold model.
2. **Schema v2 derived features do not independently improve performance.** On the verified primary development data only, v2 XGBoost (ROC-AUC 0.8002) is *worse* than v1 XGBoost (ROC-AUC 0.8474). The seven derived features add no independent signal beyond `msi_stream_count`.
3. **The only v0.3.0 improvement comes from adding local benign data outside the verified 266-sample corpus.** XGBoost on v2 + 211 local Authenticode-valid installed MSI reaches CV ROC-AUC 0.9124 / MCC 0.6877, but those 211 samples are not part of the verified dataset, are all Microsoft-signed system installers from the local host, and introduce a new source-confounding axis. Adding them would lower label-confidence standards relative to the verified 266.

Because v0.2.0 already has measured frozen-test performance (test MCC 0.4874, ROC-AUC 0.7690, recall 0.6316, FPR 0.1111) and v0.3.0 could only ever be evaluated on development data (the frozen test is frozen), there is no defensible basis to replace v0.2.0.

---

## 2. Dataset reconciliation: all 266 verified samples

**Source:** `experiments/msi_candidate/v0.3.0/datasets/reconciliation_266.jsonl` and `reconciliation_summary.json`.

### 2.1 Aggregate counts

| Category | Count |
|---|---|
| Total verified records | 266 |
| Benign | 131 |
| Malicious | 135 |
| High confidence | 214 |
| Medium confidence | 52 |
| Sources | WinGet 131 / MalwareBazaar 130 / MTA.net 5 |

### 2.2 v0.2.0 eligibility

| Eligibility | Benign | Malicious | Total |
|---|---|---|---|
| Primary (<=50 MiB, structurally confirmed) | 60 | 127 | 187 |
| Out of envelope (>50 MiB) | 35 | 7 | 42 |
| Unrepresentable (streaming-only, CFB directory beyond window) | 36 | 1 | 37 |
| **Excluded total** | **71** | **8** | **79** |

### 2.3 Reverification results (all 266 re-checked)

| Check | Result |
|---|---|
| SHA-256 match | 266/266 ✅ |
| File size match | 266/266 ✅ |
| Primary structures confirmed | 187/187 ✅ |
| Feature vectors finite | 266/266 ✅ |
| Unrepresentable streaming confirmed | 37/37 ✅ |
| Hash failures | 0 |
| Size failures | 0 |
| Primary structure failures | 0 |
| Feature failures | 0 |
| Streaming failures | 0 |

Two dataset files (`CoolDesk_1.2.7_x64_en-US.msi`, `Besana.x64.msi`) were lost from the acquisition directory and re-downloaded into `experiments/msi_candidate/v0.3.0/datasets/restored/`; both re-verified byte-for-byte against the recorded SHA-256 before use.

### 2.4 Future eligibility

| Status | Count | Meaning |
|---|---|---|
| Eligible now | 187 | Primary samples; usable for v0.3.0 development subject to the frozen-test rule. |
| Conditional (cap or streaming extractor) | 42 | Structurally valid but >50 MiB; production upload cap refuses them; current 97-feature contract cannot decode their tables. |
| Not eligible | 37 | No usable feature vector beyond `msi_window_truncated=1`. Do not train on. |
| Blocked | 0 (after restore) | One record (`CoolDesk`, Authenticode UnknownError) was blocked because its local file was a 0-byte placeholder; restored from the original URL and re-verified. |

### 2.5 Duplicate feature-vector audit

| Metric | Value |
|---|---|
| Duplicate vector groups | 28 |
| Samples in duplicate groups | 154 |
| Cross-label duplicate groups | 4 |
| Cross-label duplicate samples | 57 |

Four cross-label duplicate groups were found (benign and malicious sharing an identical 97-feature vector). These are genuine vector collisions — e.g. `msi_stream_per_file_row` analysis shows benign PeaZip and malicious Stealc/DarkGate sharing a vector with `msi_stream_count` equal and all table features zero. This is direct evidence that the 97-feature contract cannot distinguish some benign from malicious packages, reinforcing that `msi_stream_count` and file-table counts are the only operative signals.

---

## 3. Source-label bias analysis

### 3.1 Source/label distribution (perfect confounding)

| Source | Benign | Malicious | Total |
|---|---|---|---|
| WinGet | 131 | 0 | 131 |
| MalwareBazaar | 0 | 130 | 130 |
| MTA.net | 0 | 5 | 5 |

Source and label are perfectly confounded in the primary dataset: **every benign sample is from WinGet; every malicious sample is from MalwareBazaar or MTA.net.** No model can distinguish "benign source" from "malware semantics" on this data.

### 3.2 Publisher/family diversity

- **Benign:** 60 WinGet packages across 28 publisher/package groups (e.g. `publisher:cool-products`, `publisher:7zip`).
- **Malicious:** 127 primary malicious samples across 39 family groups (Stealc, DarkGate, Matanbuchus, Redline, etc.), plus 41 total families across the full 266.

Benign diversity (28 publisher groups) < malicious diversity (39 family groups), but both are limited. The benign side is a single source (WinGet) with a narrow publisher set.

### 3.3 Indirect source inference from features

A source probe was run: WinGet benign (development, 51 samples) vs local Authenticode-valid installed MSI (211 samples) as a binary source-classification task using the 97-feature contract:

| Classifier | CV ROC-AUC (source = benign origin) |
|---|---|
| Logistic Regression C=1.0 | 0.454 |
| XGBoost shallow | 0.350 |

AUC below 0.5 means the features do *not* separate WinGet benign from local benign — they come from similar structural distributions. This is **good news for adding local benign** (they are not a separable outlier cluster) but confirms the 97 features encode package structure, not malware semantics.

### 3.4 `msi_stream_count` as a source proxy

On primary development data:

| Statistic | Benign (WinGet) | Malicious (MalwareBazaar/MTA) |
|---|---|---|
| Mean stream count | 40.73 | 31.24 |
| Median stream count | 42 | 24 |
| Min / Max | 3 / 70 | 9 / 91 |
| Unique values | 19 | 22 |
| Univariate AUC (higher = benign) | \multicolumn{2}{c}{0.7637} |
| Correlation with file size | \multicolumn{2}{c}{0.048} |

`msi_stream_count` is strongly predictive (AUC 0.764, higher = benign) but **uncorrelated with file size** (0.048), so it is not merely a file-size proxy. However, because all benign are WinGet and all malicious are MalwareBazaar/MTA, the stream-count signal is fully confounded with source: WinGet installers genuinely have more streams (more tables, components), while malware droppers have fewer. The feature cannot be interpreted as malware semantics.

### 3.5 Search for cross-source benign/malicious MSIs on the local host

A read-only inventory of 316 MSI files under `C:\Windows\Installer`, `C:\ProgramData\Package Cache`, `C:\Program Files`, and `C:\Program Files (x86)` found:

- 304 structurally confirmed, in-window (<=50 MiB) packages
- 211 unique SHA-256 with Authenticode = **Valid** (signers: Microsoft Corporation ×142, .NET ×48, Python Software Foundation ×9, AMD ×3, etc.)
- 0 overlap with the 266-sample corpus (dedup by SHA-256)
- 0 overlap with the 2 restored exact-byte replacements
- 12 skipped as >50 MiB

**No malicious MSIs were found** on the local host — only benign system installers. These 211 Authenticode-valid packages were used as *candidate* supplementary benign data in the v0.3.0 model comparison (see section 5), but they are outside the verified 266 and were not promoted to the primary label set.

---

## 4. Feature dominance audit (v1 schema, 97 features, development data only)

**Source:** `experiments/msi_candidate/v0.3.0/audit/v1_feature_audit.json`

The frozen 28-sample test partition was excluded from all audit computations.

### 4.1 Constant and duplicate features

| Metric | Value |
|---|---|
| Total features | 97 |
| Constant (single unique value) | 82 |
| Binary (two unique values) | 7 |
| Non-constant | 17 |
| Exact duplicate column groups | 5 |
| Highly correlated pairs (|r| >= 0.95) | 12 |

The largest duplicate group contains **52 features that are all constant-zero** on development data (every `msi_has_*_table`, every row count, every decoded flag). Only ~15 features carry any variation, and the top 3 (`msi_stream_count`, `msi_file_declared_size_total_log1p`, `msi_file_rows_read`) carry ~83% of XGBoost gain.

### 4.2 Feature importance (from frozen v0.2.0 artifact)

| Feature | Gain share | Permutation ROC-AUC drop |
|---|---|---|
| `msi_stream_count` | 0.3674 | 0.4485 ± 0.0868 |
| `msi_file_declared_size_total_log1p` | 0.2901 | — |
| `msi_file_rows_read` | 0.1706 | — |
| `msi_component_references_resolved` | 0.0983 | 0.0029 ± 0.0035 |
| `msi_file_rows_decoded` | 0.0737 | 0.0029 ± 0.0035 |
| All other 92 features | ~0.0000 | 0.0000 |

### 4.3 Univariate AUC on development data (top features)

| Feature | AUC | Direction | Benign mean | Malicious mean |
|---|---|---|---|---|
| `msi_file_declared_size_total_log1p` | 0.7687 | higher_benign | 13.07 | 6.95 |
| `msi_stream_count` | 0.7637 | higher_benign | 40.73 | 31.24 |
| `msi_component_rows_read` | 0.7130 | higher_benign | 35.37 | 2.09 |
| `msi_file_rows_read` | 0.7128 | higher_benign | 34.39 | 1.92 |
| `msi_file_extension_count` | 0.6863 | higher_benign | 3.29 | 1.14 |
| `msi_file_table_decoded` | 0.6520 | higher_benign | 0.80 | 0.50 |

Benign installers declare more files, larger files, more components, and more streams. Malware droppers are structurally minimal. These are *installer-complexity* features, not malware features — and they are perfectly confounded with source.

### 4.4 `msi_stream_count` source-correlation check

`msi_stream_count` vs file size correlation is 0.048 (essentially zero). The stream-count signal is independent of file size but fully dependent on source: benign WinGet installers have more streams than malicious MalwareBazaar/MTA droppers. There is no way to disentangle "more streams = benign installer" from "more streams = WinGet source" on this dataset.

---

## 5. v0.3.0 model comparison (development data only)

**Source:** `experiments/msi_candidate/v0.3.0/training/v0_3_0_comparison.json`, `v0_3_0_threshold_selection.json`

### 5.1 Schema v2 (new feature contract)

Schema v2 (`MSI_SCHEMA_V2`, version `2.0.0`) was added to `malguard/ml/msi_document_schema.py` alongside the unchanged schema v1. It appends 7 defensible derived features to all 97 v1 features (104 total). Each derived feature is computed **only** from existing v1 extracted values (no new file, stream, cabinet, or payload reads), with guarded denominators so every value is finite:

| Derived feature | Definition | Univariate AUC (dev) |
|---|---|---|
| `msi_stream_per_file_row` | stream_count / max(file_rows, 1) | 0.6189 |
| `msi_avg_declared_file_size_log1p` | file_declared_size_total / max(file_rows, 1) | 0.6151 |
| `msi_component_per_file_row` | component_rows / max(file_rows, 1) | 0.6658 |
| `msi_custom_action_per_file_row` | custom_action_rows / max(file_rows, 1) | 0.5000 |
| `msi_decoded_structure_breadth` | count of decoded structural families (0–11) | 0.6451 |
| `msi_stream_residual_vs_files` | stream_count − file_rows | 0.5880 |
| `msi_file_residual_vs_streams` | file_rows − stream_count | 0.5880 |

`msi_component_per_file_row` (higher = malicious) is the only derived feature with a direction *opposite* to `msi_stream_count` (higher = benign), offering a small amount of independent signal. All are correlated with `msi_stream_count` (|r| 0.19–0.57), so none are orthogonal.

The v2 extractor (`extract_msi_ml_features_v2`) was added to `malguard/ml/msi_document_features.py`; v1 (`extract_msi_ml_features`) is unchanged. v0.2.0 continues to bind to schema v1.

### 5.2 Models compared

Three model classes on development data only (train + validation = 159 samples; frozen 28-sample test excluded):

| Model | Configuration |
|---|---|
| Regularized Logistic Regression | `Pipeline(StandardScaler, LogisticRegression(C, class_weight=balanced))`, C ∈ {0.1, 1.0, 10.0} |
| Regularized XGBoost | `XGBClassifier(max_depth=2, n_estimators=300, reg_lambda=5.0, reg_alpha=0.5, gamma=1.0, ...)` |
| Simple baseline | `msi_stream_count <= t` threshold (benign has more streams) |

All CV used `StratifiedGroupKFold(5, 3 repeats)` grouped by manifest group / family to prevent group leakage. The frozen test partition was never used for fitting, feature selection, or threshold selection.

### 5.3 Results (grouped CV, development data only)

| Config | Feature set | Local benign | ROC-AUC | MCC | Recall | FPR |
|---|---|---|---|---|---|---|
| Baseline (stream count) | stream only | No | 0.7637 | 0.6194 | 0.7222 | 0.0588 |
| Logistic C=0.1 | v1 (97) | No | 0.7284 | 0.2019 | 0.6675 | 0.4442 |
| Logistic C=1.0 | v1 (97) | No | 0.6966 | 0.1841 | 0.7641 | 0.5685 |
| Logistic C=10.0 | v1 (97) | No | 0.6181 | 0.2092 | 0.8013 | 0.5818 |
| **XGBoost (v0.2.0 replication)** | **v1 (97)** | **No** | **0.8474** | **0.6206** | **0.8968** | **0.3055** |
| XGBoost no `stream_count` | v1 (97) | No | 0.5207 | 0.1985 | 0.8729 | 0.7127 |
| XGBoost | v2 (104) | No | 0.8002 | 0.4322 | 0.9066 | 0.5000 |
| XGBoost no `stream_count` | v2 (104) | No | 0.7584 | 0.2377 | 0.8639 | 0.6448 |
| Logistic C=0.1 | v2 (104) | Yes (211) | 0.6512 | 0.2567 | 0.7051 | 0.4474 |
| Logistic C=1.0 | v2 (104) | Yes (211) | 0.6239 | 0.2641 | 0.7229 | 0.4675 |
| Logistic C=10.0 | v2 (104) | Yes (211) | 0.6150 | 0.2427 | 0.7231 | 0.4857 |
| **XGBoost** | **v2 (104)** | **Yes (211)** | **0.9124** | **0.6877** | **0.8117** | **0.1156** |

### 5.4 Key findings from the comparison

1. **Stream count ablation is diagnostic.** Removing `msi_stream_count` collapses v1 XGBoost from ROC-AUC 0.8474 → 0.5207 (near-random). The v2 derived features partially compensate (0.5207 → 0.7584) but do not restore performance. This confirms `msi_stream_count` is the operative signal.

2. **Schema v2 derived features alone do not help.** v2 XGBoost on primary-only data (0.8002) is *worse* than v1 XGBoost (0.8474). Adding derived features without additional data degrades performance.

3. **The only improvement comes from local benign data.** XGBoost on v2 + 211 local benign reaches 0.9124 ROC-AUC / 0.6877 MCC, but:
   - The 211 local benign are **outside the verified 266** (not part of the curated dataset).
   - All 211 are **Microsoft-signed system installers** from the local host — a single new source.
   - This adds source diversity to the benign class but does not add malware diversity (malicious remains only MalwareBazaar/MTA).
   - Label confidence for local benign rests on Authenticode + structural confirmation, not the curated manifest/validation pipeline used for the 266.

4. **Threshold selection (validation only, 28 validation samples):** For the best config (XGBoost v2 + local benign), threshold = 0.8700 selected on validation, yielding val MCC 0.6407, FPR 0.0000 (cap met), recall 0.6842. This threshold was **not** evaluated on the frozen test (frozen test rule).

---

## 6. Decision: retain v0.2.0

### Criteria evaluation

| Criterion | v0.3.0 status | Verdict |
|---|---|---|
| Data verification (266 reconciled) | ✅ Complete | Pass |
| Group-aware evaluation (StratifiedGroupKFold) | ✅ Complete | Pass |
| Feature justification (schema v2 derived features) | ⚠️ Defined but no independent lift | Partial |
| Reproducible comparisons (LR vs XGB vs baseline) | ✅ Complete | Pass |
| Leakage checks (frozen test excluded) | ✅ Complete | Pass |
| Defensible improvement | ❌ Depends on unverified local benign | Fail |

### Reasoning

v0.3.0 fails the "defensible improvement" criterion:

1. **No feature- or model-driven improvement.** The v2 schema and derived features add no independent signal; v2 primary-only XGBoost (0.8002 ROC-AUC) underperforms v1 (0.8474). The model classes (LR vs XGB) were compared fairly and XGBoost won both before and after schema v2 — but the win comes from `msi_stream_count`, not from schema v2.

2. **The only improvement requires data outside the verified set.** The 0.9124 ROC-AUC config requires adding 211 local benign samples that are not part of the verified 266. This would lower label-confidence standards relative to the curated dataset. All local benign are Microsoft-signed (one source), so the improvement partly reflects "Microsoft-signed = benign" source memorization rather than malware detection.

3. **No frozen-test validation is possible.** v0.2.0 has measured frozen-test performance (MCC 0.4874, ROC-AUC 0.7690). v0.3.0 can only be assessed on development CV, and the frozen test cannot be used to confirm any improvement. Deploying v0.3.0 would mean deploying a model with unverified frozen-test performance.

4. **Source-label confounding remains.** Even with local benign, malicious samples remain exclusively MalwareBazaar/MTA. The model cannot learn malware semantics distinct from source.

**Decision:** `msi_candidate v0.2.0` remains the active report-only model. No v0.3.0 model is registered, activated, or deployed. v0.2.0 is preserved unchanged (artifact SHA-256 `6294a7b2...`, sidecar SHA-256 `a4823a54...`, threshold `0.752955973148346`).

---

## 7. Limitations

1. **Frozen test is small (28 samples: 9 benign / 19 malicious).** Wide confidence intervals; no calibration was fitted for v0.2.0.
2. **Source-label confounding is perfect.** All benign = WinGet; all malicious = MalwareBazaar/MTA. No feature can be interpreted as malware semantics independent of source.
3. **`msi_stream_count` dominance.** The model is effectively a stream-count threshold model (37% of gain share; 0.4485 permutation AUC drop). Stream count reflects installer complexity, not malware behavior.
4. **80 of 97 features are constant dead weight.** The schema carries 80 features that never vary on the primary data.
5. **79 excluded samples cannot be used.** 42 are >50 MiB (production cap refuses them; tables undecoded); 37 are streaming-only (CFB directory beyond the window; only `msi_window_truncated=1` observable).
6. **No cross-source malicious MSIs found locally.** The local host inventory found only benign system installers; no malicious MSI was available to balance the malicious side.
7. **v0.3.0 improvement is development-CV only.** No frozen-test confirmation is possible under the frozen-test rule.

---

## 8. Files and evidence

| Path | Description |
|---|---|
| `experiments/msi_candidate/v0.3.0/datasets/reconciliation_266.jsonl` | 266-record sample-level reconciliation |
| `experiments/msi_candidate/v0.3.0/datasets/reconciliation_summary.json` | Reconciliation aggregate counts |
| `experiments/msi_candidate/v0.3.0/datasets/reconciliation_run.log` | Reconciliation run log |
| `experiments/msi_candidate/v0.3.0/datasets/local_benign_inventory.jsonl` | 304 locally installed MSI inventory |
| `experiments/msi_candidate/v0.3.0/datasets/local_benign_authenticode.jsonl` | Authenticode results for 304 local MSI |
| `experiments/msi_candidate/v0.3.0/datasets/local_benign_summary.json` | Local benign inventory summary |
| `experiments/msi_candidate/v0.3.0/datasets/restored/` | Re-downloaded exact-byte replacements (CoolDesk, Besana) |
| `experiments/msi_candidate/v0.3.0/audit/v1_feature_audit.json` | v1 feature dominance audit |
| `experiments/msi_candidate/v0.3.0/audit/v1_source_probe.json` | WinGet vs local benign source probe |
| `experiments/msi_candidate/v0.3.0/audit/v1_cv.json` | v1 CV comparison results |
| `experiments/msi_candidate/v0.3.0/training/v0_3_0_comparison.json` | v0.3.0 model comparison (all configs) |
| `experiments/msi_candidate/v0.3.0/training/v0_3_0_threshold_selection.json` | Validation-only threshold selection |
| `experiments/msi_candidate/v0.3.0/scripts/reconcile_266.py` | Reconciliation script |
| `experiments/msi_candidate/v0.3.0/scripts/audit_v1.py` | v1 audit script |
| `experiments/msi_candidate/v0.3.0/scripts/probe_derived_features.py` | Derived feature probe |
| `experiments/msi_candidate/v0.3.0/scripts/train_v0_3_0.py` | v0.3.0 training/comparison script |
| `experiments/msi_candidate/v0.3.0/scripts/inventory_local_benign.py` | Local benign inventory script |
| `experiments/msi_candidate/v0.3.0/scripts/collect_local_benign_authenticode.ps1` | Authenticode collection script |
| `malguard/ml/msi_document_schema.py` | Schema v1 (unchanged) + schema v2 (added) |
| `malguard/ml/msi_document_features.py` | Extractor v1 (unchanged) + extractor v2 (added) |
| `tests/unit/test_ml/test_msi_candidate.py` | Updated schema test (2 MSI schemas) + v2 extractor tests |

---

## 9. Test results

MSI unit + integration suites: **560 passed, 0 failed, 0 skipped, 0 xfailed** (MSI-specific).

The `test_msi_schema_registered_in_engine` test was updated to expect 2 MSI schemas (v1.0.0 preserved for v0.2.0, v2.0.0 added for v0.3.0 exploration) as part of the schema versioning work; it now passes. Seven new v2 extractor/schema tests were added and pass.

**No sample was installed, executed, unpacked, uploaded, or launched.** All MSI inspection used the bounded static analyzer (`inspect_msi_file`, 50 MiB window, directory names only, no stream bodies, no CustomAction execution). `msiexec` was never invoked.

---

## 10. Recommendation

1. **Retain `msi_candidate v0.2.0`** as the active report-only model. No change to deployment, threshold, or sidecar.
2. **Do not build or register v0.3.0.** The exploration did not yield a defensible improvement under the project's rules.
3. **Preserve all v0.3.0 evidence** under `experiments/msi_candidate/v0.3.0/` for future reference (schema v2, derived features, local benign inventory, comparison results).
4. **Future work** (outside v0.3.0 scope): obtain cross-source malicious MSIs to break source-label confounding; consider a streaming table decoder for the 42 out-of-envelope samples; revisit if a verified multi-source malicious MSI corpus becomes available.
