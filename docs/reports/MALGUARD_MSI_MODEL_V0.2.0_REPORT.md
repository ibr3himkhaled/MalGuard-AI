# MalGuard - MSI Model v0.2.0: Real-World Dataset, Training, Activation, and Serving Evidence

**Date:** 2026-11-19
**Status:** `msi_candidate v0.2.0` registered and active in **Report-Only** mode; enforcement remains disabled.
**Predecessor:** `msi_candidate v0.1.0` is inactive but preserved for rollback.
**Scope:** verified real-world MSI packages only. Synthetic fixtures were used only for integration checks and were not used for fitting, validation, threshold selection, test evaluation, or any reported detection metric.

---

## 1. Executive summary

`msi_candidate v0.2.0` replaces the synthetic-fixture v0.1.0 candidate with a model trained on 187 verified real-world MSI packages inside the production serving envelope (60 benign, 127 malicious). The 97-feature MSI contract remains unchanged at schema `dd4ecd27286f45a3`.

The model was selected by grouped cross-validation on the training partition, thresholded only on validation predictions, and evaluated once on an untouched, group-disjoint held-out test partition. It was then registered through the real `ModelRegistry`, deployed as the only active MSI candidate, and exercised through the real executor/API path. Every held-out sample returned `report_only=true`, `prediction=0`, and a `shadow_prediction` identical to the frozen test decision; the risk engine stated that the model score was not enforced.

The measured test result is **not production validation**. The test support is 28 samples (9 benign / 19 malicious), confidence intervals are wide, and benign and malicious sources are perfectly correlated with the label. The model also did not outperform a simple logistic baseline on held-out MCC. These limits are stated in Sections 6 and 10 rather than hidden.

The final full-project regression reports **83 failed, 5136 passed, 100 skipped, 1 xfailed**. All 83 failures are accounted for: 77 match the pre-existing Office-mission baseline and 6 are unrelated APK working-tree failures (apktool crash and missing APK deployment). There are **0 new or unclassified failures**. The MSI-focused suite passes **639/639**.

| Item | Value |
|---|---|
| Active model | `msi_candidate v0.2.0` |
| Active MSI candidates in registry | exactly 1 |
| Mode | Report-Only (`report_only=true`) |
| Feature contract | 97 features, schema `dd4ecd27286f45a3` |
| Primary dataset | 187 (60 benign / 127 malicious) |
| Full verified dataset | 266 (131 benign / 135 malicious) |
| Split | group-aware 70/15/15; 131 / 28 / 28 |
| Validation-selected threshold | `0.752955973148346` |
| Held-out test MCC | `0.4874` |
| Held-out test ROC-AUC | `0.7690` |
| Held-out test confusion matrix | `[[8, 1], [7, 12]]` |
| Deployed artifact SHA-256 | `6294a7b2b6016b9802ebaa726c88d67b12593af75d2792a7c3e1b49c0eeaf6bb` |
| v0.1.0 artifact SHA-256 (preserved) | `e64dd2c7c0a15123ef9dcda7e2b6e8193b7d9976a47a1eda59f142367fdac7b4` |
| Activation time | `2026-11-19T12:50:47Z` |

---

## 2. Safety and scope

The following constraints were enforced throughout:

- No MSI sample was installed, executed, unpacked, uploaded to a scanning service, or launched with `msiexec`.
- No CustomAction payload was executed.
- No stream body, cabinet payload, or embedded executable was extracted or run.
- All analyzes are static and bounded by the production MSI inspection window (50 MiB upload cap).
- The MSI analyzer and the 97-feature extractor were not modified for this mission.
- No hashes, filenames, URLs, dataset source names, MalwareBazaar tags, family labels, WinGet IDs, labels, or provenance-only metadata are model features. Those fields are used only for acquisition, grouping, split audit, and reporting.
- Report-Only remains enabled regardless of measured metrics. No enforcement gate was enabled.

---

## 3. Dataset

### 3.1 Canonical sources and verified counts

The canonical manifests are:

| Manifest | Path | Records | SHA-256 of manifest |
|---|---|---|---|
| Benign | `experiments/msi_candidate/real_world_dataset/benign_manifest.jsonl` | 131 | `e6e0578a968e200e1c708b945ad7d2043a60cf84ed414505272723c8710060e4` |
| Malicious | `experiments/msi_candidate/real_world_dataset/combined_malicious_manifest.jsonl` | 135 | `b6877c3d52ccd48a97405da930437f813bac728ea1a08feaef3af1049e353e86` |

| Verified total | Count |
|---|---|
| Benign | 131 |
| Malicious | 135 |
| Total | 266 |
| Unique SHA-256 | 266 |
| Duplicate SHA-256 records in canonical set | 0 |
| Total verified bytes | 14,507,655,431 |
| Benign bytes | 13,528,963,831 |
| Malicious bytes | 978,691,600 |
| Benign packages | 57 |
| Benign publisher identities (normalized CN) | 26 (29 raw publisher strings) |
| Malicious families | 41 |
| Malicious families with more than one sample | 32 |

Source distribution:

| Label | Source | Count |
|---|---|---|
| Benign | WinGet | 131 |
| Malicious | MalwareBazaar | 130 |
| Malicious | malware-traffic-analysis.net (external-only) | 5 |

Five external malicious records are the unique contribution of eight external records: three Matanbuchus hashes were byte-identical to MalwareBazaar samples and are counted once.

### 3.2 Acquisition and deduplication

- 57 MalwareBazaar signature queries were issued: 51 returned `ok` and 6 returned `no_results`.
- Raw query output contained 31,759 rows and 709 unique MSI records across 41 signatures.
- 677 records were new relative to the earlier 103-record pool.
- 100 samples across 36 signatures were selected for download (550,956,392 bytes); all 100 downloaded, matched their expected SHA-256, and were structurally confirmed.
- 97 of the selected samples were new unique contributions; 3 selected Matanbuchus hashes were byte-identical external samples already represented, so they were not counted twice.
- Raw malicious acquisition totaled 138 records / 979,379,728 bytes. Three duplicate records (688,128 bytes) were removed, leaving 135 unique malicious records.
- Zero cross-label SHA-256 overlap was found.
- The canonical dataset manifest digest is `736a9f31c14f292eecec74f0d04ace41570019818a52c3ba52702376d29272f1`.

### 3.3 Structural verification and the production envelope

Every record was re-verified; 266 records have a unique SHA-256 and were structurally confirmed. The production `inspect_msi_file` path reads and confirms files up to its 50 MiB upload window.

| Category | Count | Meaning |
|---|---|---|
| Production-confirmed, fully read | 187 | Used for training, validation, test, and primary metrics |
| Production-confirmed, window truncated (>50 MiB) | 42 | Structurally confirmed but outside the production upload cap; excluded from fitting and primary metrics |
| Streaming-only structurally confirmed | 37 | Directory outside the production inspection window; all-zero 97-feature vectors; excluded from fitting and primary metrics |
| Total verified | 266 | |

Breakdown of the 79 excluded samples:

| Exclusion | Benign | Malicious | Total |
|---|---|---|---|
| `out_of_envelope` (>50 MiB, production-confirmed truncated) | 35 | 7 | 42 |
| `unrepresentable` (streaming-only; all-zero vector) | 36 | 1 (CobaltStrike) | 37 |
| Total excluded | 71 | 8 | 79 |

The 37 streaming-only samples return an all-zero vector except `msi_window_truncated=1`. They cannot be represented by the serving extractor and were not admitted into model fitting. The 42 larger samples were measured separately as a stress set only (Section 6.7); they are not part of primary metrics.

The dataset builder verified `features_primary.npz`:

- shape `(187, 97)`;
- all values finite;
- zero all-zero rows;
- feature names exactly `MSI_FEATURE_NAMES`;
- schema id `dd4ecd27286f45a3`;
- 187 samples = 60 benign / 127 malicious.

The streaming verifier regression tests passed 4/4.

### 3.4 Label policy and Authenticode

| Policy | Value |
|---|---|
| Benign label | WinGet package identity plus SHA-256 match plus confirmed MSI structure |
| Malicious label | MalwareBazaar signature-matched family, or documented public malware source |
| Promotions | None; uncertain/low/medium records were not promoted |
| Malicious confidence | 135 high |
| Benign confidence | 79 high / 52 medium |

Authenticode status was recorded as evidence but is **not** a feature:

| Auth status | Benign | Malicious |
|---|---|---|
| Valid | 79 | 19 |
| NotSigned | 49 | 100 |
| UnknownError | 3 | 12 |
| HashMismatch | 0 | 4 (all STRRAT) |

The four HashMismatch records remain malicious by signature attribution. Their certificate status is tampering evidence, not a label change.

### 3.5 Primary dataset distribution

| Primary attribute | Value |
|---|---|
| Total | 187 |
| Benign | 60 |
| Malicious | 127 |
| Benign packages | 29 |
| Benign publishers | 11 |
| Malicious families | 39 |
| Bytes | 1,284,627,816 |
| Benign bytes | 782,270,464 |
| Malicious bytes | 502,357,352 |
| Sources | WinGet 60, MalwareBazaar 122, external 5 |

Largest malicious families in the primary set include PavinLoader 11, Arechclient2 8, Matanbuchus 8, RemcosRAT 6, Amadey 5, CobaltStrike 4, SnappyClient 5, ValleyRAT 5, and BumbleBee 4. The full family list is in `datasets/dataset_summary.json` and the canonical manifests.

### 3.6 Baseline immutability

The earlier baseline records were re-checked before the new dataset was built:

- 30 malicious baseline records present with zero field changes.
- 33 benign baseline records present with zero field changes.

No baseline sample was relabeled, rewritten, or silently dropped.

---

## 4. Split

### 4.1 Method

The split is deterministic and group-aware:

- benign groups are publisher entities (`publisher_cn`) with package fallback;
- malicious groups are families;
- no SHA-256, package, publisher, or family crosses a partition;
- method: deterministic randomized greedy group assignment with local improvement;
- seed: `20261119`;
- target fractions: 70% / 15% / 15%.

### 4.2 Actual counts

| Split | Total | Benign | Malicious | Benign groups | Malicious families | Bytes |
|---|---|---|---|---|---|---|
| Train | 131 | 42 | 89 | 21 | 25 | 866,159,976 |
| Validation | 28 | 9 | 19 | 3 | 6 | 310,804,992 |
| Test | 28 | 9 | 19 | 4 | 8 | 107,662,848 |
| Total | 187 | 60 | 127 | 28 | 39 | 1,284,627,816 |

The fractions are 70.05% / 14.97% / 14.97%, which is the closest exact group-preserving allocation to the target.

The held-out test partition contains:

- benign groups: Amebis (4), Jan Joris de Dobbeleer (3), Browserpass (1), QuantumDrive (1);
- malicious families: DCRat (1), EternidadeStealer (1), Loda (4), MetaStealer (3), Nitol (1), Redline (1), RemcosRAT (6), TrickBot (2).

The validation partition contains:

- benign groups: Cimbali/pympress (4), Andekan (4), IDrive (1);
- malicious families: BitRAT (1), BumbleBee (4), RaccoonStealer (1), Stealc (4), ValleyRAT (5), njrat (4).

The full persisted split is `splits/split_manifest.jsonl`; the summary is `splits/split_summary.json`.

### 4.3 Overlap and vector-duplication audit

The split summary records empty overlap lists for every pair:

| Audit | train vs validation | train vs test | validation vs test |
|---|---|---|---|
| SHA-256 overlap | `[]` | `[]` | `[]` |
| Group overlap | `[]` | `[]` | `[]` |

The 97-feature contract is low-cardinality: **124 distinct feature vectors for 187 samples**.

- 2 of 28 test samples have a vector identical to a training sample (both MetaStealer `nvidia.msi` records).
- 4 of 28 validation samples have a vector identical to a training sample.
- Two cross-label vector collisions exist: Stealc/DarkGate vs a benign Peazip record; DarkGate vs a benign IDrive record.
- These collisions make some test errors irreducible. They are reported, not hidden.

---

## 5. Model

### 5.1 Feature contract

| Field | Value |
|---|---|
| Extractor | `malguard.ml.msi_document_features.extract_msi_ml_features` |
| Feature count | 97 |
| Schema id | `dd4ecd27286f45a3` |
| Schema version | `1.0.0` |
| Feature names digest | `fa59ae8f5bc4a500d63013dcacb8a60adc35587dd603e37b2988d9bac4078258` |
| All feature names | `msi_*` only |

The model sees only structural MSI measurements. It does not see the file name, hash, URL, source, family, tags, package id, publisher, label, or provenance.

### 5.2 Grouped cross-validation

Configuration selection was done only on the training partition with `StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=20261119)`. Groups never cross folds. The selection rule was fixed before test scoring: highest mean ROC-AUC, then highest mean MCC at 0.5, then lower `max_depth`.

Four XGBoost configurations were compared:

| Candidate | Mean ROC-AUC | Std ROC-AUC | Mean MCC@0.5 | Std MCC@0.5 |
|---|---|---|---|---|
| `xgb_stump` (depth 1) | 0.8024 | 0.1785 | 0.0000 | 0.0000 |
| `xgb_shallow` (depth 2) | 0.8466 | 0.1527 | 0.4487 | 0.4706 |
| `xgb_medium` (depth 3) | 0.8404 | 0.1425 | 0.4828 | 0.4342 |
| **`xgb_regularized` (depth 4)** | **0.8654** | **0.1499** | **0.6798** | **0.3789** |

Logistic baselines on the same grouped folds:

| Baseline | Mean ROC-AUC | Std ROC-AUC | Mean MCC@0.5 | Std MCC@0.5 |
|---|---|---|---|---|
| Logistic C=0.1, balanced | 0.7104 | 0.3511 | 0.2669 | 0.6519 |
| Logistic C=1.0, balanced | 0.7270 | 0.3535 | 0.3754 | 0.4849 |

`xgb_regularized` was selected. Its fold-level ROC-AUC values were 0.8824, 0.8542, 1.0000, 0.5903, and 1.0000; fold-level MCC values were 0.8575, 0.5417, 1.0000, 0.0000, and 1.0000. The wide spread is a warning that one group-disjoint fold was nearly uninformative.

### 5.3 Final configuration and fit

| Parameter | Value |
|---|---|
| Model | XGBoost `binary:logistic` |
| n_estimators requested | 300 |
| early_stopping_rounds | 40 (validation) |
| max_depth | 4 |
| learning_rate | 0.04 |
| min_child_weight | 8 |
| subsample | 0.80 |
| colsample_bytree | 0.70 |
| reg_lambda | 10.0 |
| reg_alpha | 1.0 |
| gamma | 1.0 |
| tree_method | hist |
| random_state | 20261119 |
| Final boosted rounds | 116 |
| Total leaves | 209 |
| Fit data | training partition only (131 samples) |
| Early-stopping data | validation partition only |

The test partition was not used for early stopping, feature selection, hyperparameter selection, or threshold selection.

### 5.4 Threshold selection

The threshold was selected from validation predictions only. The objective was validation MCC maximization subject to FPR <= 1/9 (at most one false positive among the nine validation benign samples). If the cap had been unreachable, unconstrained validation MCC maximization would have been used. The cap was met.

Selected threshold: **`0.752955973148346`**.

Validation at that threshold:

| Metric | Value |
|---|---|
| Samples | 28 (9 benign / 19 malicious) |
| Confusion matrix | `[[9, 0], [4, 15]]` |
| Accuracy | 0.8571 |
| Precision | 1.0000 |
| Recall | 0.7895 |
| F1 | 0.8824 |
| MCC | 0.7393 |
| FPR | 0.0000 |
| FNR | 0.2105 |
| ROC-AUC | 0.7895 |
| Average precision | 0.9290 |
| Brier score | 0.1992 |

The previous v0.1.0 threshold `0.05` was not reused. The selected threshold is much higher because the model's probabilities are not calibrated.

### 5.5 Feature importance and source-correlation audit

Feature importance was recomputed from the frozen deployed artifact, not copied from the training run (`gain_recomputed_from_frozen_artifact=true`).

Top gain shares:

| Feature | Gain share |
|---|---|
| `msi_stream_count` | 0.3674 |
| `msi_file_declared_size_total_log1p` | 0.2901 |
| `msi_file_rows_read` | 0.1706 |
| `msi_component_references_resolved` | 0.0983 |
| `msi_file_rows_decoded` | 0.0737 |

Permutation importance on validation (20 repeats):

| Feature | Mean ROC-AUC drop | Std |
|---|---|---|
| `msi_stream_count` | 0.4485 | 0.0868 |
| `msi_component_references_resolved` | 0.0029 | 0.0035 |
| `msi_file_rows_decoded` | 0.0029 | 0.0035 |
| `msi_file_rows_read` | 0.0029 | 0.0035 |
| all other features | 0.0000 or directional noise | - |

Interpretation:

- The model relies heavily on `msi_stream_count`; the other top features contribute little to permutation ranking.
- The top features measure installer completeness and table volume, which are systematically higher in the WinGet benign packages. They are both structural signals and plausible source artifacts.
- No single feature has univariate AUC >= 0.95; the maximum is `msi_stream_count` at 0.7680, so no direct single-feature leak was found.
- 80 of 97 features are constant in the primary dataset; only 17 vary. This is a low-information contract, consistent with the 124 distinct vectors.
- The audit statement is explicit: source and label are perfectly correlated, so the measured score cannot establish generalization to other sources.

The source-correlation audit initially contained a generation bug in `label_source_correlation.malicious_source` (it counted characters of a stringified array). It was corrected in place from `features_primary.npz` to the exact counts (122 MalwareBazaar / 5 external). Labels, features, splits, and metrics were not changed.

### 5.6 Artifact identity

| Field | Value |
|---|---|
| Experiment artifact | `experiments/msi_candidate/v0.2.0/artifacts/msi_candidate_v0.2.0.joblib` |
| Deployed artifact | `models/msi_candidate_v0.2.0.joblib` |
| SHA-256 | `6294a7b2b6016b9802ebaa726c88d67b12593af75d2792a7c3e1b49c0eeaf6bb` |
| Deployed sidecar | `models/msi_candidate_v0.2.0.json` |
| Sidecar SHA-256 | `a4823a547ea5f7be1ad1139b79e56b1e8a5fcb3a683ff2503244eaa813ce2dc3` |
| Payload | `{"estimator": <fitted XGBClassifier>}` |
| Provenance artifact binding | matches deployed artifact SHA-256 |

The experiment and deployed artifacts are byte-identical. The registry unwraps the evaluated `{"estimator": model}` payload on load, so the bytes evaluated are the bytes served.

---

## 6. Evaluation

### 6.1 Train and validation reference points

| Metric | Train | Validation | Test |
|---|---|---|---|
| Samples | 131 | 28 | 28 |
| Benign / malicious | 42 / 89 | 9 / 19 | 9 / 19 |
| Accuracy | 0.7176 | 0.8571 | 0.7143 |
| Precision | 0.9194 | 1.0000 | 0.9231 |
| Recall | 0.6404 | 0.7895 | 0.6316 |
| F1 | 0.7550 | 0.8824 | 0.7500 |
| MCC | 0.4874 | 0.7393 | 0.4874 |
| FPR | 0.1190 | 0.0000 | 0.1111 |
| FNR | 0.3596 | 0.2105 | 0.3684 |
| ROC-AUC | 0.8793 | 0.7895 | 0.7690 |
| Average precision | 0.9244 | 0.9290 | 0.8605 |
| Brier score | 0.1283 | 0.1992 | 0.1626 |
| Confusion matrix | `[[37, 5], [32, 57]]` | `[[9, 0], [4, 15]]` | `[[8, 1], [7, 12]]` |

The train-to-test ROC-AUC gap is 0.1103; the MCC gap is zero at the selected threshold but the validation MCC is much higher than both. The validation partition is only 28 samples, so this pattern is consistent with small-sample variance and group difficulty rather than a stable operating point.

### 6.2 Held-out test metrics (scored once)

| Metric | Value |
|---|---|
| Samples | 28 |
| Benign | 9 |
| Malicious | 19 |
| Accuracy | 0.7143 |
| Precision | 0.9231 |
| Recall | 0.6316 |
| F1 | 0.7500 |
| MCC | 0.4874 |
| FPR | 0.1111 |
| FNR | 0.3684 |
| ROC-AUC | 0.7690 |
| Average precision | 0.8605 |
| Brier score | 0.1626 |
| Confusion matrix | `[[8, 1], [7, 12]]` |
| TN / FP / FN / TP | 8 / 1 / 7 / 12 |

Confidence intervals (95%):

| Quantity | Interval |
|---|---|
| Recall (Wilson) | `[0.4104, 0.8085]` |
| FPR (Wilson) | `[0.0199, 0.4350]` |
| MCC (stratified bootstrap) | `[0.1938, 0.7393]` |
| ROC-AUC (stratified bootstrap) | `[0.5643, 0.9532]` |
| Average precision (stratified bootstrap) | `[0.7292, 0.9831]` |
| Recall (bootstrap) | `[0.4211, 0.8421]` |
| FPR (bootstrap) | `[0.0000, 0.3333]` |

The intervals are wide. A test FPR of 1/9 is compatible with a true FPR anywhere from roughly 2% to 44% at 95% confidence; a recall of 12/19 is compatible with roughly 41% to 81%.

### 6.3 Baselines

| Model | Accuracy | Precision | Recall | F1 | MCC | FPR | ROC-AUC | AP |
|---|---|---|---|---|---|---|---|---|
| `msi_candidate v0.2.0` @ 0.752956 | 0.7143 | 0.9231 | 0.6316 | 0.7500 | 0.4874 | 0.1111 | 0.7690 | 0.8605 |
| Logistic C=1.0 @ 0.5 | 0.7500 | 0.9286 | 0.6842 | 0.7879 | 0.5353 | 0.1111 | 0.7661 | 0.8699 |
| Majority (all malicious) | 0.6786 | 0.6786 | 1.0000 | 0.8085 | 0.0000 | 1.0000 | n/a | n/a |

The logistic baseline has a higher held-out MCC (0.5353 vs 0.4874) and higher accuracy/F1/AP. This is an honest negative result: the XGBoost candidate's advantage is not established. The comparison is not perfectly matched because the logistic baseline uses a fixed 0.5 threshold while the candidate uses a validation-selected threshold, but it is sufficient to reject any claim that the candidate is clearly superior.

### 6.4 Test errors

False positive (1):

| Sample | Package | Probability | Shadow verdict |
|---|---|---|---|
| `a789cb96989d...` | `Browserpass.BrowserpassNative` | 0.8701 | malicious |

False negatives (7):

| Family | Count | Probabilities |
|---|---|---|
| DCRat | 1 | 0.6536 |
| MetaStealer | 1 | 0.6748 |
| Nitol | 1 | 0.4116 |
| TrickBot | 2 | 0.4031 (both) |
| EternidadeStealer | 1 | 0.6536 |
| Redline | 1 | 0.7057 |

Family-level test detection:

| Family | Correct / total |
|---|---|
| Loda | 4 / 4 |
| RemcosRAT | 6 / 6 |
| MetaStealer | 2 / 3 |
| DCRat | 0 / 1 |
| EternidadeStealer | 0 / 1 |
| Nitol | 0 / 1 |
| Redline | 0 / 1 |
| TrickBot | 0 / 2 |

The errors cluster in low-volume malicious families and in one benign package whose structural profile resembles the malicious side. No error was hand-corrected or removed from the reported metrics.

### 6.5 Novel-vector sensitivity

Two test samples have a 97-feature vector identical to a training sample. Removing them leaves 26 samples (9 benign / 17 malicious):

| Metric | Novel subset |
|---|---|
| Accuracy | 0.6923 |
| Precision | 0.9091 |
| Recall | 0.5882 |
| F1 | 0.7143 |
| MCC | 0.4594 |
| FPR | 0.1111 |
| ROC-AUC | 0.7484 |
| Average precision | 0.8338 |
| Confusion matrix | `[[8, 1], [7, 10]]` |

The novel subset is the more honest generalization check for unseen structural profiles. It is a subset, not a replacement for the full test result.

### 6.6 Out-of-envelope stress measurement (not primary metrics)

The 42 verified samples larger than 50 MiB were scored separately to observe behavior outside the production serving envelope. Their table features are measured zeros because the inspection window is truncated.

| Stress result | Value |
|---|---|
| Samples | 42 (35 benign / 7 malicious) |
| Predicted malicious | 7 |
| True positives | 2 |
| False positives | 5 |
| False negatives | 5 |
| Benign probability range | 0.7057 to 0.8701 |
| Malicious probability range | 0.7057 to 0.8701 |

The probabilities cluster at a few near-constant values (0.7057, 0.7504, 0.7530, 0.8701) because the table features are zero. This is not evidence of detection performance; it demonstrates that the model is not usable on truncated, out-of-envelope packages and that the production 50 MiB cap must remain in force.

---

## 7. Registration and activation

### 7.1 Registry state

`models/msi_candidate_v0.2.0.json` was registered through the real `ModelRegistry` and activated with `activate_exact`. The post-activation state is:

| Field | Value |
|---|---|
| `name` | `msi_candidate` |
| `version` | `0.2.0` |
| `target_analyzer` | `msi` |
| `n_features` | 97 |
| `feature_schema_id` | `dd4ecd27286f45a3` |
| `contract_schema_id` | `dd4ecd27286f45a3` |
| `provenance.schema_id` | `fa59ae8f5bc4a500` |
| `threshold` | `0.752955973148346` |
| `report_only` | `true` |
| `is_active` | `true` |
| `status` | `active_report_only` |
| `experimental` | `true` |
| `activation.mode` | `report_only` |
| `activation_policy.mode` | `report_only` |
| `activation_policy.report_only` | `true` |

Exactly one MSI serving candidate is active. The registry state is recorded in `experiments/msi_candidate/v0.2.0/evidence/registry_state.json`.

### 7.2 Activation policy

| Criterion | Required | Observed |
|---|---|---|
| Minimum primary benign | 50 | 60 |
| Minimum primary malicious | 100 | 127 |
| Minimum groups per class | 20 | 28 benign groups / 39 malicious families |
| No SHA-256 overlap | true | true |
| No group overlap | true | true |
| Maximum test FPR | 0.35 | 0.1111 |
| Minimum test recall | 0.60 | 0.6316 |
| Enforcement | never | Report-Only |

Activation reasons recorded in the sidecar:

- Report-only activation: no enforcement is enabled regardless of metrics.
- Primary corpus is limited to the <=50 MiB production serving envelope.

The model is active so its shadow verdicts can be collected, not because it is trusted to enforce.

### 7.3 v0.1.0 preservation

`msi_candidate v0.1.0` remains on disk for rollback:

| Artifact | SHA-256 / state |
|---|---|
| `models/msi_candidate_v0.1.0.joblib` | `e64dd2c7c0a15123ef9dcda7e2b6e8193b7d9976a47a1eda59f142367fdac7b4` (unchanged) |
| `experiments/msi_candidate/artifacts/msi_candidate_v0.1.0.json` | `e703b28827df751f84916505f6ce788993e5189c71e8e9f4c114af1ebe60c403` (training-time sidecar preserved) |
| `experiments/msi_candidate/v0.2.0/evidence/msi_candidate_v0.1.0_sidecar_pre_activation.json` | byte-identical copy of the training-time sidecar |
| `models/msi_candidate_v0.1.0.json` | `e8d1f19c41ff25b5bfd8e1fb21e9670b2af74e1e66ab9c34fe84c57f2fa1c643`; `is_active=false`; `status=inactive_superseded`; threshold 0.05; `report_only=true` |

Activation of v0.2.0 legitimately changed the v0.1.0 operational `is_active` flag. The pre-activation sidecar bytes are preserved separately so the historical record is not lost. No v0.1.0 artifact or evidence was deleted.

---

## 8. Real serving verification

### 8.1 Method

`experiments/msi_candidate/v0.2.0/scripts/verify_serving.py` exercised the same chain as the API:

```
.msi
  -> MSI structural identification (inspect_msi_file)
  -> 97-feature extractor (contract dd4ecd27286f45a3)
  -> active msi_candidate v0.2.0
  -> Report-Only result
```

Nothing was installed, executed, unpacked, or uploaded to a remote service.

### 8.2 Held-out test partition through the executor

All 28 held-out samples were scored through `AnalysisExecutor._predict`.

- Every sample returned `outcome=predicted`, `error=None`.
- Every result named `msi_candidate` v`0.2.0`.
- Every result had `report_only=true`.
- Every result had `prediction=0`.
- Every result had `threshold=0.752955973148346`.
- Every `shadow_prediction` exactly matched the frozen test decision in `training/test_predictions.jsonl`.
- Every probability exactly matched the recorded test probability.

Serving-derived shadow metrics (identical to the frozen test metrics):

| Metric | Value |
|---|---|
| Samples | 28 |
| Benign / malicious | 9 / 19 |
| Confusion matrix | `[[8, 1], [7, 12]]` |
| Accuracy | 0.7143 |
| FPR | 0.1111 |
| Recall | 0.6316 |
| `reported_prediction_always_zero` | true |
| `matches_recorded_test_decisions` | true |

Evidence: `serving/serving_evidence.json`.

### 8.3 Fixture matrix

Synthetic and malformed fixtures were evaluated separately from the real test set:

| Fixture | Expected behavior | Observed | Result |
|---|---|---|---|
| Synthetic harmless MSI (`synthetic_harmless.msi`) | Scored, report-only | `predicted`; v0.2.0; `prediction=0`; `shadow_prediction=1`; p=0.8701 | Pass |
| Malformed/truncated MSI | Withheld structurally | `withheld`; "MSI package is not readable as a CFB archive" | Pass |
| Non-MSI bytes renamed `.msi` | Withheld structurally | `withheld`; "MSI package is not readable as a CFB archive" | Pass |
| Legacy Office CFB renamed `.msi` | Withheld, not routed to Legacy Office | `withheld`; "MSI package has no MSI database evidence" | Pass |
| Genuine MSI renamed `.doc` | Content-detected as MSI | `predicted`; v0.2.0; `prediction=0`; `shadow_prediction=1` | Pass |
| Genuine MSI renamed `.exe` | Refused at identification, not routed to PE | `refused_at_identification`; no PE (MZ) header | Pass |

The synthetic harmless fixture is out-of-distribution and its shadow verdict of malicious is not a benign-performance claim. It demonstrates that the report-only path records the would-be verdict without enforcing it. Synthetic fixtures remain excluded from training and primary metrics.

### 8.4 Routing guarantees

| Guarantee | Verified value |
|---|---|
| MSI compatibility declares only `msi` | `["msi"]` |
| MSI supports PE | false |
| MSI supports Legacy Office | false |
| Genuine MSI named `.doc` still routes to MSI | true |
| Genuine MSI named `.exe` refused rather than routed to PE | true |
| Non-MSI/legacy CFB named `.msi` withheld | true |
| No MSI falls through to PE or Legacy Office | true |

### 8.5 Report-Only semantics and risk wording

For a held-out benign sample and a held-out malicious sample, the risk engine was invoked on the real static features and the real ML result.

- Risk score: `0.0` (low) for both; the static indicators did not independently elevate either sample.
- `score_basis` for both: `"static analysis indicators only; the model score is report-only and was not enforced"`.
- `ml_prediction`: `0` for both.
- `ml_shadow_prediction`: `0` for the benign sample, `1` for the malicious sample.
- `ml_report_only`: `true` for both.

This is the required behavior: the model's would-be verdict is visible in the shadow field, while the reported prediction remains non-enforcing and the risk engine explicitly states that the score was not enforced.

### 8.6 API-level verification

`tests/integration/test_msi_v0_2_0_serving.py` drives the real API with two real held-out files:

- held-out benign: `model_name=msi_candidate`, `model_version=0.2.0`, `is_scored=true`, `ml_prediction=0`, `risk_score_basis` exact, `verdict=benign`, `risk_score=0.0`;
- held-out malicious: same non-enforcing API result; the same file through the executor exposes `shadow_prediction=1` and `confidence >= threshold`;
- non-MSI renamed `.msi`: HTTP 422 and refused, not scored.

The API schema deliberately does not expose `shadow_prediction`; the shadow assertion is made through the executor that produces the API result. This avoids inventing a new API field merely for evidence.

---

## 9. Regression testing

### 9.1 MSI-focused suite

Command:

```text
pytest tests/unit/test_ml/test_msi_candidate.py
       tests/unit/test_ml/test_msi_v0_2_0_artifact.py
       tests/unit/test_analyzers/test_msi_analyzer.py
       tests/unit/test_analyzers/test_msi_database.py
       tests/unit/test_analyzers/test_msi_streaming_inventory.py
       tests/integration/test_msi_validation.py
       tests/integration/test_msi_real_file_acceptance.py
       tests/integration/test_msi_v0_2_0_serving.py
```

Final post-change run: **639 passed, 0 failed, 0 skipped, 0 xfailed** in 137.03 s. Evidence: `regression/msi_suite_final.xml` and `regression/msi_suite_final.log`.

| Suite | Tests | Result |
|---|---|---|
| `test_msi_candidate.py` | 32 | 32 passed |
| `test_msi_v0_2_0_artifact.py` | 16 | 16 passed |
| `test_msi_analyzer.py` | 31 | 31 passed |
| `test_msi_database.py` | 454 | 454 passed |
| `test_msi_streaming_inventory.py` | 4 | 4 passed |
| `test_msi_validation.py` | 15 | 15 passed |
| `test_msi_real_file_acceptance.py` | 84 | 84 passed |
| `test_msi_v0_2_0_serving.py` | 3 | 3 passed |
| **Total** | **639** | **639 passed** |

The new artifact tests bind the deployed bytes to the evaluated bytes, the sidecar threshold to the validation-selected value, the dataset/split manifests to the reported counts, the feature contract to `dd4ecd27286f45a3`, and the registry to exactly one active MSI candidate. The new serving tests prove the real API path remains non-enforcing.

### 9.2 Routing and readiness bundle

A focused routing/readiness run exercised the compatibility matrix, the PE/Office/APK routing policy, and the MSI routing policy together:

```text
pytest tests/unit/test_ml/test_compatibility_matrix.py
       tests/unit/test_ml/test_subtype_candidates.py
       tests/unit/test_ml/test_capability_routing.py
       tests/unit/test_ml/test_routing_validation.py
       tests/integration/test_ml_capability_readiness.py
       tests/unit/test_eval/test_readiness_validation.py
```

Result: **184 passed, 0 failed, 0 skipped, 0 xfailed** in 80.71 s.

Three test expectations in two files required legitimate updates for the active MSI route:

- `test_compatibility_matrix.py` now records the `msi` target's compatibility row (`msi` supported; PE, APK, PDF, script, archive, OOXML, Legacy Office, RTF, ODF, ELF, unknown unsupported, schema `1.0.0`).
- `test_subtype_candidates.py` now includes `msi_candidate v0.2.0` in the intended production-serving map instead of treating it as a stray active sidecar.

These are test-expectation changes only. No compatibility policy, routing policy, model artifact, threshold, or enforcement state was changed.

Evidence: `regression/routing_readiness.xml` and `regression/routing_readiness.log`.

### 9.3 Relevant risk/registry/executor bundle

Command:

```text
pytest tests/unit/test_analyzers/test_risk_engine.py
       tests/unit/test_risk_explanations_m11.py
       tests/unit/test_ml/test_inference_service.py
       tests/unit/test_ml/test_registry_lifecycle_identity.py
       tests/unit/test_ml/test_registry_subtype_deactivation.py
       tests/unit/test_m9_registry_guards.py
       tests/unit/test_eval/test_inference_boundary.py
       tests/unit/test_evidence/test_executor_trace.py
```

Result: **117 passed, 5 failed, 0 skipped, 0 xfailed** in 25.59 s.

All 5 failures are in `tests/unit/test_evidence/test_executor_trace.py` and are the same five pre-existing failures recorded in `experiments/office_dedicated_candidates/reports/regression_triage.json` under `pre_existing_unit_evidence_baseline`:

- `TestSuccessfulRunTrace::test_verdict_event_does_not_change_the_verdict`
- `TestSuccessfulRunTrace::test_evidence_sections_recorded_flags`
- `TestDiagnosticsStages::test_diagnostics_crash_does_not_fail_the_analysis`
- `TestDiagnosticsStages::test_envelope_crash_does_not_fail_the_analysis`
- `TestInferenceOutcomes::test_withheld_is_distinct_from_unavailable`

Root cause: the shared `stubbed_ml` fixture monkeypatches `InferenceService.predict`, but the PDF-specific `_predict_pdf()` path now resolves the active PDF model and calls `engine.predict()` directly. The fixture's stub is therefore bypassed and the PDF path records `unavailable` instead of the expected stubbed prediction. This is a PDF-subsystem test-fixture drift, not an MSI regression. It is unrelated to v0.2.0 activation: the same five tests are named as pre-existing before this mission, and none of them exercises MSI.

### 9.4 Full-project regression

The full suite was run twice because the first run exposed three missing MSI test expectations.

Pre-fix run:

```text
pytest tests -q --no-header --tb=no --junitxml=experiments/msi_candidate/v0.2.0/regression/full_suite.xml
```

Result: **86 failed, 5133 passed, 100 skipped, 1 xfailed** in 1994.70 s (33:14).

After correcting the three expectations described in Section 9.2, the final run was:

```text
pytest tests -q --no-header --tb=no --junitxml=experiments/msi_candidate/v0.2.0/regression/full_suite_after_fixes.xml
```

Result: **83 failed, 5136 passed, 100 skipped, 1 xfailed** in 1918.63 s (31:58).

The JUnit XML records 101 skipped because pytest serialises the one xfailed test as a skip. The log summary above is authoritative for the skipped/xfailed split.

### 9.5 New regressions versus pre-existing failures

Final-run classification (`regression/failure_classification_after_fixes.json`):

| Classification | Count |
|---|---|
| Failed tests in final run | 83 |
| Failures matching the 77-failure pre-existing baseline | 77 |
| Unrelated APK working-tree failures | 6 |
| New or unclassified failures | **0** |
| Baseline failures that now pass | 0 |
| Passed | 5136 |
| Skipped | 100 |
| Xfailed | 1 |

The baseline is `experiments/office_dedicated_candidates/reports/full_regression_final_failed_ids.json`, recorded before the MSI mission. Matching is by class-and-function key because JUnit XML does not retain pytest node paths.

The six unrelated failures are:

```text
tests/unit/test_apk_lamda_parity/test_lamda_adapter.py::test_apktool_extract_produces_4561_vector
tests/unit/test_apk_lamda_parity/test_lamda_adapter.py::test_apktool_vector_binary_values
tests/unit/test_apk_lamda_parity/test_lamda_adapter.py::test_apktool_tokens_follow_lamda_naming
tests/unit/test_apk_lamda_parity/test_lamda_adapter.py::test_apktool_temporary_dir_cleanup
tests/unit/test_apk_lamda_parity/test_lamda_adapter.py::test_apktool_find_more_tokens_than_androguard
tests/integration/test_ooxml_validation.py::TestRealFileRegression::test_real_apk_keeps_production_inference
```

- The five `test_lamda_adapter` failures are an `apktool` subprocess crash with Windows status `3221226505` (`0xC0000409`). They are environment/tooling failures in the APK path, not MSI failures.
- `test_real_apk_keeps_production_inference` finds no active APK model because the APK v0.3.0 sidecar and artifact are under `experiments/`, while the production `models/` directory has no APK artifact. This is a pre-existing APK deployment gap in the working tree, not an MSI failure.
- Neither group imports or exercises an MSI code path; neither was modified by this mission.

The first run had nine non-baseline failures: these six APK failures plus the three MSI expectation gaps (missing `msi` compatibility row and the active MSI sidecar treated as stray). The three MSI expectations were corrected, and the focused bundle then passed 184/184; the final full run moved from 86 to 83 failures with no unclassified failure remaining.

No MSI-focused test failed in either full run. The only MSI test edits were the hardcoded v0.1.0 version assertions in `tests/unit/test_ml/test_msi_candidate.py`, `tests/integration/test_msi_validation.py`, and `tests/integration/test_msi_real_file_acceptance.py`, all updated to v0.2.0, plus the three expectation updates across two files in Section 9.2.

---

## 10. Limitations and interpretation

This section is part of the result, not a disclaimer.

1. **Not production validation.** The held-out test set contains 28 samples (9 benign / 19 malicious). It is a small, single, group-disjoint split. It does not establish production performance.
2. **Perfect source-label correlation.** All 131 verified benign samples are WinGet packages; 130 malicious are MalwareBazaar and 5 are malware-traffic-analysis.net. Source and label are perfectly correlated. Any structural difference between a signed consumer installer and commodity malware MSI is both a detection signal and a source artifact. The measured score cannot establish generalization to other benign or malicious sources.
3. **No calibration.** No probability calibration was fitted. Validation support (28 samples) is too small for stable isotonic or Platt calibration. The validation ECE is 0.259 and the Brier score is 0.199; the test Brier score is 0.163. Probabilities should be treated as ranking scores, not calibrated probabilities. The threshold is a frozen operating point for this dataset, not a universal risk boundary.
4. **Small and uneven family/publisher coverage.** The primary set has 60 benign samples from 29 packages / 11 publishers and 127 malicious samples from 39 families. Ten families are singletons; the largest family has 11 samples. Test coverage is 8 malicious families and 4 benign groups. Rare-family behavior is not established.
5. **Low-cardinality feature contract.** 124 distinct feature vectors for 187 binaries; 80 of 97 features are constant; two cross-label vector collisions exist. Some test errors are irreducible under this contract.
6. **Dominant feature.** `msi_stream_count` accounts for 36.7% of gain and 0.449 ROC-AUC permutation drop; other top features contribute almost nothing in permutation ranking. The model is close to a single-feature structural-completeness detector. This is a model-quality concern and a source-correlation concern.
7. **No advantage over a logistic baseline on held-out MCC.** The logistic C=1.0 baseline at 0.5 has MCC 0.5353 vs the candidate's 0.4874. The candidate was selected by grouped CV ROC-AUC, but the test result does not demonstrate superiority.
8. **Train/test gap.** Train ROC-AUC 0.8793 vs test 0.7690. Cross-validation fold 3 had ROC-AUC 0.5903. The operating point is unstable across groups.
9. **Out-of-envelope behavior is unusable.** The 42 samples >50 MiB produce near-constant probabilities and 5 false positives / 5 false negatives in the stress set. They are excluded from primary metrics and cannot be served through the 50 MiB production upload cap. The stress result is a warning, not a metric.
10. **No external benign or independent malicious validation.** Further validation is required before any enforcement decision: additional benign MSIs from non-WinGet sources, additional malicious MSIs from sources other than MalwareBazaar, family-balanced external test sets, and temporal or vendor-held-out evaluation.
11. **Synthetic fixtures are separate.** The synthetic pool (10 files / 8 unique hashes, with two hashes under both labels) is not suitable for detection evaluation and was not used for fitting or primary metrics. The synthetic harmless fixture's shadow verdict is an integration observation only.
12. **One legacy benign record remains unavailable.** An InfraRecorder record was not admitted because of a pre-hash-prefix filename collision; it is not a structural failure and is not counted in the 131.

A machine-readable copy of these limitations is stored at `experiments/msi_candidate/v0.2.0/limitations.json`.

Recommendation: keep v0.2.0 active only in Report-Only mode while collecting shadow verdicts on a broader, source-diverse corpus. Do not enable enforcement on the basis of this test result.

---

## 11. Evidence index

| Evidence | Location |
|---|---|
| Canonical benign manifest | `experiments/msi_candidate/real_world_dataset/benign_manifest.jsonl` |
| Canonical malicious manifest | `experiments/msi_candidate/real_world_dataset/combined_malicious_manifest.jsonl` |
| Dataset summary | `experiments/msi_candidate/v0.2.0/datasets/dataset_summary.json` |
| Canonical dataset manifest | `experiments/msi_candidate/v0.2.0/datasets/dataset_manifest_canonical.jsonl` |
| Primary feature matrix | `experiments/msi_candidate/v0.2.0/datasets/features_primary.npz` |
| Out-of-envelope matrix | `experiments/msi_candidate/v0.2.0/datasets/features_out_of_envelope.npz` |
| Excluded unrepresentable records | `experiments/msi_candidate/v0.2.0/datasets/excluded_unrepresentable.jsonl` |
| Excluded out-of-envelope records | `experiments/msi_candidate/v0.2.0/datasets/excluded_out_of_envelope.jsonl` |
| Split summary | `experiments/msi_candidate/v0.2.0/splits/split_summary.json` |
| Split manifest | `experiments/msi_candidate/v0.2.0/splits/split_manifest.jsonl` |
| Grouped CV results | `experiments/msi_candidate/v0.2.0/training/cv_results.json` |
| Validation threshold table | `experiments/msi_candidate/v0.2.0/training/threshold_selection.json` |
| Validation predictions | `experiments/msi_candidate/v0.2.0/training/validation_predictions.jsonl` |
| Test predictions | `experiments/msi_candidate/v0.2.0/training/test_predictions.jsonl` |
| Metrics and confidence intervals | `experiments/msi_candidate/v0.2.0/training/metrics.json` |
| Calibration audit | `experiments/msi_candidate/v0.2.0/training/calibration.json` |
| Feature importance | `experiments/msi_candidate/v0.2.0/training/feature_importance.json` |
| Source-correlation audit | `experiments/msi_candidate/v0.2.0/training/source_correlation_audit.json` |
| Evaluated artifact | `experiments/msi_candidate/v0.2.0/artifacts/msi_candidate_v0.2.0.joblib` |
| Deployed artifact | `models/msi_candidate_v0.2.0.joblib` |
| Deployed sidecar | `models/msi_candidate_v0.2.0.json` |
| Registry state evidence | `experiments/msi_candidate/v0.2.0/evidence/registry_state.json` |
| Final deployment verification | `experiments/msi_candidate/v0.2.0/evidence/final_state_verification.json` |
| Machine-readable limitations | `experiments/msi_candidate/v0.2.0/limitations.json` |
| Preserved v0.1.0 sidecar | `experiments/msi_candidate/v0.2.0/evidence/msi_candidate_v0.1.0_sidecar_pre_activation.json` |
| Serving evidence | `experiments/msi_candidate/v0.2.0/serving/serving_evidence.json` |
| MSI regression log (final) | `experiments/msi_candidate/v0.2.0/regression/msi_suite_final.log` |
| MSI regression JUnit (final) | `experiments/msi_candidate/v0.2.0/regression/msi_suite_final.xml` |
| Routing/readiness log | `experiments/msi_candidate/v0.2.0/regression/routing_readiness.log` |
| Routing/readiness JUnit | `experiments/msi_candidate/v0.2.0/regression/routing_readiness.xml` |
| Full suite log (pre-fix) | `experiments/msi_candidate/v0.2.0/regression/full_suite.log` |
| Full suite JUnit (pre-fix) | `experiments/msi_candidate/v0.2.0/regression/full_suite.xml` |
| Full suite log (final) | `experiments/msi_candidate/v0.2.0/regression/full_suite_after_fixes.log` |
| Full suite JUnit (final) | `experiments/msi_candidate/v0.2.0/regression/full_suite_after_fixes.xml` |
| Failure classification (pre-fix) | `experiments/msi_candidate/v0.2.0/regression/failure_classification.json` |
| Failure classification (final) | `experiments/msi_candidate/v0.2.0/regression/failure_classification_after_fixes.json` |
| Serving verifier script | `experiments/msi_candidate/v0.2.0/scripts/verify_serving.py` |
| Final-state verifier script | `experiments/msi_candidate/v0.2.0/scripts/verify_final_state.py` |
| Regression classifier script | `experiments/msi_candidate/v0.2.0/scripts/classify_full_regression.py` |
| Dataset builder | `experiments/msi_candidate/v0.2.0/scripts/build_dataset.py` |
| Split builder | `experiments/msi_candidate/v0.2.0/scripts/make_split.py` |
| Training script | `experiments/msi_candidate/v0.2.0/scripts/train_v0_2_0.py` |
| Registration script | `experiments/msi_candidate/v0.2.0/scripts/register_v0_2_0.py` |
| Artifact tests | `tests/unit/test_ml/test_msi_v0_2_0_artifact.py` |
| Held-out serving tests | `tests/integration/test_msi_v0_2_0_serving.py` |
| MSI unit tests | `tests/unit/test_ml/test_msi_candidate.py` |
| MSI API tests | `tests/integration/test_msi_validation.py` |
| MSI real-file acceptance tests | `tests/integration/test_msi_real_file_acceptance.py` |

---

## 12. Final state

`msi_candidate v0.2.0` is **registered, active, and Report-Only**.

- The 97-feature MSI contract is unchanged and frozen at `dd4ecd27286f45a3`.
- The deployed artifact is byte-identical to the evaluated artifact.
- Exactly one MSI candidate is active.
- `v0.1.0` is inactive and preserved for rollback.
- Held-out benign and malicious files are scored through the real MSI structural analyzer, the real 97-feature extractor, the real registry, the real executor, and the real API.
- `prediction` remains `0`; `shadow_prediction` records the would-be verdict; the risk engine states the score was not enforced.
- Malformed, non-MSI, and legacy-Office files named `.msi` are withheld; a genuine MSI renamed `.doc` still routes to MSI; a genuine MSI renamed `.exe` is refused at identification rather than handed to PE.
- No MSI fell through to PE or Legacy Office.
- No sample was installed, executed, unpacked, or launched.
- No enforcement was enabled.

**This is a measured research result on a small, source-correlated corpus, not production validation.** Further external and source-diverse validation is required before any enforcement decision.
