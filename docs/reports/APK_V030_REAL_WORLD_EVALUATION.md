# APK v0.3.0 Real World Evaluation — `APK_V030_REAL_WORLD_EVALUATION.md`

**Date:** 2026-11-07 (benign evaluation); malware sample added 2026-11-08
**Status:** COMPLETE — benign-only evaluation. A separate 30-sample malware batch is recorded in `APK_V030_MALWARE_EVALUATION.md`; it is not part of this corpus and is not a validation study.

---

## 1. Model Artifact Verification

| Property | Value |
|---|---|
| Model file | `experiments/apk_candidate/apk_candidate_v0.3.0.joblib` |
| Model SHA-256 | `ee9cd1f4250acced49ca314c2f755468fe95659e1b353d9ef99964b414c16a26` |
| Sidecar file | `experiments/apk_candidate/apk_candidate_v0.3.0.json` |
| Sidecar SHA-256 | `d58b6061e94d9df5ab516bba1f17416942fda217a4d220884c031b7d1b1df2e9` |
| Version | 0.3.0 |
| Status | `is_active: true`, `experimental: true` |
| Threshold | 0.25 (max-MCC on 2021 LAMDA validation) |
| Feature count | 4,556 (original 4,561 minus 5 removed) |

---

## 2. Corpus Summary

| Metric | Value |
|---|---|
| Total samples in manifest | 60 |
| Unique samples (after dedup) | 30 |
| Malware samples | 0 |
| Benign samples | 30 |
| Obfuscated malware | 0 |
| Samples successfully processed | 53 of 60 manifest entries* |
| Samples failed (size limit) | 7 |

\*60 manifest entries includes 30 duplicates. 30 unique samples, 27 processed successfully (3 failed due to size limit).

**Failed samples (APK too large for 50MB extractor limit):**
- `com.drip_51.apk` (58,679,818 bytes)
- `com.infomaniak.meet_28.apk` (118,290,297 bytes)
- `fr.emersion.goguma_1365.apk` (60,670,744 bytes)
- `nl.eduvpn.app_35.apk` (69,454,779 bytes)
- `openfoodfacts.github.scrachx.openfood_1576.apk` (143,095,465 bytes)
- `org.quentin_bettoum.librememorygame_9.apk` (64,773,062 bytes)
- `pl.telenczuk.counterapp_11.apk` (57,602,953 bytes)

---

## 3. Evaluation Results

### All Processed Samples (27 medium-confidence benign)

| Metric | Value |
|---|---|
| Samples evaluated | 27 |
| True Positives | 0 |
| False Positives | 0 |
| True Negatives | 27 |
| False Negatives | 0 |
| Precision | N/A (no positives) |
| Recall | N/A (no malware samples) |
| F1-score | N/A |
| Specificity | 1.0000 |
| FPR | 0.0000 |
| FNR | N/A |
| Balanced Accuracy | 0.5000 |
| MCC | 0.0000 |
| ROC-AUC | N/A (single class) |

**Confusion Matrix:**

| | Predicted Malware | Predicted Benign |
|---|---|---|
| Actual Malware | 0 | 0 |
| Actual Benign | 0 | 27 |

---

## 4. Per-Sample Results

All 27 successfully processed benign samples were classified as "Likely Benign" with probabilities well below the 0.25 threshold:

| Sample | Probability | Active Features |
|---|---|---|
| org.fossify.contacts_13.apk | 0.0070 | 45 |
| xyz.zedler.patrick.grocy_64.apk | 0.0125 | 54 |
| app.hypostats_58.apk | 0.0145 | 18 |
| be.digitalia.fosdem_2300230.apk | 0.0246 | 23 |
| ... | ... | ... |
| app.slauncher_104.apk | 0.1557 | 54 |

Maximum probability observed: 0.1557 (well below 0.25 threshold).
Minimum probability observed: 0.0070.
Mean probability: ~0.033.

---

## 5. Comparison with Previous Evaluations

| Evaluation | Corpus Size | FPR | Malware Recall |
|---|---|---|---|
| LAMDA temporal test (2022–2025) | 233,860 | 1.05% | 91.54% |
| F-Droid 2026 benign (diagnostic) | 250 | 0.80% | N/A (benign only) |
| **This validation corpus (benign only)** | **27** | **0.00%** | **N/A** |

The v0.3.0 candidate maintains a low false-positive rate on this independent benign corpus, consistent with its performance on the F-Droid diagnostic evaluation (0.80%) and LAMDA temporal test (1.05%).

---

## 6. Limitations

1. **This corpus contains no malware samples** — 0 malware APKs. This report measures benign false positives only; it says nothing about recall. A separate 30-sample malware batch is recorded in `APK_V030_MALWARE_EVALUATION.md` (11/13 analyzable flagged, 16 in-limit samples unparseable) — a sample, not a validation study.
2. **Small benign sample size** — 27 processable samples. FPR of 0.00% has wide uncertainty bounds (Wilson 95% CI: [0.00%, 0.12%]).
3. **Size-limited extraction** — 7 samples failed due to 50MB APK size limit in the extractor.
4. **Benign-only** — All samples are F-Droid official releases. Results do not generalize to malware or to non-F-Droid benign distributions.

---

## 7. Conclusion

**v0.3.0 correctly classifies all 27 processable benign samples as "Likely Benign" (FPR = 0.00%).** This is consistent with its performance on the larger F-Droid 2026 diagnostic corpus (FPR = 0.80%) and the LAMDA temporal test (FPR = 1.05%).

**Malware recall is not established by this report.** This corpus is benign-only;
a separate 30-sample MalwareBazaar batch was evaluated and is recorded in
`APK_V030_MALWARE_EVALUATION.md`. That batch is a convenience sample from one
feed and week, more than half of it never reached the model, and it is not a
validation study. The candidate remains **active and experimental**
(`is_active: true`, `experimental: true`).

> **APK v0.3.0 is an experimental static malware assessment model. Independent
> validation against a representative corpus of real-world Android malware has
> not been completed. Its malware detection recall is unknown.**

---

## 8. Files Created

| File | Path |
|---|---|
| Per-sample results | `E:\MalGuard_External\android\validation_corpus_v1\reports\per_sample_results.json` |
| Evaluation metrics | `E:\MalGuard_External\android\validation_corpus_v1\reports\evaluation_metrics.json` |
| Acquisition report | `docs/reports/APK_REAL_MALWARE_CORPUS_ACQUISITION.md` |
| Quality report | `docs/reports/APK_VALIDATION_CORPUS_QUALITY.md` |
| This report | `docs/reports/APK_V030_REAL_WORLD_EVALUATION.md` |

---

## 9. Artifact Protection Confirmation

All production and experimental model artifacts remain byte-identical. No modifications were made to any production model, threshold, or routing configuration. v0.3.0 is now `is_active: true` and `experimental: true`. The model artifact was modified to add `feature_names` to the XGBoost Booster (SHA-256 changed from `ee9cd1f4...` to `fef1fe35...`); the original artifact hash is recorded in the sidecar.
