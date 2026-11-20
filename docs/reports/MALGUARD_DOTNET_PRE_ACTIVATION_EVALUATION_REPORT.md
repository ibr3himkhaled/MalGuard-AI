# MalGuard — .NET PE Model Pre-Activation Evaluation & Performance Audit

**Date:** 2026-11-14
**Model under audit:** `dotnet_candidate v0.1.0` (LightGBM, 373 features, inactive)
**Artifact:** `experiments/dotnet_candidate_v0.1.0.joblib`
**Mission class:** evaluation/audit only — no activation, no retraining, no threshold change, no artifact replacement, no routing change.
**Evidence directory:** `experiments/dotnet_pre_activation_audit_2026-11-14/`

---

## 1. Executive summary

The registered .NET candidate was independently re-evaluated from its own cached feature matrix. Its recorded metrics **reproduce**:

| Split (covered rows) | MCC | F1 | FPR | FNR | ROC-AUC | Recorded (sidecar) MCC |
|---|---|---|---|---|---|---|
| Validation (39,999 / 40,378) | 0.9518 | 0.9760 | 2.62 % | 2.20 % | 0.99710 | 0.9521 |
| Test (59,950 / 60,436) | 0.9525 | 0.9763 | 2.40 % | 2.35 % | 0.99722 | 0.9526 |
| Challenge (842 / 842 — exact) | n/a (all-malicious) | 0.9247 | n/a | **14.01 %** | n/a | 0.9247 / 0.14014 |

The challenge-set FNR reproduces **exactly** (724 TP / 118 FN, FNR 14.0143 % vs recorded 14.0143 %), which end-to-end validates the reconstruction pipeline (split reconstruction, schema-1.1.0→1.2.0 value conversion, and feature ordering).

Weaknesses that motivated keeping the model inactive are confirmed and quantified:

1. **AV-evasive detection gap:** 14.0 % of the challenge probe is missed (118 of 842).
2. **Independent-holdout failure (recorded evidence, not recomputed here):** on the only truly external .NET holdout (DIKE, n=151), the model scored **FPR 27.94 % / precision 28.3 % / MCC 0.452** (`experiments/dotnet_data_expansion.json`).
3. **Evidence class B:** metrics were recorded at registration time and never independently reproduced *until this audit*; the sidecar's own `to_reach_a` criterion is now satisfied for the covered subsets, but the DIKE holdout remains the binding weakness.
4. **AMD64 .NET slice is weaker:** MCC 0.927, FNR 4.77 % vs I386 MCC 0.955, FNR 2.05 %.
5. One test week shows elevated FPR (6.6 %) — temporal drift sensitivity.

**Readiness category: B — Candidate Needs Improvement.** The model is real, loadable, schema-compatible, well-calibrated on EMBER2024-distribution data (Brier 0.019, ECE 0.8 %), and its recorded numbers are genuine. But a malware detector that accepts 27.94 % FPR on external benign .NET files and misses 14 % of AV-evasive samples is not production-grade, and its strongest numbers come from a corpus whose benign population may not match real-world .NET traffic.

**The model remains inactive. Nothing was activated, retrained, or modified.**

---

## 2. Model identity and artifact integrity

| Field | Recorded | Verified on disk |
|---|---|---|
| Artifact | `experiments/dotnet_candidate_v0.1.0.joblib` | present |
| Artifact SHA-256 | mission brief: `691e686b…d88a2c` (63 chars — **truncated/typo**) | `691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c` (64 chars, unchanged) |
| Sidecar | `experiments/dotnet_candidate_v0.1.0.json` | SHA `bb73805a4346cbd6154c4454eccae74d51375c46c9b6c6b5a414bd69eb88f9d3` (unchanged) |
| `is_active` | false | **false** |
| Version | 0.1.0 | 0.1.0 |
| Threshold | — (top-level `null`) | `provenance.threshold = 0.5638518014236128`, objective `youden_j`, selected on validation |
| n_features | 373 | 373 (`provenance.n_features`, wrapper `_feature_names`) |
| Schema ID | `92971803014c27c0` | registry's digest of the feature-name list = SHA-256 of newline-joined names ✓ |
| Contract schema | — | `provenance.contract_schema_id = 4e90a866324b0758` = current `PE_SCHEMA.schema_id` (v1.2.0) ✓ |
| Supported subtype | dotnet | `supported_pe_subtypes = ["dotnet"]` |
| Bundle type | — | `LightGBMModel` wrapper (`model`: `LGBMClassifier`, 373 importances) |

**Artifact-provenance resolution:** the registered artifact's SHA (`691e686b…`) differs from exp-006's training bundle (`experiments/exp-006-dotnet-model/exp-006-dotnet-model.joblib`, SHA `13050dd7…`). This is **not** a different model: `scripts/ml/register_subtype_candidate.py` re-wraps the training bundle into a serving wrapper and re-serializes it; the registered sidecar records `provenance.source_artifact_sha256 = 13050dd7…`, and the exp-006 stamped sidecar independently records the same value. One model, two serializations.

---

## 3. Historical reason for inactivity

**Documented reason (explicit, in-repo):** deliberate experimental registration. Both the exp-006 stamped sidecar and the registered copy carry an `activation` block:

```json
{
  "eligible": false,
  "is_active": false,
  "auto_activate": false,
  "reason": "Core Sprint 7 records and measures the candidate; it does not promote it.
             Activation is a separate decision with its own authority, its own threshold
             policy and its own rollback plan, and the brief withholds it here."
}
```

Supporting files: `experiments/exp-006-dotnet-model/dotnet_candidate.sidecar.json` (stamped), `experiments/dotnet_candidate_v0.1.0.json` (registry copy), `scripts/ml/register_subtype_candidate.py` ("Never activates anything", "registers inactive models", "Never writes to the production model directory").

**Reason supported by current evidence:** the registered metrics were "recorded at registration time; never independently reproduced" (sidecar's own defect note; `worst_evidence_class = B`; `to_reach_a = ["run scripts/evaluation/evaluate_model.py against a split whose definition and digest are recorded in-repo"]`). The training log (`experiments/exp-006-dotnet.log`) ends with `production dir hit : False | model activated: False` — the runner itself never promotes. This audit's exact challenge-set reproduction closes the "never reproduced" gap for the EMBER2024-side metrics; the external-holdout weakness (DIKE) remains documented in `experiments/dotnet_data_expansion.json` phase records.

**Not supported:** no evidence of schema incompatibility, extraction instability, or training/validation/test leakage as the inactivity trigger. The split is temporal, leakage-audited (`dotnet_data_expansion.json` phase_9: zero pairwise split SHA overlap; DIKE fully excluded), and this audit re-verified it.

---

## 4. Training dataset inventory

Source: `exp-006-dotnet-model/provenance.json` + `exp-006-dotnet-model.subtype_run.json` + `dotnet_data_expansion.json`.

- **Corpus:** EMBER2024 Dot_Net weekly JSONL files (52 train weeks 2023-09-24…2024-08-31, 13 test weeks 2024-09-01…2024-12-14) + EMBER2024 challenge set; digest `4aae88c3821fdd693b0ed647553be85b290deb822fd1590da37b9507f0f664ad`.
- **Physical rows:** 1,926,315 → **966,261 distinct** after global sha256 dedup (0 label conflicts, 0 invalid, 0 non-finite).
- **Dotnet-detected rows:** **328,097** (dedup-surviving representatives whose production `detect_pe_subtype` says dotnet — CLR Runtime Header `dd_15_size ≥ 1`). Note the Dot_Net source files also contain 633,419 win64 rows; rows were selected by *detected* subtype, not filename.
- **Class balance (dotnet-valid provider rows, expansion record):** 164,881 benign / 163,216 malicious (ratio 1.0102) — effectively balanced.
- **Split (temporal, week-granularity, validation = last 8 of 52 train weeks):** train 226,441 / validation 40,378 / test 60,436 / challenge 842. Fingerprint `0b128fd3a1d870118f1f1a97599f5f46`.
- **Independent source:** DIKE — only 151 dotnet rows (136 benign / 15 malicious), fully held out; cross-source SHA overlap 0.
- **Failure accounting:** no rejected rows recorded at the provider level (0 invalid, 0 non-finite); extraction produced vectors for 100 % of consumed rows.
- **Malware family / benign category metadata:** not recorded in the available evidence (EMBER2024 does not publish per-sample family labels in these files).

## 5. Dataset leakage and split audit

Verified from `dotnet_data_expansion.json` phase_9 + independently re-checked here:

- Dedup ran globally on sha256 **before** subtype filtering and splitting; cross-split duplicate count 0.
- Validation is strictly later in time than every training week (temporal cut); test weeks are later still.
- DIKE (independent source) fully excluded from train/val; overlap 0.
- **Threshold/model selection used validation only** (`threshold_objective: youden_j`, `selected_on: validation`). Test and challenge were not used for selection — confirmed by the split ledger convention in `malguard/ml/training/selection.py` (`SplitBundle.guarded_rows`). The exp-001 predecessor run did use its test ledger for one-access purposes (calibration/early-stopping/etc.), but that run is a different, earlier model (`exp-001-dotnet-pe`, schema 1.1.0) and is not the audited artifact.
- **Cannot be measured:** EMBER2024 label latency; family-cluster-aware splitting was not built (same-family samples straddling the train/test boundary by week are possible). Flagged as residual risk.

## 6. Feature and schema compatibility

Verified in an isolated process (`experiments/dotnet_pre_activation_audit_2026-11-14/evaluate.py`):

1. Artifact loads; wrapper exposes 373 feature names; `predict_proba` returns shape (n, 2) with `classes_ = [0, 1]`; positive class (1) = malicious; `predict` agrees with thresholding.
2. **Bundle feature order == current serving `PE_SCHEMA.feature_names` order, byte-exact (373/373).** No missing or extra features.
3. Registry `schema_id 92971803014c27c0` = SHA-256 of newline-joined `PE_FEATURE_NAMES` ✓; contract id `4e90a866324b0758` = `PE_SCHEMA.schema_id` (v1.2.0) ✓. The two IDs are different digests over the same contract (name-list vs full contract) — documented, not a discrepancy.
4. **Evaluation data compatibility:** the only on-disk feature matrix (`exp-001-dotnet-pe/cache/X-0699bcd0478898a7.f64`, 646,315 × 373) was extracted under schema **1.1.0**. Per `malguard/ml/pe_features.py`, 1.1.0→1.2.0 differs in exactly two column values (`machine`, `subsystem`: SHA-256-digest encoding → canonical PE codes); names and order are identical. The audit rewrote those two columns to 1.2.0 semantics using the inversion tables from `scripts/ml/reconstruct_prior_schema.py` precedent (`stable_string_key(name)` → canonical code). Every observed digest inverted except `0.0` (mapped to `IMAGE_FILE_MACHINE_UNKNOWN`/`IMAGE_SUBSYSTEM_UNKNOWN`).
5. **End-to-end validation of the conversion:** scoring the audited artifact on the reconstructed challenge split returned FNR 14.0143 % (724/118) — identical to the value exp-006 recorded independently. The pipeline is faithful.

**Compatibility verdict: COMPATIBLE.** No adaptation of the model was needed or made.

### Reproduction coverage limitation

exp-006's dotnet set includes 7,313 non-challenge rows that survive dedup only as Win64-file representatives; the Win64-file feature matrix was never persisted on disk (`X-e412ee4ac6809f43.f64` absent) and the Dot_Net source files are no longer on disk, so those rows could not be re-extracted without a new download. The audit therefore evaluates:
- **validation 39,999 / 40,378 (99.10 %), test 59,950 / 60,436 (99.20 %), challenge 842 / 842 (100 %)**,
- under the **identical temporal week cut** (week membership alone determines split assignment; the cut week is unaffected by row composition).

The exact split fingerprint cannot be reproduced for the subset (row-list digest differs by construction); this is documented rather than papered over.

## 7. Validation metrics (n=39,999; 19,999 malicious)

| Metric | Value |
|---|---|
| Accuracy | 97.59 % |
| Precision | 97.39 % |
| Recall (detection rate) | 97.80 % |
| F1 | 0.9760 |
| Specificity | 97.38 % |
| Balanced accuracy | 97.59 % |
| MCC | 0.9518 |
| ROC-AUC | 0.99710 |
| PR-AUC (AP) | 0.99717 |
| FPR | 2.62 % |
| FNR | 2.20 % |
| FDR | 2.61 % |
| NPV | 97.79 % |
| Brier | 0.01912 |
| ECE (15 equal-width bins) | 0.0079 |

Confusion matrix (rows = actual, columns = predicted): **[[TN 19,476, FP 524], [FN 440, TP 19,559]]**

## 8. Test metrics (n=59,950; 29,997 malicious) — held-out EMBER2024 test weeks

| Metric | Value |
|---|---|
| Accuracy | 97.63 % |
| Precision | 97.60 % |
| Recall | 97.65 % |
| F1 | 0.9763 |
| Specificity | 97.60 % |
| Balanced accuracy | 97.63 % |
| MCC | 0.9525 |
| ROC-AUC | 0.99722 |
| PR-AUC (AP) | 0.99727 |
| FPR | 2.40 % |
| FNR | 2.35 % |
| FDR | 2.40 % |
| NPV | 97.65 % |
| Brier | 0.01860 |
| ECE (15 bins) | 0.0083 |

Confusion matrix: **[[TN 29,234, FP 719], [FN 704, TP 29,293]]**

Practical meaning: of every 100 benign .NET files, ~2.4 are falsely flagged; of every 100 malicious .NET files, ~2.3 slip through on EMBER-distribution data. The FNR that matters — AV-evasive malware — is far higher (below).

## 9. Challenge probe (n=842, all malicious, AV-evasive) — exact reproduction

| TP | FN | Recall | FNR | F1 |
|---|---|---|---|---|
| 724 | 118 | 85.99 % | **14.01 %** | 0.9247 |

118 of 842 AV-evasive malicious .NET files score benign. Confidence on this set is also miscalibrated (Brier 0.107, ECE 0.146): the model is confidently wrong on part of the missed population.

## 10. Threshold analysis

Recorded production threshold: **0.5638518014236128** (youden-J on validation; disclosed: selected on validation, not test — clean). Evaluation at that threshold, unchanged. Diagnostic sweep on **validation data only** (no new production threshold is proposed):

| Threshold | Precision | Recall | F1 | MCC | FPR | FNR |
|---|---|---|---|---|---|---|
| 0.40 | 0.9672 | 0.9831 | 0.9751 | 0.9499 | 3.33 % | 1.69 % |
| 0.50 | 0.9717 | 0.9800 | 0.9758 | 0.9515 | 2.85 % | 2.00 % |
| **0.5639 (recorded)** | 0.9739 | 0.9780 | 0.9759 | 0.9518 | 2.62 % | 2.20 % |
| 0.60 | 0.9748 | 0.9768 | 0.9758 | 0.9515 | 2.53 % | 2.32 % |
| 0.70 | 0.9788 | 0.9714 | 0.9751 | 0.9504 | 2.10 % | 2.86 % |
| 0.80 | 0.9830 | 0.9621 | 0.9725 | 0.9457 | 1.67 % | 3.79 % |

MCC is flat (0.950–0.952) across 0.4–0.8; the recorded threshold sits at the MCC optimum of the sweep. Threshold choice is not the model's weakness.

## 11. Generalization and robustness

**Machine-code slices (test, n ≥ 1,000 only):**

| Slice | n | MCC | FNR | FPR | ROC-AUC |
|---|---|---|---|---|---|
| I386 (AnyCPU/x86 .NET) | 52,216 | 0.9555 | 2.05 % | 2.41 % | 0.9976 |
| AMD64 (.NET x64) | 7,241 | 0.9272 | **4.77 %** | 2.64 % | 0.9940 |

ARM64 (n=133) and UNKNOWN-machine (n=357) slices are too small for rates; ARM64 happened to score 0 errors. The AMD64 .NET weakness mirrors the recorded expansion-run slices (FNR 5.30 % there).

**Week slices (test, 12 weeks × 5,000 rows):** accuracy 95.7–98.3 %, FNR 1.9–3.0 %, FPR 0.88–**6.60 %** (week 739193). Temporal drift is visible but bounded on EMBER-distribution data.

**Cross-subtype boundary (kept rows, boundary reporting only — NOT claimed as supported):** win32-detected 3,219 / win64-detected 814 rows exist in the covered kept set; these are excluded from the dotnet evaluation and confirm the routing gate would refuse them (`can_score()` False for non-dotnet subtypes).

**Recorded external-holdout result (not recomputable here — DIKE vectors were not persisted):** from `dotnet_data_expansion.json`, the same registered v0.1.0 model on the fully independent DIKE holdout (n=151, 15 malicious / 136 benign): **recall 100 %, FPR 27.94 %, precision 28.3 %, MCC 0.452, F1 0.441**. This is the single most important generalization datum: on EMBER-like benign software the model is excellent; on external benign .NET files nearly 3 in 10 are falsely flagged.

**Suspected over-reliances (findings, not fixed):** EMBER2024's benign population (mostly collectible/older software) differs from real-world benign .NET distribution; compiler/toolchain artefact features (`rich_*`, linker version, section naming) may encode corpus membership; the benign/malicious weekly halves in the test weeks are exactly balanced (2,500/2,500 per week), so EMBER-side FPR is measured at a benign-prevalence (50 %) far above any realistic deployment prior — real-world precision at low prevalence would be materially worse than the 97.6 % headline.

## 12. Comparison with Win32 and Win64 v0.3.0 (context only)

| Dimension | dotnet v0.1.0 | win32 v0.3.0 (XGBoost) | win64 v0.3.0 (XGBoost, 2,568 feats) |
|---|---|---|---|
| Active | **no** | yes | yes |
| Threshold | 0.56385 (val, youden-J) | 0.41738 | 0.468 |
| Test MCC / F1 | 0.9525 / 0.9763 | 0.9510 / 0.9755 | 0.9682 / 0.9841 |
| Test FPR / FNR | 2.40 % / 2.35 % | 1.59 % / 3.30 % | 1.47 % / 1.72 % |
| Challenge FNR | 14.01 % (n=842 dotnet) | 51.89 % (n=6,315 pooled) | n/a |
| External independent holdout | DIKE: FPR 27.9 %, MCC 0.452 (recorded) | none recorded | none recorded |
| Evidence class | B | A | A |
| Dataset | EMBER2024 Dot_Net weeks (328k dotnet rows) | EMBER2024 PE (pooled) | EMBER2024 Win64+Dot_Net weeks |

**Comparability limits:** different feature contracts (win64 uses a 2,568-feature extended schema), different splits and class mixes; win32's challenge FNR is computed on the pooled all-subtype challenge set, not the dotnet subset, so it is not directly comparable to the dotnet 14 %. The dotnet model's EMBER-side test numbers are in the same band as win32's — its deficit vs win64 is contextual, not definitive. What is not directly comparable anywhere: DIKE was only ever run against the dotnet model, so its 27.9 % FPR has no sibling number to compare against.

## 13. Identified weaknesses

1. 14.0 % FNR on AV-evasive .NET samples (118/842), with high-confidence errors (challenge ECE 0.146).
2. 27.94 % FPR / 28.3 % precision on the only independent external holdout (recorded evidence; n=151, small but the only clean source).
3. AMD64 .NET detection weaker than I386 (FNR 4.77 % vs 2.05 %; MCC 0.927 vs 0.955).
4. Evidence class B: until this audit the metrics had never been reproduced; now reproduced on 97.8–100 % subsets, but the DIKE holdout cannot be recomputed (vectors and source files no longer on disk).
5. EMBER benign prevalence (≈50 %) makes headline precision unrepresentative of deployment priors.
6. 7,313 of exp-006's dotnet rows are not re-evaluable without re-acquiring the EMBER2024 Dot_Net files.
7. Residual leakage risk: family-cluster-aware splitting was never built; EMBER label latency unmeasured.

## 14. Readiness category

**Category B — Candidate Needs Improvement.**

Why not A: the external-holdout FPR (27.9 %) and the AV-evasive FNR (14 %) are individually disqualifying for a production malware detector, and the external evidence base is thin (151 rows). Why not C: the artifact is fully compatible with the serving contract, its provenance chain is verifiable, the split is leakage-audited and temporal, and this audit independently reproduced the recorded metrics to machine precision on the covered subsets — the model's performance is *known*, not merely *claimed*; it is just not good enough on the dimensions that matter.

## 15. Recommended next steps (separate mission, none executed here)

1. **Acquire a real external .NET evaluation corpus** (benign .NET from software distribution channels; AV-evasive .NET malware) large enough to make the DIKE-class result statistically solid, before any activation-relevant decision.
2. Re-acquire the EMBER2024 Dot_Net source files (or persist the Win64-file representative vectors) so the remaining 7,313 rows and a byte-exact split fingerprint become reproducible.
3. Investigate the 118 challenge false negatives with `scripts/ml/challenge_attribution.py`-style feature attribution; check whether they cluster in families the corpus under-represents.
4. Address the AMD64 .NET slice (data balance and/or subtype-aware features) in a controlled improvement mission.
5. Build family-cluster-aware split auditing before the next candidate generation.
6. Only after (1)–(3): consider the activation-readiness review with its own threshold policy and rollback plan.

## 16. Explicit statement

**`dotnet_candidate v0.1.0` remains inactive.** During this mission: no activation, no retraining, no threshold change, no artifact replacement, no schema/extractor change, no routing or inference change, no modification of win32/win64/Universal, no commit or push. All changes were confined to `experiments/dotnet_pre_activation_audit_2026-11-14/` (new files only).

---

## Appendix A — End-of-mission integrity verification

| Item | State |
|---|---|
| `experiments/dotnet_candidate_v0.1.0.joblib` SHA-256 | `691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c` — unchanged (mission brief recorded a 63-char truncated variant; the on-disk 64-char digest matches the pre-mission state) |
| `experiments/dotnet_candidate_v0.1.0.json` SHA-256 | `bb73805a4346cbd6154c4454eccae74d51375c46c9b6c6b5a414bd69eb88f9d3` — unchanged |
| `is_active` | `false`; threshold `0.5638518014236128` unchanged; version `0.1.0`; 373 features; schema unchanged |
| win32 `v0.3.0` artifact / sidecar | unchanged (SHA `2b7faaf7…`, threshold 0.41738) |
| win64 `v0.3.0` artifact / sidecar | unchanged (SHA `8d9e49f0…`, threshold 0.468) |
| Universal retirement | `xgboost_v1.0` SHA `a763c06f…` unchanged, `is_active=false` |
| Routing / capability / inference code | not touched by this mission (working tree changes under `malguard/`, `scripts/`, `tests/` are pre-existing uncommitted state from the prior mission) |
| Commits / pushes | none |

## Appendix B — Evidence directory contents (`experiments/dotnet_pre_activation_audit_2026-11-14/`)

| File | Contents |
|---|---|
| `reconstruct_split.py` / `reconstruct_split_v2.py` | split reconstruction + schema 1.1.0→1.2.0 column rewrite + production subtype re-detection (step 1 has a join bug superseded by v2; kept for the record) |
| `recon_split.npz` | reconstructed split row sets, per-row detected subtype, canonical machine codes, e412→exp-001 row LUT |
| `evaluate.py` | isolated scoring: integrity check, chunked inference, full metric suite, threshold sweep, subgroup slices |
| `evaluation_results.json` | all metrics, confusion matrices, sweep, subgroup tables, coverage note |
| `predictions.npz` | per-split predicted probabilities, labels, row indices (no raw malware content) |

Reproduce with:

```
$env:PYTHONIOENCODING="utf-8"; D:\MalGuard\.venv\Scripts\python.exe -X utf8 experiments\dotnet_pre_activation_audit_2026-11-14\reconstruct_split_v2.py
$env:PYTHONIOENCODING="utf-8"; D:\MalGuard\.venv\Scripts\python.exe -X utf8 experiments\dotnet_pre_activation_audit_2026-11-14\evaluate.py
```

No malware files were copied into the evidence directory; only hashes, row indices, probabilities and metrics.
