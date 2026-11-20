# Win64 Readiness Findings Reconciliation

**Reconciles:** `docs/reports/WIN64_PRODUCTION_ACTIVATION_READINESS_REVIEW.md` (original, unedited, SHA-256 `6fa1b6b9f653fee519b9017143c6ad9bc67d1a934e59d246896b6fdb07fb80d2`, 25,926 bytes)
**Candidate:** `win64_candidate` v0.3.0
**Artifact:** `experiments/win64_candidate_v0.3.0.joblib`, SHA-256 `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa`, 2,036,925 bytes
**Sidecar:** `experiments/win64_candidate_v0.3.0.json`, SHA-256 `66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f`, 95,203 bytes
**Candidate state at reconciliation:** `is_active: false`, `experimental: true`, `experimental_candidate: true`, `activation.auto_activate: false`, `activation.eligible: false` — unchanged
**Reconciliation date:** 2026-11-01
**Final decision:** **CONDITIONALLY READY**

---

## 0. Scope, Method, and Evidence Rules

### 0.1 What this document is

This is an independent, read-only re-derivation of every material factual claim in the original readiness review. It does not activate the candidate, does not retrain it, does not rewrite the original report, and does not modify any artifact, sidecar, dataset, source file, test, configuration, deployment path, or test expectation.

The original report's conclusion is treated as a claim to be tested, not as evidence. Where the original report and an independent reproduction disagree, both values are preserved. Neither is silently dropped, and the more favourable value is never adopted by default.

### 0.2 What was not done

- No model, sidecar, dataset, source, test, or configuration file was written, moved, or deleted.
- No activation flag was changed.
- No formatter, linter autofix, or code generator was run.
- No test expectation was edited to make a test pass.
- No malware was downloaded, generated, unpacked, or executed.
- Nothing was staged, committed, or pushed.
- No `git reset`, `git clean`, or destructive checkout was run.
- The original report was not edited; this is a separate addendum.

### 0.3 Method

1. Captured Git state and SHA-256 of 26 protected files before any work (`recon_before.json`).
2. Read the authoritative records first: dataset manifests, training record, split description, sidecar, frozen score archive.
3. Re-derived counts directly from the corpus and the frozen `win64_v030_test_scores.npz` (119,993 rows) without retraining.
4. Re-ran the two test suites the original report cited, into fresh JUnit XML in a temporary directory.
5. Re-ran the benchmark and parity harness, and independently re-executed the PE analyzer on real system binaries.
6. Inventoried operability evidence (activation, rollback, monitoring, canary, performance baseline) across the repository.
7. Captured Git state and protected hashes again after the work (`recon_after.json`), then again after this report was written (`recon_postwrite.json`).
8. Wrote this report and changed nothing else.

### 0.4 Evidence hierarchy used

Higher tiers govern lower tiers:

1. Dataset manifests and dataset identity records.
2. Training/evaluation records (`training_record.json`, frozen score archive).
3. Saved labels and predictions.
4. Actual model artifact and sidecar.
5. Test sources and JUnit output.
6. Implementation source.
7. Reproducible output from an independent harness.
8. Prior narrative reports (including the original readiness review).

### 0.5 Reproduction harness and conventions

- `$REPO` = `D:\MalGuard`
- `$PY` = `D:\MalGuard\.venv\Scripts\python.exe`
- `$AUD` = `C:\Users\Ibrahim\AppData\Local\Temp\opencode\win64audit`
- `$DATA` = `D:\MalGuard-ResearchData\EMBER2024\Win64`
- Python 3.12.0, `thrember` 0.1.0, `xgboost` 3.3.0.

All harness scripts and JSON outputs live under `$AUD`; none were written into the repository. Scripts named `recon_*` are this reconciliation's; scripts without that prefix are the original audit's artifacts, retained unmodified.

### 0.6 Classification vocabulary

| Label | Meaning |
|---|---|
| **VERIFIED** | Independently reproduced, exactly or to stated precision, from a higher-tier source. |
| **PARTIALLY VERIFIED** | Reproduces only in part, only under a narrower scope, or only with a material qualification. |
| **UNVERIFIED** | Not disproved, but cannot be confirmed with available evidence. |
| **FAILED** | Contradicted by the evidence. |
| **NOT APPLICABLE** | A recommendation, narrative, or out-of-scope statement rather than a factual claim. |

### 0.7 Requirement status for this reconciliation

| Requirement | Status |
|---|---|
| Win64 remains inactive (`is_active: false`, `experimental: true`, `experimental_candidate: true`) | Met — verified before, after, and post-write |
| No artifacts, sidecars, lifecycles, datasets, source, tests, config, or deployment logic changed | Met — 26/26 protected hashes identical |
| Original report not edited | Met — hash identical |
| Separate addendum created | Met — this file |
| Both conflicting values preserved | Met — every disagreement shows original and reproduction |
| No invented numbers or reconstruction from rounded metrics | Met — every number has a harness path |
| Decision is exactly one of the four permitted strings | Met — `CONDITIONALLY READY` |
| Technical and operational readiness separated | Met — see §20 |
| 20 named sections with per-finding fields | Met — §1–§20 |
| Closing confirmed/corrected/superseded/still-unverified ledger | Met — final section |

---

## 1. Executive Summary

The model is technically strong and operationally unprepared. Those are different findings and the original report collapsed them into a single favourable verdict.

The technical evidence is largely sound: the 2,568-column contract is real, the frozen metrics reproduce to the last digit, exact-hash leakage is zero, the inactive gate is enforced end-to-end through a real HTTP upload, and the installed extractor is internally bitwise consistent. The original report is nevertheless wrong on dataset arithmetic, the family denominator, the TLSH characterisation, the ELF lifecycle, two test-table rows, the "no upload test" claim, three benchmark file sizes, the RSS figure, and the meaning of the `schema_id`. It also asserts "No Blockers" one section after listing four missing operational controls.

### F1-01 · Overall readiness verdict
- **Claim:** The candidate is "technically ready for explicit owner activation review" and the audit "confirms technical readiness".
- **Original:** "This audit confirms the `win64_candidate` v0.3.0 model is technically ready for explicit owner activation review."
- **Actual:** Technical model evidence is strong and reproducible. Operational readiness evidence is absent: no Win64-specific activation plan, rollback procedure, monitoring/drift design, canary plan, or performance baseline exists. A production activation decision cannot be made on technical evidence alone, and the original report itself lists those gaps in §14.2 and §17.3 while declaring "No Blockers" in §20.3.
- **Reproduction:** Repository-wide inventory of activation/rollback/monitoring/canary documents; see §14 and §18.
- **Command:** `Get-ChildItem docs -Recurse -File -Include *.md | Select-String -Pattern "rollback|canary|monitor|drift"`; `Get-ChildItem scripts -Recurse -File | Select-String -Pattern "activate|rollback"`
- **Path:** `docs/ml/`, `docs/release/`, `docs/evaluation/`, `scripts/`
- **Reference:** `recon_lifecycle.json`; §14 of this document
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** "Technical readiness" is itself a judgement, not a measurement. This reconciliation can verify the evidence behind it, not the label.

### F1-02 · 2,568-feature EMBER2024 PE contract
- **Claim:** The 2,568-feature contract is correctly implemented.
- **Original:** "**VERIFIED:** All 2568-feature EMBER2024 PE contract correctly implemented"
- **Actual:** The runtime contract has 2,568 unique names; the sidecar has the same 2,568 names in the same order; a real PE produces exactly the contract set after the `ember_pe_` prefix mapping; the analyzer emits 2,964 features (2,568 EMBER + 396 pre-existing).
- **Reproduction:** Loaded `EMBER_PE_SCHEMA` and the sidecar, extracted `C:\Windows\System32\notepad.exe`, compared sets and order.
- **Command:** `$PY $AUD\recon_parity.py`
- **Path:** `malguard/ml/ember_pe_schema.py`, `malguard/ml/ember_pe_features.py`, `malguard/analyzers/pe/analyzer.py`
- **Reference:** `recon_parity.json`
- **Classification:** **VERIFIED**
- **Limitation:** Verifies the installed contract, not that the dataset was generated by the same extractor version (see F6-08).

### F1-03 · Split integrity and TLSH
- **Claim:** "SHA-256 split integrity: 0 test/train overlap, 98 TLSH near-duplicates".
- **Original:** "**VERIFIED:** SHA-256 split integrity: 0 test/train overlap, 98 TLSH near-duplicates"
- **Actual:** Exact SHA-256 overlap is 0. TLSH equality is 97 distinct digests covering 98 test rows. The audit compares *exact TLSH digest equality*, not a TLSH distance threshold, so "near-duplicate" overstates what was measured.
- **Reproduction:** Recomputed SHA sets from train archive members and test files; recomputed TLSH digests from the same records; intersected.
- **Command:** `$PY $AUD\leakage_audit.py`
- **Path:** `$DATA`, `experiments/win64_v030/dataset_identity.json`
- **Reference:** `win64_v030_leakage_audit.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** No distance-based near-duplicate search was performed.

### F1-04 · Family-level leakage percentages
- **Claim:** "Family-level leakage: 98.5% recall for seen families, 96.7% for unseen families".
- **Original:** "**VERIFIED:** Family-level leakage: 98.5% recall for seen families, 96.7% for un[seen families]"
- **Actual:** Both percentages reproduce exactly, but only over the 47,271 malicious test rows that carry a non-null `family`. The remaining 12,729 malicious rows are omitted from the denominator. The train family universe is 1,997 malicious families, not 1,999.
- **Reproduction:** Joined test metadata by SHA, partitioned by `family`, recomputed recall at 0.468 with `>=`.
- **Command:** `$PY $AUD\recon_family_accounting.py`
- **Path:** `$DATA`, `win64_v030_test_scores.npz`
- **Reference:** `recon_family_accounting.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Unattributed rows cannot be assigned to seen/unseen families.

### F1-05 · Routable but never invoked
- **Claim:** The model is routable but the inactive gate prevents invocation.
- **Original:** "The model is **routable but never invoked**—activation requires explicit owner authorization."
- **Actual:** `route_pe()` selects the Win64 candidate for `machine=34404`, `dd_15_size=0`; the production gate refuses it with a withheld-inference message; a spy records zero `predict()`/`predict_proba()` calls on the Win64 candidate during a real HTTP upload.
- **Reproduction:** Ran `test_win64_upload_through_http_gate_blocks_candidate` and `test_win64_feature_extraction_executed`.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py:456`, `:493`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** Only the inactive path can be tested while the candidate is inactive (see F10-07).

---

## 2. Model Identity and Provenance

### F2-01 · Candidate identity and artifact sizes
- **Claim:** Name, version, model type, target, schema, artifact size, sidecar size.
- **Original:** `win64_candidate` v0.3.0, XGBoost (`EmberPEModel`), target `win64`, 2,568-dimensional EMBER2024 PE v3, artifact 2,036,925 bytes, sidecar 95,203 bytes.
- **Actual:** All values match the files on disk and the deserialised `EmberPEModel`. `n_features_in=2568`, `booster_num_features=2568`, threshold 0.468, `best_iteration=531`.
- **Reproduction:** Hashed and measured both files; loaded the artifact and read its attributes.
- **Command:** `$PY $AUD\recon_parity.py`
- **Path:** `experiments/win64_candidate_v0.3.0.joblib`, `experiments/win64_candidate_v0.3.0.json`
- **Reference:** `recon_before.json`, `win64_v030_parity_performance.json`
- **Classification:** **VERIFIED**
- **Limitation:** None material.

### F2-02 · `contract_schema_id` semantics
- **Claim:** `362aac2dd40866ec` is the digest of ordered feature names plus schema properties.
- **Original:** "**Contract Schema ID:** `362aac2dd40866ec` (digest of ordered feature names + schema properties)"
- **Actual:** Correct. `contract_schema_id()` serialises `schema_version`, the feature-name list in vector order, `dtype`, extractor, extractor version, missing-value policy, and preprocessing as compact sorted-key JSON, then takes the first 16 hex characters of SHA-256. The runtime value equals the sidecar value.
- **Reproduction:** Recomputed from `EMBER_PE_SCHEMA` and compared with the sidecar.
- **Command:** `$PY -c "from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA; print(EMBER_PE_SCHEMA.schema_id)"`
- **Path:** `malguard/ml/schema.py:37`, `malguard/ml/ember_pe_schema.py`
- **Reference:** `recon_parity.json`
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F2-03 · `schema_id` is order-independent, not ordered
- **Claim:** `b3c53a162dfdaeb7` is a "digest of ordered feature names only".
- **Original:** "**Feature Schema ID:** `b3c53a162dfdaeb7` (digest of ordered feature names only)"
- **Actual:** The value is correct but the description is wrong. `feature_schema_id()` sorts the names before hashing: `sha256("\n".join(sorted(names)))[:16]`. It is deliberately order-independent and cannot detect a reordered feature list. The ordered-name digest is a different value: `feature_schema_sha256 = f5ca8b049fce626f5229b00f75a8ab5f22d58355ae8fbfc761bfefe38ac42a81` (full 64 hex).
- **Reproduction:** Read `malguard/ml/schema.py`; recomputed sorted-name and ordered-name digests independently; compared both to the sidecar.
- **Command:** `$PY -c "import hashlib,json; n=json.load(open('experiments/win64_candidate_v0.3.0.json',encoding='utf-8-sig'))['feature_names']; print(hashlib.sha256(chr(10).join(sorted(n)).encode()).hexdigest()[:16]); print(hashlib.sha256(chr(10).join(n).encode()).hexdigest())"`
- **Path:** `malguard/ml/schema.py:26`, `experiments/win64_candidate_v0.3.0.json`
- **Reference:** `recon_parity.json`
- **Classification:** **FAILED**
- **Limitation:** This is a wording defect, not a value defect. The sidecar's own `provenance.schema_id_kind` repeats the error: "schema_id is the digest of the ordered feature-name list", which is also false.

### F2-04 · Runtime schema match, feature names, count
- **Claim:** Runtime schema matches; feature names match the contract exactly; count is 2,568.
- **Original:** "**Runtime Schema Match:** ✅ Verified via `EMBER_PE_SCHEMA.schema_id`; **Feature Names:** ✅ Exact match; **Feature Count:** ✅ 2568".
- **Actual:** Runtime `schema_id` `b3c53a162dfdaeb7` equals the sidecar `schema_id`; runtime `names_id` equals it; the sidecar `feature_names` list equals the runtime list element-for-element; all names are unique; the count is 2,568.
- **Reproduction:** Set comparison, order comparison, uniqueness count.
- **Command:** `$PY $AUD\recon_parity.py`
- **Path:** `malguard/ml/ember_pe_schema.py`, `experiments/win64_candidate_v0.3.0.json`
- **Reference:** `recon_parity.json`
- **Classification:** **VERIFIED**
- **Limitation:** Uses the order-insensitive id for identity, so this check alone would not catch a reordering; the separate ordered digest was also compared and matches.

### F2-05 · Training schedule, seed, iteration range
- **Claim:** Train weeks 0–43, validation 44–51, test 52–63; seed 20261031; best iteration 531 of 532.
- **Original:** "Training Dataset: EMBER2024 Win64 (weeks 0-43 for training, 44-51 for validation)"; "Seed: 20261031"; "Best Iteration: 531 (of 532 total, early stopping applied)".
- **Actual:** `training_record.json` and `dataset_identity.json` confirm the week split, seed, `best_iteration=531`, and 532 iterations in `[0, 532)`. The artifact scores with the pinned iteration range.
- **Reproduction:** Read the records; loaded the booster and read `best_iteration`.
- **Command:** `$PY -c "import json; d=json.load(open('experiments/win64_v030/training_record.json',encoding='utf-8')); print(d['seed'], d['best_iteration'])"`
- **Path:** `experiments/win64_v030/training_record.json`, `experiments/win64_candidate_v0.3.0.json`
- **Reference:** `win64_v030_recompute.json`
- **Classification:** **VERIFIED**
- **Limitation:** "Early stopping applied" is a training-record claim; the stopping event itself was not re-executed.

### F2-06 · Threshold is the rounded validation argmax
- **Claim:** Threshold 0.468, chosen on validation weeks 44–51 for maximum MCC.
- **Original:** "**Threshold:** 0.468 (chosen on validation weeks 44-51 for max MCC)".
- **Actual:** The stored threshold 0.468 is a rounded value. Re-scoring all 80,000 unique validation rows gives an exact argmax of `0.4679379165172577` (MCC `0.9701260553158236`; tp 39,373 / fp 568 / tn 39,432 / fn 627). At the stored 0.468 the result is tp 39,372 / fn 628, MCC `0.9701010913643417`, a gap of `2.496395148188224e-05`. The sidecar's validation MCC matches the 0.468 result, so the record is internally consistent. Selection used validation only; no test leakage.
- **Reproduction:** Streamed all 52 train members, deduplicated to 80,000 validation rows, scored with the pinned iteration range, swept thresholds.
- **Command:** `$PY $AUD\recon_validation_threshold.py`
- **Path:** `experiments/win64_v030/training_record.json`, `experiments/win64_candidate_v0.3.0.json`
- **Reference:** `recon_validation_threshold.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** "Max MCC" is true only up to rounding. The exact record value is not the exact argmax, so an exact-equality audit flag (`threshold_matches_record: false`) is expected and not evidence of tampering. A test-argmax threshold would be `0.42` (test MCC `0.968365271884224`), which was correctly not used.

### F2-07 · Feature extractor identity
- **Claim:** Extractor is `thrember.features.PEFeatureExtractor` v0.1.0.
- **Original:** "**Feature Extractor:** `thrember.features.PEFeatureExtractor` v0.1.0".
- **Actual:** The environment reports `thrember 0.1.0`; the analyzer imports that extractor. The record does not pin a build digest.
- **Reproduction:** Read installed package version and import path.
- **Command:** `$PY -c "import importlib.metadata as m; print(m.version('thrember'))"`
- **Path:** `malguard/ml/ember_pe_features.py`
- **Reference:** environment probe
- **Classification:** **VERIFIED**
- **Limitation:** Version equality does not prove the dataset was generated by the same build; no build digest is recorded (see F6-08).

---

## 3. Dataset Integrity and Split Strategy

### F3-01 · Training split arithmetic is wrong
- **Claim:** Training weeks 0–43 contain 440,000 rows and deduplicate to 220,000 unique.
- **Original:** "**Train Weeks:** 0-43 (440,000 rows → 220,000 unique after SHA-256 deduplication)".
- **Actual:** Each of the 52 weekly archive members contains 20,000 rows that are 2× duplicates, so the archive holds 1,040,000 raw lines and 520,000 unique rows. Training weeks 0–43 contribute 440,000 unique rows: 220,000 malicious **and** 220,000 benign. The original's "440,000 → 220,000" conflates the unique total with one class count.
- **Reproduction:** Streamed all 52 members, deduplicated by SHA globally, partitioned by week and label.
- **Command:** `$PY $AUD\recompute_v030.py`
- **Path:** `$DATA\Win64_train.zip`, `experiments/win64_v030/training_record.json`
- **Reference:** `win64_v030_leakage_audit.json`, `win64_v030_recompute.json`
- **Classification:** **FAILED**
- **Limitation:** None; the raw and unique counts are deterministic.

### F3-02 · Validation split arithmetic is wrong
- **Claim:** Validation weeks 44–51 contain 80,000 rows and deduplicate to 40,000 unique.
- **Original:** "**Validation Weeks:** 44-51 (80,000 rows → 40,000 unique)".
- **Actual:** Validation contains 80,000 unique rows: 40,000 malicious and 40,000 benign. The raw count is 160,000. The original again substitutes a per-class count for the unique total.
- **Reproduction:** Same dedup pass, partitioned by week 44–51.
- **Command:** `$PY $AUD\recon_validation_threshold.py`
- **Path:** `$DATA\Win64_train.zip`, `experiments/win64_v030/training_record.json`
- **Reference:** `recon_validation_threshold.json`
- **Classification:** **FAILED**
- **Limitation:** None.

### F3-03 · Test split count
- **Claim:** Test weeks 52–63 contain 240,000 rows and deduplicate to 119,993 unique.
- **Original:** "**Test Weeks:** 52-63 (240,000 rows → 119,993 unique)".
- **Actual:** Exactly 240,000 raw lines across 12 files, exactly 120,007 duplicate lines removed, exactly 119,993 unique rows. Test file SHA-256 values match `dataset_identity.json` for all 12 files.
- **Reproduction:** Read all 12 test files, deduplicated by SHA, compared file hashes.
- **Command:** `$PY $AUD\recompute_v030.py`
- **Path:** `$DATA\*_Win64_test.jsonl`, `experiments/win64_v030/dataset_identity.json`
- **Reference:** `win64_v030_recompute.json`
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F3-04 · Cross-split exact-hash overlap
- **Claim:** Zero SHA-256 duplicates between test and train/validation.
- **Original:** "**Cross-Split Overlap:** ✅ 0 SHA-256 duplicates between test and train/val".
- **Actual:** Zero. Train+validation has 520,000 unique SHAs; test has 119,993 unique SHAs; intersection is empty.
- **Reproduction:** Set intersection of all unique SHAs by split.
- **Command:** `$PY $AUD\leakage_audit.py`
- **Path:** `$DATA`
- **Reference:** `win64_v030_leakage_audit.json`
- **Classification:** **VERIFIED**
- **Limitation:** SHA equality only; near-duplicates are covered separately.

### F3-05 · Intra-test deduplication and label conflicts
- **Claim:** Intra-test duplicates removed, first occurrence retained, zero label conflicts.
- **Original:** "**Deduplication:** ✅ Intra-test duplicates removed (first occurrence label kept)"; "**Label Conflicts:** ✅ 0".
- **Actual:** 120,007 duplicate lines removed; the label-conflict map is empty; no SHA carries two labels. Retaining the first occurrence is consistent with the join used for week metadata.
- **Reproduction:** Grouped by SHA across all 12 files, collected the label set per SHA.
- **Command:** `$PY $AUD\recompute_v030.py`
- **Path:** `$DATA`
- **Reference:** `win64_v030_recompute.json`
- **Classification:** **VERIFIED**
- **Limitation:** "First occurrence" is order-dependent, but because no duplicates conflict, the choice has no effect.

### F3-06 · Test class composition and percentages
- **Claim:** 60,000 malicious (50.00%) and 59,993 benign (50.01%).
- **Original:** "**Malicious:** 60,000 (50.00%)"; "**Benign:** 59,993 (50.01%)".
- **Actual:** Counts are correct. Percentages are not: 60,000 / 119,993 = 50.0029%, and 59,993 / 119,993 = 49.9971%. The benign figure is below 50%, not above it, and the two printed percentages sum to 100.01%.
- **Reproduction:** Integer counts from the frozen archive; division.
- **Command:** `$PY -c "print(60000/119993*100, 59993/119993*100)"`
- **Path:** `win64_v030_test_scores.npz`
- **Reference:** `recon_metrics.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Rounding does not explain the direction error in the benign percentage.

### F3-07 · Week distribution is not exactly 10,000
- **Claim:** "**Week Distribution:** 10,000 rows per week (52-63)".
- **Original:** "**Week Distribution:** 10,000 rows per week (52-63)".
- **Actual:** Unique rows per week are 52: 10,000; 53: 10,000; 54: **9,997**; 55: **9,999**; 56: **9,999**; 57: 10,000; 58: 10,000; 59: 10,000; 60: 10,000; 61: **9,999**; 62: 10,000; 63: **9,999**. Five weeks are short.
- **Reproduction:** Counted unique SHAs per `week_id` after global dedup.
- **Command:** `$PY -c "import json; print(json.load(open(r'$AUD\win64_v030_recompute.json'))['week_counts'])"`
- **Path:** `$DATA`
- **Reference:** `win64_v030_recompute.json`
- **Classification:** **FAILED**
- **Limitation:** None.

### F3-08 · "No missing values" in the test set
- **Claim:** No missing values in the test set.
- **Original:** "**Missing Values:** ✅ None in test set (contract requires all 2568 features)".
- **Actual:** Not independently established. This reconciliation verified that all 119,993 rows parse, that every row has a label and SHA, and that scored vectors are finite. It did not scan all 2,568 feature keys in all 119,993 raw records for absence or nulls.
- **Reproduction:** Not performed at full feature width.
- **Command:** N/A — see limitation
- **Path:** `$DATA`
- **Reference:** none produced
- **Classification:** **UNVERIFIED**
- **Limitation:** A full missing-value scan is feasible but was outside the reconciliation's necessary scope; the training pipeline's contract enforcement implies, but does not prove, completeness.

### F3-09 · "All features float32"
- **Claim:** All features are float32 as expected.
- **Original:** "**Feature Range:** ✅ All features float32 as expected".
- **Actual:** Not independently established. Raw JSON carries numbers, not a declared dtype; the schema declares `float32`, and the scorer casts to float64 internally. No per-row dtype audit was performed.
- **Reproduction:** Not performed.
- **Command:** N/A
- **Path:** `malguard/ml/ember_pe_schema.py`
- **Reference:** none produced
- **Classification:** **UNVERIFIED**
- **Limitation:** Conflates the schema's declared dtype with the stored representation.

### F3-10 · Test hashes unique and matching the manifest
- **Claim:** All 119,993 test hashes are unique and match the dataset manifest.
- **Original:** "**SHA-256 Hashes:** ✅ All 119,993 test hashes unique and match dataset manifest".
- **Actual:** Uniqueness is verified (119,993 unique). The manifest records 12 *file-level* SHA-256 values, all of which match the files on disk. The manifest does not enumerate per-row hashes, so "all 119,993 hashes match the manifest" cannot be true in the literal sense.
- **Reproduction:** Counted unique SHAs; recomputed the 12 file hashes and compared with `dataset_identity.json`.
- **Command:** `$PY $AUD\recompute_v030.py`
- **Path:** `experiments/win64_v030/dataset_identity.json`
- **Reference:** `win64_v030_recompute.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Per-row provenance is via the file hash plus the corpus digest, not a per-row manifest entry.

---

## 4. Performance Metrics and Threshold Analysis

### F4-01 · Test metrics table
- **Claim:** MCC, ROC-AUC, AP, F1, precision, recall, FPR, FNR, TP/FP/TN/FN.
- **Original:** MCC 0.9681512128514665; ROC-AUC 0.9984550622572633; AP 0.9986257606548399; F1 0.9840549357942078; precision 0.9852963290948888; recall 0.9828166666666667; FPR 0.0146683779774307; FNR 0.01718333333333333; TP 58,969; FP 880; TN 59,113; FN 1,031.
- **Actual:** Every value reproduces exactly from the frozen scores at threshold 0.468 with `>=`. Additional reproduced values: specificity 0.9853316220225693, accuracy 0.9840740709874742, NPV 0.9828578079276403. Using `>` instead of `>=` changes zero rows.
- **Reproduction:** Loaded `scores`, `labels`, `shas`; computed the confusion matrix and derived metrics; computed rank-based ROC-AUC and average precision.
- **Command:** `$PY $AUD\recon_metrics.py`
- **Path:** `$AUD\win64_v030_test_scores.npz`
- **Reference:** `recon_metrics.json`
- **Classification:** **VERIFIED**
- **Limitation:** Scores are precomputed by the original audit; this reconciliation re-derived the metrics but did not re-run inference over all 119,993 raw records (spot parity was checked separately).

### F4-02 · False-positive-budget table is method-dependent
- **Claim:** The "Required Threshold" for each FP budget and the resulting FN/FNR/TPR.
- **Original:** ≤1: 0.9996, FN 18,939, 31.57%; ≤10: 0.9969, FN 10,213, 17.02%; ≤100: 0.9633, FN 4,350, 7.25%; ≤500: 0.6858, FN 1,622, 2.70%; ≤1000: 0.4129, FN 908, 1.51%.
- **Actual:** The original numbers reproduce exactly under one specific method: set the threshold equal to the score of the budget-th highest-scoring benign file (the most conservative boundary that still yields exactly `budget` false positives). They do **not** reproduce under the natural "smallest threshold that still meets the budget" method, which is more inclusive:

| Budget | Original (conservative) | Independent (most inclusive) |
|---|---|---|
| ≤1 | 0.9995929599, fp 1, tp 41,061, fn 18,939, fnr 31.565% | **0.9994332194**, fp 1, tp 42,800, fn 17,200, fnr 28.667% |
| ≤10 | 0.9969108701, fp 10, tp 49,787, fn 10,213, fnr 17.022% | **0.9967347980**, fp 10, tp 49,981, fn 10,019, fnr 16.698% |
| ≤100 | 0.9632980227, fp 100, tp 55,650, fn 4,350, fnr 7.250% | **0.9631845355**, fp 100, tp 55,655, fn 4,345, fnr 7.242% |
| ≤250 | not reported | **0.8674241304**, fp 250, tp 57,379, fn 2,621, fnr 4.368% |
| ≤500 | 0.6857806444, fp 500, tp 58,378, fn 1,622, fnr 2.703% | 0.6857806444 (same) |
| ≤1000 | 0.4128534794, fp 1,000, tp 59,092, fn 908, fnr 1.513% | 0.4128534794 (same) |

- **Reproduction:** Applied both definitions independently to the frozen scores; preserved both.
- **Command:** `$PY $AUD\recon_metrics.py`
- **Path:** `$AUD\win64_v030_test_scores.npz`
- **Reference:** `recon_metrics.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** The table is arithmetically correct but the column label "Required Threshold" is misleading; at budgets 1, 10, 100, and 250 a substantially lower threshold also satisfies the constraint. The original also omits the ≤250 row.

### F4-03 · Per-week MCC range and floor
- **Claim:** MCC range 0.9640–0.9762; all weeks above 0.96; no week degrades significantly.
- **Original:** "**MCC Range:** 0.9640–0.9762"; "**All Weeks:** MCC > 0.96"; "**No Week Shows Significant Degradation**".
- **Actual:** Range is `0.9640001890048765`–`0.9761992055689821`; all 12 weeks exceed 0.96. Week-by-week MCC: 52 0.966403; 53 0.968420; 54 0.966222; 55 0.964000; 56 0.965799; 57 0.970801; 58 0.967409; 59 0.965406; 60 0.973600; 61 0.976199; 62 0.968001; 63 0.965603.
- **Reproduction:** Joined week metadata by SHA for all unique rows; computed per-week confusion matrices.
- **Command:** `$PY $AUD\recon_metrics.py`
- **Path:** `$AUD\win64_v030_test_scores.npz`, `$DATA`
- **Reference:** `recon_metrics.json`
- **Classification:** **VERIFIED**
- **Limitation:** "No significant degradation" is an interpretive claim with no pre-declared significance test or reference baseline; only the numeric range is verified.

---

## 5. Data Leakage and Cross-Split Analysis

### F5-01 · Exact SHA-256 overlap
- **Claim:** Zero exact test/train+validation SHA-256 overlap.
- **Original:** "**Test vs Train+Val SHA-256 Overlap:** ✅ 0 (exact matches)".
- **Actual:** Zero. 520,000 unique train+validation SHAs, 119,993 unique test SHAs, empty intersection.
- **Reproduction:** Set intersection after global dedup.
- **Command:** `$PY $AUD\leakage_audit.py`
- **Path:** `$DATA`
- **Reference:** `win64_v030_leakage_audit.json`
- **Classification:** **VERIFIED**
- **Limitation:** Exact bytes only.

### F5-02 · TLSH universe sizes
- **Claim:** 519,501 distinct train TLSH digests and 119,969 distinct test digests.
- **Original:** "**Train TLSH Distinct:** 519,501"; "**Test TLSH Distinct:** 119,969".
- **Actual:** Both values reproduce. 499 train+validation rows share a digest with another row, and 24 test rows do; the universe sizes are distinct-digest counts, not row counts.
- **Reproduction:** Recomputed TLSH digests from the same records and counted distinct values per split.
- **Command:** `$PY $AUD\leakage_audit.py`
- **Path:** `$DATA`
- **Reference:** `win64_v030_leakage_audit.json`
- **Classification:** **VERIFIED**
- **Limitation:** TLSH here is exact-digest equality, not a distance threshold.

### F5-03 · "98 TLSH near-duplicates" wording
- **Claim:** 98 TLSH near-duplicate rows, 0.08% of the test set.
- **Original:** "**Exact TLSH Overlap:** 98 rows (0.08% of test set)"; §1 calls them "98 TLSH near-duplicates".
- **Actual:** 98 test rows match a train+validation digest exactly; those 98 rows share 97 distinct digests (one digest occurs twice in test). 98 / 119,993 = 0.0817%. Because the test is exact digest equality, "near-duplicate" is not what was measured; no TLSH distance was computed.
- **Reproduction:** Intersected exact digests; counted rows and distinct digests; checked duplicate multiplicity.
- **Command:** `$PY -c "import json; r=json.load(open(r'$AUD\win64_v030_leakage_detail.json'))['tlsh_overlap_detail']; print(len(r), len({x['sha256'] for x in r}))"`
- **Path:** `win64_v030_leakage_detail.json`
- **Reference:** `win64_v030_leakage_detail.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** A true near-duplicate analysis could find more, not fewer, overlaps.

### F5-04 · MCC change after TLSH exclusion
- **Claim:** Excluding TLSH overlaps moves MCC from 0.96815 to 0.96816.
- **Original:** "**Impact:** Minimal (MCC change: 0.96815 → 0.96816)".
- **Actual:** Exactly `0.9681512128514665` → `0.9681585560542861` on 119,895 rows (98 excluded). The direction and magnitude reproduce.
- **Reproduction:** Removed the 98 overlap rows and recomputed MCC.
- **Command:** `$PY -c "import json; print(json.load(open(r'$AUD\win64_v030_metric_sensitivity.json'))['excluding_tlsh_cross_split']['mcc'])"`
- **Path:** `win64_v030_metric_sensitivity.json`
- **Reference:** `win64_v030_metric_sensitivity.json`
- **Classification:** **VERIFIED**
- **Limitation:** The exclusion is a sensitivity check, not a corrected headline metric.

### F5-05 · Train family count is 1,997 malicious, not 1,999
- **Claim:** 1,999 distinct malicious families in train+validation.
- **Original:** "**Distinct Malicious Families in Train+Val:** 1,999".
- **Actual:** There are 1,999 distinct family strings across all train+validation rows, but only 1,997 occur on malicious rows; 2 occur only on benign rows. The malicious-family universe is 1,997.
- **Reproduction:** Collected the family universe by label; counted malicious-only strings.
- **Command:** `$PY $AUD\recon_family_accounting.py`
- **Path:** `$DATA`, `$AUD\recon_family_accounting.json`
- **Reference:** `recon_family_accounting.json`, `win64_v030_leakage_audit.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** The 2-row difference has no effect on seen/unseen recall, because matching is performed on test malicious rows.

### F5-06 · Test family count and overlap share
- **Claim:** 1,082 distinct test families; 897 overlap (83.0%).
- **Original:** "**Distinct Malicious Families in Test:** 1,082"; "**Test Families with Train+Val Overlap:** 897 (83.0%)".
- **Actual:** Among the 47,271 attributed malicious test rows there are 1,082 distinct families; 897 also appear in train+validation = 82.902%, which rounds to 82.9%, not 83.0%. The other 185 families are unseen.
- **Reproduction:** Set intersection on normalised family strings.
- **Command:** `$PY $AUD\recon_family_accounting.py`
- **Path:** `$AUD\recon_family_accounting.json`
- **Reference:** `recon_family_accounting.json`
- **Classification:** **VERIFIED**
- **Limitation:** "83.0%" is a rounding misstatement; the count is right.

### F5-07 · Seen-family recall
- **Claim:** 46,046 seen-family rows, 45,366 detected, 98.52%.
- **Original:** "**Malicious Test Rows with Seen Family:** 46,046"; "**Seen Family Recall:** ✅ 98.52% (45,366/46,046 detected)".
- **Actual:** Exactly 46,046 rows, 45,366 detected at 0.468 with `>=`, 680 false negatives, recall `0.9852321591452026`.
- **Reproduction:** Partition by family membership; count scores at or above threshold.
- **Command:** `$PY $AUD\recon_family_accounting.py`
- **Path:** `$AUD\win64_v030_test_scores.npz`
- **Reference:** `recon_family_accounting.json`
- **Classification:** **VERIFIED**
- **Limitation:** Applies only to rows with a family string.

### F5-08 · Unseen-family recall
- **Claim:** 1,225 unseen-family rows, 1,184 detected, 96.65%.
- **Original:** "**Unseen Family Recall:** ✅ 96.65% (1,184/1,225 detected)".
- **Actual:** Exactly 1,225 rows, 1,184 detected, 41 false negatives, recall `0.966530612244898`.
- **Reproduction:** Same partition.
- **Command:** `$PY $AUD\recon_family_accounting.py`
- **Path:** `$AUD\win64_v030_test_scores.npz`
- **Reference:** `recon_family_accounting.json`
- **Classification:** **VERIFIED**
- **Limitation:** The denominator is 1,225 attributed rows, not all unseen malicious behaviour.

### F5-09 · The 12,729-row family gap is omitted
- **Claim:** The family analysis is presented as covering test malicious rows.
- **Original:** §5.3 lists 46,046 + 1,225 as the seen/unseen partition of "malicious test rows" and never mentions an unattributed remainder; §1 summarises "98.5% recall for seen families, 96.7% for unseen families" as if complete.
- **Actual:** 60,000 malicious test rows − 47,271 rows with a non-null `family` = **12,729 rows with `family: null`**. These rows are unattributed, not excluded and not mislabeled. Their detection at 0.468 is 12,419 / 12,729 = 97.56% (310 FN). The full partition ties exactly:

  | Partition | Malicious rows | Detected | FN | Recall |
  |---|---|---|---|---|
  | Seen family | 46,046 | 45,366 | 680 | 98.52% |
  | Unseen family | 1,225 | 1,184 | 41 | 96.65% |
  | No family (null) | 12,729 | 12,419 | 310 | 97.56% |
  | **Total** | **60,000** | **58,969** | **1,031** | **98.28%** |

  Totals reconcile with the confusion matrix: 45,366 + 1,184 + 12,419 = 58,969 TP; 680 + 41 + 310 = 1,031 FN.
- **Reproduction:** Joined `family` by SHA for every unique test row; partitioned malicious rows three ways; summed.
- **Command:** `$PY $AUD\recon_family_accounting.py`
- **Path:** `$AUD\win64_v030_test_scores.npz`, `$DATA`
- **Reference:** `recon_family_accounting.json`
- **Classification:** **FAILED** as an implicit completeness claim; the three partition percentages are **VERIFIED**
- **Limitation:** Null-family rows cannot be assigned to seen or unseen; the split between them is unknowable from this dataset.

### F5-10 · Malicious rows with zero detection history
- **Claim:** No malicious test row has `detection_ratio = 0`.
- **Original:** "**Test Label=1 with Detection Ratio=0:** ✅ 0 (all malicious samples have some detection history)".
- **Actual:** Zero among 119,993 unique rows, and zero raw records as well. All 60,000 malicious rows have a non-empty, non-zero detection ratio.
- **Reproduction:** Deduplicated by SHA; parsed `num/den`; counted label-1 rows with numerator 0.
- **Command:** `$PY $AUD\recon_detection_ratio.py`
- **Path:** `$DATA`
- **Reference:** `recon_detection_ratio.json`
- **Classification:** **VERIFIED**
- **Limitation:** Verifies the field, not that the historical detections were correct.

### F5-11 · Benign rows with positive detection history
- **Claim:** 12 benign rows have `detection_ratio > 0` (0.01%).
- **Original:** "**Test Label=0 with Detection Ratio>0:** 12 rows (0.01%)".
- **Actual:** Exactly 12 unique rows (0.0100%). Ratios are 1/72–1/74. Four have model scores at or above 0.468: 0.5133096575737 (family `killdisk`), 0.8397216796875, 0.8847882151603699, 0.8111555576324463. Two rows have families (`killdisk`, `revenge`); ten are null.
- **Reproduction:** Deduplicated by SHA; joined scores; filtered label 0 with positive numerator.
- **Command:** `$PY $AUD\recon_detection_ratio.py`; `$PY $AUD\leakage_detail.py`
- **Path:** `$DATA`, `win64_v030_leakage_detail.json`
- **Reference:** `recon_detection_ratio.json`, `win64_v030_leakage_detail.json`
- **Classification:** **VERIFIED**
- **Limitation:** The count is exact; the interpretation is not.

### F5-12 · "Likely historical false positives, not label errors"
- **Claim:** The 12 detection-positive benign rows "likely represent false positives in historical detection, not label errors".
- **Original:** "**Interpretation:** These likely represent false positives in historical detection, not label errors".
- **Actual:** Unproven. The evidence shows only that 12 label-0 rows have a positive historical detection ratio and that 4 of them also score above the model threshold. No independent label adjudication, sample review, or ground-truth source was consulted. The alternative explanation — label noise in the benign class — is not excluded.
- **Reproduction:** None possible from feature rows alone; no raw samples were available or used.
- **Command:** N/A
- **Path:** `$DATA`
- **Reference:** `recon_detection_ratio.json`
- **Classification:** **UNVERIFIED**
- **Limitation:** Resolving this would require sample access and review, both out of scope.

---

## 6. Feature Extraction and Runtime Parity

### F6-01 · Training and runtime extraction paths exist as described
- **Claim:** Training uses `raw_record_to_vector()` → `process_raw_features()`; runtime uses `extract_ember_pe_features()` → `feature_vector()`.
- **Original:** §6.1 lists exactly those call chains.
- **Actual:** The source contains those functions and call chains; the training record's feature contract matches the runtime contract.
- **Reproduction:** Read `malguard/ml/ember_pe_features.py` and the training script.
- **Command:** `Select-String -Path malguard\ml\ember_pe_features.py -Pattern "def raw_record_to_vector|def extract_ember_pe_features|process_raw_features|feature_vector"`
- **Path:** `malguard/ml/ember_pe_features.py`, `scripts/training/train_win64_v030.py`
- **Reference:** source read
- **Classification:** **VERIFIED**
- **Limitation:** Path existence is not parity; parity is F6-02.

### F6-02 · Bitwise parity on real PE files
- **Claim:** Exact 2,568-dimensional vector equality on real PE files, max abs diff 0.0.
- **Original:** "**Parity Verification:** ✅ Exact 2568-dim vector equality on real PE files".
- **Actual:** For `notepad.exe`, `shell32.dll`, and `kernel32.dll`, the raw-record path, the raw-to-vector path, and the byte-extraction path produce bitwise-equal 2,568-vectors; max absolute difference 0.0; zero mismatch positions. All three classify as `PESubtype.WIN64` with machine 34404 and `dd_15_size` 0.0.
- **Reproduction:** Extracted bytes and raw features for each file in one process, compared arrays exactly.
- **Command:** `$PY $AUD\recon_parity.py`
- **Path:** `C:\Windows\System32\notepad.exe`, `shell32.dll`, `kernel32.dll`
- **Reference:** `recon_parity.json`, `win64_v030_parity_performance.json`
- **Classification:** **VERIFIED**
- **Limitation:** This is parity between two code paths using the *installed* extractor. It is not parity with the extractor version that generated the training dataset (F6-08).

### F6-03 · Parity table values
- **Claim:** notepad 1,075; shell32 1,646; kernel32 1,676; synthetic 63 nonzero features; all equal.
- **Original:** Table in §6.2.
- **Actual:** 1,075 / 1,646 / 1,676 / 63 reproduce exactly. The first three are bitwise-equal; the synthetic row has no byte-extraction comparison (`runtime_vs_bytes_bitwise_equal: null`), because the fixture exists only as an in-memory raw record.
- **Reproduction:** Read `win64_v030_parity_performance.json`; recounted nonzero features from the extracted vectors.
- **Command:** `$PY -c "import json; d=json.load(open(r'$AUD\win64_v030_parity_performance.json')); [print(p['path'],p['nonzero_features'],p['runtime_vs_bytes_bitwise_equal']) for p in d['parity']]"`
- **Path:** `win64_v030_parity_performance.json`
- **Reference:** `win64_v030_parity_performance.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** The synthetic row's "✅ True" column overstates what was compared; it validates the raw path only.

### F6-04 · PE analyzer integration and feature merge
- **Claim:** 2,568 WIN64 features + 396 universal features = 2,964 total.
- **Original:** "**Feature Merge:** ✅ 2,568 WIN64 features + 396 universal features = 2,964 total".
- **Actual:** 2,964 keys, of which exactly 2,568 are the EMBER contract (prefixed `ember_pe_`) and 396 are pre-existing analyzer features. The EMBER set equals the contract set exactly.
- **Reproduction:** Ran `PEAnalyzer.extract_features()` on a real PE and partitioned keys.
- **Command:** `$PY -c "from malguard.analyzers.pe.analyzer import PEAnalyzer; ..."`
- **Path:** `malguard/analyzers/pe/analyzer.py`
- **Reference:** `recon_parity.json`
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F6-05 · Extraction trigger
- **Claim:** Extraction runs only for confirmed WIN64 (`machine=34404`, `dd_15_size=0`).
- **Original:** "**Extraction Trigger:** Only for confirmed WIN64 subtype (machine=34404, dd_15_size=0)".
- **Actual:** All three real system PEs are classified WIN64 with machine 34404 and `dd_15_size` 0.0. The integration suite also asserts Win64 features are *not* extracted for Win32 or ELF uploads.
- **Reproduction:** Subtype detection on the three files; ran `test_win64_features_not_extracted_for_win32` and `..._for_elf`.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py:566`, `:620`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** Tests use synthetic Win32/ELF fixtures.

### F6-06 · Graceful PE-contract extraction failure
- **Claim:** PE contract extraction fails gracefully with no schema crash.
- **Original:** "**Fallback:** ✅ PE contract extraction fails gracefully (no schema crash)".
- **Actual:** The integration suite proves that a schema mismatch is rejected before model loading (`test_schema_mismatch_rejected_before_model`) and that registry lookup failure is safe. No test was found that forces the *EMBER PE contract extractor itself* to fail inside the analyzer and asserts fallback. The claim is plausible but not directly demonstrated.
- **Reproduction:** Read test names and bodies; searched for extraction-failure injection.
- **Command:** `Select-String -Path tests\integration\test_win64_in_process_integration.py -Pattern "def test_"`
- **Path:** `tests/integration/test_win64_in_process_integration.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Adjacent failure modes are tested; the exact failure mode claimed is not.

### F6-07 · Installed-extractor internal parity
- **Claim:** Training and runtime extraction are identical.
- **Original:** "**Parity Verification:** ✅ Exact 2568-dim vector equality".
- **Actual:** Parity holds between the raw-record path and the byte path when both run the installed extractor. It does not prove parity with the extractor build used to produce the dataset rows, because the dataset ships pre-extracted raw groups and no saved bytes are paired with a training row.
- **Reproduction:** See F6-02; additionally checked that the dataset has no byte blobs.
- **Command:** `$PY $AUD\recon_parity.py`
- **Path:** `$DATA`, `malguard/ml/ember_pe_features.py`
- **Reference:** `recon_parity.json`
- **Classification:** **VERIFIED** for internal parity; the cross-version implication is **UNVERIFIED**
- **Limitation:** Cross-version parity cannot be proven with the artifacts shipped in-repo or on disk.

### F6-08 · Cross-version parity with the dataset-generation extractor
- **Claim:** Implied by the "training vs runtime parity" heading that the runtime extractor reproduces the training features.
- **Original:** Section heading and framing.
- **Actual:** Unproven. The corpus contains EMBER raw feature groups, not the original PE bytes, and no training row is paired with bytes that could be re-extracted with the installed `thrember` build. Version equality in the environment (`thrember 0.1.0`) is necessary but not sufficient, since dataset generation occurred upstream.
- **Reproduction:** Attempted; blocked by absent byte payloads.
- **Command:** N/A
- **Path:** `$DATA`
- **Reference:** none
- **Classification:** **UNVERIFIED**
- **Limitation:** Structural, not fixable by re-running the harness.

---

## 7. Model Loading and Performance Benchmarks

### F7-01 · Load time
- **Claim:** Median load time 42.86 ms over 3 repeats.
- **Original:** "**Load Time:** 42.86 ms median (3 repeats)".
- **Actual:** Samples 87.546, 42.862, 42.509 ms; median 42.862 ms. The maximum is an outlier but the median reproduces.
- **Reproduction:** Read the benchmark artifact; reloaded the model in a fresh process.
- **Command:** `$PY $AUD\parity_performance.py`
- **Path:** `win64_v030_parity_performance.json`
- **Reference:** `win64_v030_parity_performance.json`
- **Classification:** **VERIFIED**
- **Limitation:** Three samples is too few for a performance baseline (F14-05).

### F7-02 · tracemalloc peak
- **Claim:** Peak memory 13.5 MB by tracemalloc.
- **Original:** "**Peak Memory:** 13.5 MB (tracemalloc)".
- **Actual:** 13,531,511 bytes = 12.91 MiB (13.53 MB decimal). The figure is correct; the unit label is loose.
- **Reproduction:** Read the artifact field and converted.
- **Command:** `$PY -c "print(13531511/1024/1024, 13531511/1e6)"`
- **Path:** `win64_v030_parity_performance.json`
- **Reference:** `win64_v030_parity_performance.json`
- **Classification:** **VERIFIED**
- **Limitation:** Unit convention only.

### F7-03 · RSS delta is wrong
- **Claim:** RSS delta +13.5 MB.
- **Original:** "**RSS Delta:** +13.5 MB".
- **Actual:** The recorded RSS delta is 23,695,360 bytes = 22.60 MiB (23.70 MB decimal), not 13.5 MB. The original appears to have copied the tracemalloc peak into the RSS field.
- **Reproduction:** Read `rss_delta_bytes` from the benchmark artifact.
- **Command:** `$PY -c "import json; print(json.load(open(r'$AUD\win64_v030_parity_performance.json'))['performance']['model_load']['rss_delta_bytes'])"`
- **Path:** `win64_v030_parity_performance.json`
- **Reference:** `win64_v030_parity_performance.json`
- **Classification:** **FAILED**
- **Limitation:** Neither measurement is a production memory ceiling; RSS deltas are allocator-dependent.

### F7-04 · Batch inference latency
- **Claim:** 0.752 / 4.808 / 37.555 / 345.069 ms for batches of 1 / 100 / 1,000 / 10,000; per-row and rows/sec as tabulated.
- **Original:** §7.2 table.
- **Actual:** All medians reproduce; per-row microseconds and rows/second reproduce within rounding (1,329.8; 20,798.7; 26,627.6; 28,979.7 rows/s). The 10,000-row batch has only two samples.
- **Reproduction:** Read the benchmark artifact.
- **Command:** `$PY -c "import json; print(json.load(open(r'$AUD\win64_v030_parity_performance.json'))['performance'])"`
- **Path:** `win64_v030_parity_performance.json`
- **Reference:** `win64_v030_parity_performance.json`
- **Classification:** **VERIFIED**
- **Limitation:** One process, one machine, no concurrency, no sustained load.

### F7-05 · Benchmark file sizes are all wrong
- **Claim:** notepad ~100 KB; shell32 ~1.5 MB; kernel32 ~2.0 MB.
- **Original:** §7.3 table.
- **Actual:** notepad.exe = 364,544 bytes (356.0 KiB / 0.348 MiB); shell32.dll = 8,806,864 bytes (8,600.5 KiB / 8.40 MiB); kernel32.dll = 815,456 bytes (796.3 KiB / 0.778 MiB). The original's sizes are not close under any decimal/binary convention; notably kernel32 is smaller than shell32 by an order of magnitude, while the original prints it as larger.
- **Reproduction:** `Get-Item` on the three files; cross-checked against the benchmark artifact's `bytes` fields.
- **Command:** `(Get-Item C:\Windows\System32\notepad.exe).Length`
- **Path:** `C:\Windows\System32\notepad.exe`, `shell32.dll`, `kernel32.dll`
- **Reference:** `win64_v030_parity_performance.json`
- **Classification:** **FAILED**
- **Limitation:** The latency values themselves are unaffected.

### F7-06 · Full analyzer latency
- **Claim:** 279.6 ms, 6,648.6 ms, 1,109.6 ms for the three files.
- **Original:** §7.4 table.
- **Actual:** Medians 279.606 / 6,648.575 / 1,109.561 ms; vector size 2,964 and `has_win64_ember: true` for all three.
- **Reproduction:** Read the benchmark artifact; independently re-ran `PEAnalyzer.extract_features`.
- **Command:** `$PY $AUD\recon_parity.py`
- **Path:** `win64_v030_parity_performance.json`
- **Reference:** `recon_parity.json`
- **Classification:** **VERIFIED**
- **Limitation:** Shell32's 6.65 s tail is a material operational fact that the original reports without comment.

### F7-07 · Throughput figures
- **Claim:** 2.27 / 1.91 / 1.42 MB/s extraction throughput.
- **Original:** §7.3 throughput column.
- **Actual:** These are the recorded `mb_per_second` values and are arithmetically consistent with bytes and medians using decimal MB. They are not monotonic with file size, because extraction cost is feature-driven, not byte-rate-driven.
- **Reproduction:** Recomputed bytes / median seconds / 1e6.
- **Command:** `$PY -c "print(364544/0.160756/1e6, 8806864/4.61551/1e6, 815456/0.572562/1e6)"`
- **Path:** `win64_v030_parity_performance.json`
- **Reference:** `win64_v030_parity_performance.json`
- **Classification:** **VERIFIED**
- **Limitation:** Single-process medians; throughput is not a capacity plan.

---

## 8. Activation Safety and Metadata Integrity

### F8-01 · Strict boolean parsing
- **Claim:** `parse_is_active()` accepts only JSON booleans; missing → false; invalid types raise `InvalidActivationMetadata`.
- **Original:** §8.1.
- **Actual:** The implementation and 71 dedicated unit tests cover true/false, missing, strings, integers, floats, null, lists, dictionaries, and conflicting experimental flags. All 71 pass.
- **Reproduction:** Read `malguard/ml/capability.py`; ran the strict-activation suite.
- **Command:** `$PY -m pytest tests/unit/test_ml/test_strict_activation_boolean.py -q`
- **Path:** `malguard/ml/capability.py`, `tests/unit/test_ml/test_strict_activation_boolean.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** Passing tests describe the implemented parser; they do not prove every future caller uses it (F13-01).

### F8-02 · Test count for activation parsing
- **Claim:** 71 unit tests cover activation edge cases.
- **Original:** "**Test Coverage:** ✅ 71 unit tests".
- **Actual:** Exactly 71 collected and passed in `test_strict_activation_boolean.py`.
- **Reproduction:** Fresh JUnit run.
- **Command:** `$PY -m pytest tests/unit/test_ml/test_strict_activation_boolean.py --junitxml=$AUD\recon_junit_232.xml`
- **Path:** `tests/unit/test_ml/test_strict_activation_boolean.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F8-03 · Experimental flag normalisation
- **Claim:** Both `experimental` and `experimental_candidate` are checked; inconsistent values are rejected.
- **Original:** §8.2.
- **Actual:** The parser checks both fields and rejects disagreement; the suite includes explicit conflict cases. The Win64 sidecar sets both true.
- **Reproduction:** Read parser; ran suite.
- **Command:** `$PY -m pytest tests/unit/test_ml/test_strict_activation_boolean.py -q`
- **Path:** `malguard/ml/capability.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** None material.

### F8-04 · Win64 activation state
- **Claim:** Win64 candidate is `is_active: false`, `experimental: true`, `experimental_candidate: true`.
- **Original:** §8.3.
- **Actual:** Top-level and nested activation flags are false; `auto_activate` false; `eligible` false; the registry returns `None` for `get_active_for_analyzer("win64")`. The sidecar reason states activation requires explicit owner authorisation.
- **Reproduction:** Read the sidecar; queried the production and experimental registries.
- **Command:** `$PY $AUD\recon_registry.py`
- **Path:** `experiments/win64_candidate_v0.3.0.json`
- **Reference:** `recon_lifecycle.json`, `recon_before.json`
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F8-05 · Win32 and universal activation states
- **Claim:** Win32 candidate active; universal XGBoost active.
- **Original:** §8.3.
- **Actual:** `models/win32_candidate_v0.3.0.json` is `is_active: true`, `experimental: true`; `models/xgboost_v1.0.json` is `is_active: true`, `experimental: false`; both resolve through `get_active_for_analyzer` for `pe` and `universal` respectively.
- **Reproduction:** Read the sidecars and runtime flags; queried the registry.
- **Command:** `$PY $AUD\recon_registry.py`
- **Path:** `models/win32_candidate_v0.3.0.json`, `models/xgboost_v1.0.json`
- **Reference:** `recon_lifecycle.json`
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F8-06 · ELF activation state is reported from the wrong file
- **Claim:** "ELF Candidate: `is_active: false`, `experimental_candidate: true` (experimental only)".
- **Original:** "**ELF Candidate:** `is_active: false`, `experimental_candidate: true` (experimental only)".
- **Actual:** There are two files with the same name/version. The **production** `models/ember_elf_candidate_v0.2.0.json` (SHA-256 `0f002a13757aa2ba79ef80d760d08e5bed4dbb71bebd97ecaaa535cd962322cd`, 28,434 bytes) has `is_active: true`; its joblib (SHA-256 `a6005b2f5d9ea0b70271d96bbe5c46e933ce931e73eb7b308aa1c9ebf4ebe546`, 1,336,250 bytes) is production-active and matches the historical activation report. The **experiments** copy `experiments/ember_elf_candidate_v0.2.0.json` (SHA-256 `860b8789…`, 28,433 bytes) has `is_active: false` and is one byte different. The original report read the experiments copy and generalised it to "ELF is experimental only", which is false for production.
- **Reproduction:** Hashed both sidecars and both joblibs; read both activation blocks; queried `get_active_for_analyzer("elf")`; compared with `docs/release/ELF_PRODUCTION_ACTIVATION_REPORT.md`.
- **Command:** `$PY $AUD\recon_registry.py`; `Get-FileHash models\ember_elf_candidate_v0.2.0.json`; `Get-FileHash experiments\ember_elf_candidate_v0.2.0.json`
- **Path:** `models/ember_elf_candidate_v0.2.0.json`, `experiments/ember_elf_candidate_v0.2.0.json`
- **Reference:** `recon_lifecycle.json`
- **Classification:** **FAILED**
- **Limitation:** The joblib bytes are identical between the two copies; only the sidecar differs. `models/ember_elf_candidate_v0.1.0.json` and `experiments/elf_malware_candidate_v0.1.0.json` are indeed inactive, which explains the likely origin of the error.

---

## 9. Production Gate and Routing Verification

### F9-01 · Inference-service gate
- **Claim:** `predict_pe()` calls `route_pe()`, checks activation, and raises `ExperimentalCandidateInactive` for inactive models with a clear message.
- **Original:** §9.1.
- **Actual:** The gate rejects the Win64 candidate; the response contains `ml_prediction: null`, `ml_confidence: null`, `model_name: null`, an `ml_error` containing "withheld", "win64_candidate v0.3.0", and "is_active=false", verdict `inconclusive`, and static scoring preserved. A spy confirms zero `predict()`/`predict_proba()` calls.
- **Reproduction:** Real HTTP upload through `/api/v1/analyze/upload`, worker pool, analyzer, routing, gate.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py::TestWin64ProductionGate -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py:456`, `malguard/ml/inference.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** Only the refusal path is exercised; the positive scoring path cannot be tested while inactive.

### F9-02 · PE subtype routing
- **Claim:** `machine=34404` and `dd_15_size=0` → `PESubtype.WIN64`; Win64 routes to `PREDICT`, others to `UNSUPPORTED_SUBTYPE`.
- **Original:** §9.2.
- **Actual:** All three real system PEs classify as WIN64 with machine 34404 and `dd_15_size` 0.0. The integration suite covers Win64/Win32/DotNet/unknown subtype detection and routing.
- **Reproduction:** Subtype detection on real files; ran routing suite.
- **Command:** `$PY -m pytest tests/unit/test_ml/test_pe_subtype_routing.py -q`
- **Path:** `malguard/ml/inference.py`, `tests/unit/test_ml/test_pe_subtype_routing.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** Non-Win64 fixtures are synthetic.

### F9-03 · Production/experimental discovery and precedence
- **Claim:** Both roots are scanned and labelled; production takes precedence when both contain a model.
- **Original:** §9.3.
- **Actual:** Both roots are scanned and exposed separately: production contains the universal, Win32, and ELF models; the experimental root contains the Win64 candidate and test fixtures. `experiments/pe_opt_v1` resolves as the experimental active `pe` model, which is a test fixture, not a production model. The precedence rule was not independently exercised with a duplicate name in both roots.
- **Reproduction:** Enumerated both registries and queried active lookups.
- **Command:** `$PY $AUD\recon_registry.py`
- **Path:** `malguard/ml/registry/model_registry.py`
- **Reference:** `recon_lifecycle.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** No duplicate-name precedence test was found or run.

### F9-04 · Cross-model isolation
- **Claim:** Only Win64 is affected; Win32/ELF continue on production models.
- **Original:** §9.4.
- **Actual:** Upload tests prove Win32 reaches `win32_candidate v0.3.0` and ELF reaches the production ELF model while the Win64 spy records zero calls. Win64 features are not extracted for Win32 or ELF uploads.
- **Reproduction:** Ran `test_win32_upload_reaches_production_model`, `test_elf_upload_reaches_elf_production_model`, and the two non-extraction tests.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py:545`, `:601`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** In-process test client, not a deployed multi-tenant service.

### F9-05 · Routing-error containment
- **Claim:** A routing failure in one model does not affect others.
- **Original:** "**Error Containment:** ✅ Routing failure in one model doesn't affect others".
- **Actual:** `test_registry_lookup_failure_safe` exercises a safe lookup failure; the gate path also degrades to static scoring. Broad cross-model containment under injected routing faults was not tested.
- **Reproduction:** Ran the named test; inspected the failure path.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py::TestProductionGateFailureConditions -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py:890`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Single-fault, single-request coverage.

---

## 10. Test Suite Verification

### F10-01 · Test count, status, warnings, exit code
- **Claim:** 232 tests passed, 242 warnings, exit code 0.
- **Original:** "**Total Tests Run:** 232"; "✅ 232 passed, 242 warnings (no failures)"; "**Exit Code:** ✅ 0".
- **Actual:** Fresh run of the same seven files collects exactly 232 unique test IDs, all pass, 242 warnings, exit 0. The 232 are: 71 strict activation + 28 Win64 integration + 15 ML capability + 15 PE inference + 85 subtype routing + 9 compatibility + 9 ELF.
- **Reproduction:** Fresh `pytest` run with JUnit XML; parsed node IDs and statuses.
- **Command:** `$PY -m pytest tests/unit/test_ml/test_strict_activation_boolean.py tests/integration/test_win64_in_process_integration.py tests/integration/test_ml_capability_readiness.py tests/integration/test_pe_inference.py tests/unit/test_ml/test_pe_subtype_routing.py tests/unit/test_ml/test_compatibility_matrix.py tests/unit/test_ml/test_elf_candidate.py -q --junitxml=$AUD\recon_junit_232.xml`
- **Path:** seven test files listed above
- **Reference:** `recon_junit_232.xml`, `recon_test_counts.json`
- **Classification:** **VERIFIED**
- **Limitation:** The fresh run's wall time differs from the original (F10-02).

### F10-02 · Duration
- **Claim:** Duration 54.52 seconds.
- **Original:** "**Duration:** 54.52 seconds".
- **Actual:** The original run's own JUnit artifact reports 54.31 s of suite time and 52.477 s summed across test cases, consistent with a 54.52 s wall-clock report. The fresh run took 84.56 s wall, 84.36 s suite time, 82.763 s case time. The count and pass status reproduce; the wall time depends on machine load and is not a stable property.
- **Reproduction:** Timed a fresh run; parsed both JUnit files.
- **Command:** `Measure-Command { $PY -m pytest ... -q }`
- **Path:** `$AUD\junit_232.xml`, `$AUD\recon_junit_232.xml`
- **Reference:** `recon_test_counts.json`
- **Classification:** **VERIFIED** (for the original run) / not reproducible as a constant
- **Limitation:** The original's duration is backed by its artifact and is not a false claim; only its reproducibility is limited.

### F10-03 · Test coverage table is wrong
- **Claim:** `test_pe_inference.py` has 20 tests; the table sums to the 232 total.
- **Original:** Table lists strict 71, integration 28, routing 85, ML capability 15, PE inference 20, compatibility 9.
- **Actual:** `test_pe_inference.py` has **15** tests (3 + 6 + 6), and the table omits `test_elf_candidate.py` entirely (**9** tests). The listed rows sum to 228, not 232. The correct split is 71 / 28 / 15 / 15 / 85 / 9 / 9 = 232.
- **Reproduction:** Parsed the JUnit XML by module and by class.
- **Command:** `$PY $AUD\recon_parse_junit.py`
- **Path:** `$AUD\recon_junit_232.xml`
- **Reference:** `recon_test_counts.json`
- **Classification:** **FAILED**
- **Limitation:** The total 232 is correct; only the decomposition is wrong.

### F10-04 · Spy-based verification
- **Claim:** Spy monitors actual calls; zero Win64 calls; Win32/ELF route correctly; negative controls hold.
- **Original:** §10.3.
- **Actual:** `ModelPredictionSpy` wraps the registry-loaded model's `predict`/`predict_proba`, includes a positive control that proves the spy can detect a direct call, and asserts zero Win64 calls during the upload. Win32 and ELF tests assert their production models are called. DotNet/unknown tests assert no Win64 routing.
- **Reproduction:** Read and ran the spy fixtures and tests.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py:293`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** The spy proves no call through the wrapped path; it cannot prove no alternate scoring path exists elsewhere in the codebase, though the gate tests make that unlikely.

### F10-05 · Unique node IDs
- **Claim:** 232 unique identifiers, no duplicates.
- **Original:** §10.4.
- **Actual:** 232 collected, 232 unique node IDs, zero duplicates.
- **Reproduction:** Counted and set-compared node IDs.
- **Command:** `$PY $AUD\recon_parse_junit.py`
- **Path:** `$AUD\recon_junit_232.xml`
- **Reference:** `recon_test_counts.json`
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F10-06 · "Named6 subset" is not a subset
- **Claim:** The named-6 suite is a subset of the main 232 and "includes 51 PE analyzer tests not in main 232".
- **Original:** "**Named6 Subset:** ✅ 189 tests (includes 51 PE analyzer tests not in main 232)".
- **Actual:** The named-6 suite has 189 unique tests: 28 + 15 + 15 + 71 + 51 + 9. It is **not** a subset of the 232. It adds 51 `test_pe_analyzer` tests and omits 94 tests that the 232 suite includes (85 routing + 9 ELF). Overlap is 138; union is 283; named-6-only is 51; 232-only is 94. The original sentence is internally contradictory: if it includes 51 tests not in the 232, it cannot be a subset.
- **Reproduction:** Fresh run of the six named files; set comparison with the 232 node-ID set.
- **Command:** `$PY -m pytest tests/unit/test_ml/test_strict_activation_boolean.py tests/integration/test_win64_in_process_integration.py tests/integration/test_ml_capability_readiness.py tests/integration/test_pe_inference.py tests/unit/test_ml/test_compatibility_matrix.py tests/unit/test_analyzers/test_pe_analyzer.py -q --junitxml=$AUD\recon_junit_named6.xml`
- **Path:** `tests/unit/test_analyzers/test_pe_analyzer.py` and the five other named files
- **Reference:** `recon_junit_named6.xml`, `recon_test_counts.json`
- **Classification:** **FAILED**
- **Limitation:** None; the set arithmetic is exact.

### F10-07 · No test exercises an active Win64 prediction
- **Claim:** The suite verifies production readiness of the Win64 path.
- **Original:** §20.2 presents the suite as key verified evidence of readiness.
- **Actual:** Every Win64 test runs with the candidate inactive. The suite proves the gate works, routing works, and extraction works; it cannot prove the active scoring path, active response shape, active history attribution, or active error behaviour. No test temporarily activates the candidate.
- **Reproduction:** Searched the suite for activation fixtures or `is_active: true` for Win64.
- **Command:** `Select-String -Path tests\integration\test_win64_in_process_integration.py -Pattern "is_active|activate"`
- **Path:** `tests/integration/test_win64_in_process_integration.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Structural: the only way to test the active path is to activate, which this audit must not do.

---

## 11. Artifact Integrity and Hash Verification

### F11-01 · Listed artifact hashes and sizes
- **Claim:** Six listed artifacts have the stated hashes/sizes and are unchanged.
- **Original:** §11.1 table: Win64 joblib `8d9e49f0…` 2,036,925; Win64 sidecar `66585be0…` 95,203; training record `17b075cc…` 5,636; Win32 joblib `2b7faaf7…` 1,748,164; `capability.py` `02267b04…` 42,285; `inference.py` `47582b72…` 23,776.
- **Actual:** All six hashes and sizes reproduce exactly. The two source-file hashes also match the pre-audit captures.
- **Reproduction:** SHA-256 each path in 1 MiB chunks; compared before/after.
- **Command:** `Get-FileHash <path> -Algorithm SHA256`; `$PY $AUD\recon_baseline.py before|after|postwrite`
- **Path:** the six listed paths
- **Reference:** `recon_before.json`, `recon_after.json`
- **Classification:** **VERIFIED**
- **Limitation:** Only the listed files; the full protected set is wider (F11-02).

### F11-02 · "19 protected artifacts unchanged"
- **Claim:** All 19 protected artifacts are unchanged.
- **Original:** "**Verification:** ✅ All 19 protected artifacts unchanged"; §20.2 "19/19 hash verified".
- **Actual:** The original audit's own `hashes_diff.json` reports `checked: 19`, `changed_count: 0`, `unchanged_all: true`. This reconciliation independently checked 26 protected files, including all 19 of the original set plus the ELF pair, the dataset identity record, and additional model/source files; zero hash differences and zero flag differences.
- **Reproduction:** Compared before/after/postwrite hash maps.
- **Command:** `$PY $AUD\recon_baseline.py after`; then diff the JSON maps
- **Path:** `recon_before.json`, `recon_after.json`, `hashes_diff.json`
- **Reference:** `recon_before.json`, `recon_after.json`
- **Classification:** **VERIFIED**
- **Limitation:** Both audits hash files, not the filesystem metadata (mtime/ACL) or Git object store.

### F11-03 · Hash verification method
- **Claim:** SHA-256 in 8 MB chunks.
- **Original:** §11.2.
- **Actual:** The original script's chunk size was not re-read line-by-line for this claim, but chunk size cannot change a SHA-256 digest. The digests themselves were independently reproduced. The algorithm is confirmed SHA-256.
- **Reproduction:** Recomputed all digests with a different chunk size; results identical.
- **Command:** `$PY $AUD\recon_baseline.py before`
- **Path:** `$AUD\hash_protected.py`
- **Reference:** `recon_before.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** The specific chunk size is an implementation detail, not a material claim.

### F11-04 · Git working-tree counts
- **Claim:** 10 modified tracked files, 80 untracked files, no protected artifacts modified.
- **Original:** "**Modified Files:** 10 tracked files"; "**Untracked Files:** 80"; "**No Protected Artifacts Modified:** ✅".
- **Actual:** At baseline: HEAD `df384b33bd5f9a435d470c6fb6cab9f9598905ac`, branch `main`, 91 porcelain entries = 10 modified tracked (` M`) + 81 untracked (`??`), 0 staged. The untracked count is 81, not 80; the entire `docs/reports/` directory is collapsed into one `??` entry. No protected artifact was modified.
- **Reproduction:** `git status --porcelain=v1`, counted by status code.
- **Command:** `git status --porcelain=v1`
- **Path:** repository root
- **Reference:** `recon_before.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** The difference is one untracked entry; the modified and protected counts are correct.

### F11-05 · Audit was read-only
- **Claim:** No unintended modifications; the audit was read-only.
- **Original:** "**No Implementation Changes:** ✅ Audit was read-only; no code modified".
- **Actual:** Confirmed. HEAD, branch, and all 91 porcelain lines are identical before and after; all 26 protected hashes and all model flags are identical. The only repository change caused by this reconciliation is the new, untracked report file.
- **Reproduction:** Compared full porcelain line sets and hash maps.
- **Command:** `$PY $AUD\recon_baseline.py after`; then set-diff `git_status_porcelain`
- **Path:** repository root
- **Reference:** `recon_before.json`, `recon_after.json`
- **Classification:** **VERIFIED**
- **Limitation:** The comparison is of tracked/untracked status and hashes, not of every byte on disk.

---

## 12. API and Schema Compatibility

### F12-01 · Runtime schema and contract match
- **Claim:** Runtime `EMBER_PE_SCHEMA` v3.0.0 matches the 2,568-feature model contract; mismatches raise `FeatureSchemaMismatch`.
- **Original:** §12.1.
- **Actual:** The schema is version 3.0.0, contract id `362aac2dd40866ec`, names id `b3c53a162dfdaeb7`, 2,568 unique names; the sidecar matches. `test_schema_mismatch_rejected_before_model` proves a mismatch is rejected before model loading.
- **Reproduction:** Compared schema and sidecar; ran compatibility and integration tests.
- **Command:** `$PY -m pytest tests/unit/test_ml/test_compatibility_matrix.py tests/integration/test_win64_in_process_integration.py::TestProductionGateFailureConditions -q`
- **Path:** `malguard/ml/ember_pe_schema.py`, `malguard/ml/engine.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** The mismatch test uses a synthetic mismatch, not a real corrupt artifact.

### F12-02 · `MLEngine.check_compatibility()` passes
- **Claim:** `MLEngine.check_compatibility()` passes for the Win64 contract.
- **Original:** §12.1.
- **Actual:** The method exists at `malguard/ml/engine.py:71` and the compatibility matrix suite passes. This reconciliation did not independently invoke `check_compatibility()` for the Win64 pairing in isolation; it relied on the suite and the upload path.
- **Reproduction:** Read method; ran suite.
- **Command:** `$PY -m pytest tests/unit/test_ml/test_compatibility_matrix.py -q`
- **Path:** `malguard/ml/engine.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Indirect test evidence only.

### F12-03 · Registry interface
- **Claim:** `ModelRegistry.load()` verifies integrity; `_is_active()` uses strict parsing; `get_active_for_analyzer()` respects activation; `verify_binding()` prevents corrupted loading.
- **Original:** §12.2.
- **Actual:** `_is_active()` at line 461, `get_active_for_analyzer()` at line 633, and `verify_bindings()` (plural) at line 621 exist and behave as described for the candidate: the Win64 lookup returns `None`, the production lookups return the active records, and artifact SHA binding is checked. The original names the method `verify_binding()` (singular), which does not exist.
- **Reproduction:** Read the registry; queried lookups; ran registry tests.
- **Command:** `$PY $AUD\recon_registry.py`
- **Path:** `malguard/ml/registry/model_registry.py`
- **Reference:** `recon_lifecycle.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Minor method-name error; no tampered artifact was constructed to prove rejection.

### F12-04 · Inference service interface
- **Claim:** `predict()` supports file type/target; `predict_pe()` handles subtype routing; errors propagate; static features survive ML failure.
- **Original:** §12.3.
- **Actual:** The upload path proves `predict_pe()` routing and refusal; the withheld-inference response preserves static scoring (`is_scored: true`, "static analysis indicators only") and returns an explicit `ml_error`.
- **Reproduction:** Real upload tests.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py -q`
- **Path:** `malguard/ml/inference.py`, `tests/integration/test_win64_in_process_integration.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** The active scoring path is untested (F10-07).

---

## 13. Security and Safety Controls

### F13-01 · Defense in depth
- **Claim:** Multiple activation checks across capability, inference, and scoring.
- **Original:** §13.1.
- **Actual:** Activation is checked at capability resolution, registry active lookup, and inference gating; the upload test shows the candidate is refused at the gate and never scored. The strict parser is the shared primitive.
- **Reproduction:** Read the three layers; ran the gate tests.
- **Command:** `$PY -m pytest tests/unit/test_ml/test_strict_activation_boolean.py tests/integration/test_win64_in_process_integration.py -q`
- **Path:** `malguard/ml/capability.py`, `malguard/ml/registry/model_registry.py`, `malguard/ml/inference.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** Verifies the named layers; does not prove no bypass exists elsewhere (see F10-04).

### F13-02 · Fail-safe invalid metadata
- **Claim:** Invalid metadata resolves to inactive, never active.
- **Original:** §13.1.
- **Actual:** Missing → false; invalid types → `InvalidActivationMetadata`; conflict between experimental flags → rejected. All covered by passing tests, including a negative control.
- **Reproduction:** Ran the strict activation suite.
- **Command:** `$PY -m pytest tests/unit/test_ml/test_strict_activation_boolean.py -q`
- **Path:** `malguard/ml/capability.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** None material.

### F13-03 · No auto-activation
- **Claim:** No auto-activation for experimental candidates.
- **Original:** §13.1.
- **Actual:** `auto_activate: false`, `eligible: false`, top-level and nested `is_active: false`; the sidecar reason requires explicit owner authorisation; the original Win32 activation plan states the writer refuses to write experimental candidates to `models/`.
- **Reproduction:** Read the sidecar and activation scripts.
- **Command:** `$PY $AUD\recon_registry.py`
- **Path:** `experiments/win64_candidate_v0.3.0.json`, `docs/ml/WIN32_MODEL_ACTIVATION_PLAN.md`
- **Reference:** `recon_before.json`
- **Classification:** **VERIFIED**
- **Limitation:** "No auto-activation" is about the current writers; a future script could still set the flag.

### F13-04 · Clear refusal messages
- **Claim:** Users are informed of inactive experimental status.
- **Original:** §13.1.
- **Actual:** The refusal message names `win64_candidate v0.3.0`, says `is_active=false`, and contains "withheld"; the verdict is `inconclusive`; confidence and model name are null rather than fabricated.
- **Reproduction:** Upload test assertions.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py::TestWin64ProductionGate -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py:478`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** Wording is asserted by substring, not by a stable message contract.

### F13-05 · SHA-256 artifact binding
- **Claim:** SHA-256 binding prevents tampered model loading.
- **Original:** §13.2.
- **Actual:** The registry verifies artifact digest binding (`verify_bindings()`), and the sidecar records the artifact SHA. This reconciliation confirmed the actual digest matches the recorded digest. It did not construct a tampered artifact to prove rejection.
- **Reproduction:** Recomputed the digest; read the binding check.
- **Command:** `Get-FileHash experiments\win64_candidate_v0.3.0.joblib -Algorithm SHA256`
- **Path:** `malguard/ml/registry/model_registry.py:621`
- **Reference:** `recon_before.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** The positive case is verified; the negative (tamper rejected) case is inferred from source, not exercised.

### F13-06 · Schema enforcement and finite inputs
- **Claim:** Schema enforced at runtime; finite float64 required; DMatrix validates dimensions.
- **Original:** §13.2.
- **Actual:** Schema mismatch rejection is tested; the model wrapper validates finite values and feature width in source. XGBoost's own dimension check is a library guarantee, not independently fault-injected here.
- **Reproduction:** Read wrapper; ran mismatch test.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py::TestProductionGateFailureConditions -q`
- **Path:** `malguard/ml/ember_pe_model.py`, `malguard/ml/engine.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** No NaN/inf injection test was run.

### F13-07 · No silent failures; errors propagate
- **Claim:** All errors are logged and propagated; no silent failures.
- **Original:** §13.3.
- **Actual:** The gate path returns an explicit `ml_error` and preserves static scoring; registry lookup failure degrades safely. "All errors" is a universal claim that cannot be established by a finite test suite.
- **Reproduction:** Gate and failure-condition tests.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Universal negative claims are not provable from tests.

### F13-08 · No privilege escalation; registry-restricted loading
- **Claim:** Model loading is restricted to registry paths; no privilege escalation.
- **Original:** §13.3.
- **Actual:** The registry loads from configured roots; no privilege boundary is crossed in the tested paths. No security review or penetration test was performed, and the claim is broader than the evidence.
- **Reproduction:** Read registry path handling; no exploit attempt.
- **Command:** `$PY $AUD\recon_registry.py`
- **Path:** `malguard/ml/registry/model_registry.py`
- **Reference:** `recon_lifecycle.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Security claims require adversarial review, which was out of scope.

---

## 14. Documentation and Operational Readiness

### F14-01 · Model documentation completeness
- **Claim:** Sidecar, training record, schema, and API documentation are complete.
- **Original:** §14.1.
- **Actual:** Sidecar and training record are detailed and consistent; the schema contract is documented in code; the dataset audit and implementation reports exist. The sidecar's `schema_id_kind` wording is wrong (F2-03), so "complete" is not the same as "correct".
- **Reproduction:** Read the documents and sidecar.
- **Command:** `$PY -c "import json; print(sorted(json.load(open('experiments/win64_candidate_v0.3.0.json',encoding='utf-8-sig'))))"`
- **Path:** `experiments/win64_candidate_v0.3.0.json`, `experiments/win64_v030/training_record.json`, `docs/release/WIN64_AI_IMPLEMENTATION_REPORT.md`
- **Reference:** document read
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Presence and coverage are verified; correctness is qualified by F2-03.

### F14-02 · No production activation plan
- **Claim:** No documented activation/rollback procedure.
- **Original:** "**No Production Activation Plan:** ❌".
- **Actual:** No Win64-specific activation or rollback procedure exists. `docs/ml/WIN32_MODEL_ACTIVATION_PLAN.md` is explicitly a Win32-scoped *plan*, not a procedure, and says it is written while the model is experimental. `docs/ml/PE_SUBTYPE_ROLLOUT.md` states activation is a separate decision with its own rollback plan. `docs/evaluation/PRE_EVALUATION_PLAN.md` P10 (rollback/abort criteria) is unchecked and belongs to a different evaluation experiment. The registry has an activate path but no operational SOP.
- **Reproduction:** Repository-wide search for activation/rollback documents and scripts.
- **Command:** `Get-ChildItem docs -Recurse -File -Include *.md | Select-String -Pattern "rollback|activation plan"`; `Get-ChildItem scripts -Recurse -File | Select-String -Pattern "activate|rollback"`
- **Path:** `docs/ml/WIN32_MODEL_ACTIVATION_PLAN.md`, `docs/ml/PE_SUBTYPE_ROLLOUT.md`, `docs/evaluation/PRE_EVALUATION_PLAN.md`
- **Reference:** document read
- **Classification:** **VERIFIED**
- **Limitation:** A Win32 plan provides reusable gate concepts (G1–G6) but is not a Win64 authorization document.

### F14-03 · No monitoring plan
- **Claim:** No model drift/telemetry design.
- **Original:** "**No Monitoring Plan:** ❌".
- **Actual:** No Win64-specific drift detection, telemetry, alerting, or post-activation review design was found. Generic incident and observability documentation exists, but nothing defines what would be monitored for this model or what threshold would trigger rollback.
- **Reproduction:** Documentation search.
- **Command:** `Get-ChildItem docs -Recurse -File -Include *.md | Select-String -Pattern "drift|monitor"`
- **Path:** `docs/`
- **Reference:** document search
- **Classification:** **VERIFIED**
- **Limitation:** None; this is an absence finding.

### F14-04 · No canary strategy
- **Claim:** No gradual rollout plan.
- **Original:** "**No Canary Strategy:** ❌".
- **Actual:** No canary, shadow, or staged-rollout design for the Win64 candidate was found. The ELF activation report describes an all-at-once activation precedent, not a canary.
- **Reproduction:** Documentation search.
- **Command:** `Get-ChildItem docs -Recurse -File -Include *.md | Select-String -Pattern "canary|staged rollout"`
- **Path:** `docs/`
- **Reference:** document search
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F14-05 · No performance baseline
- **Claim:** No benchmarking history for comparison.
- **Original:** "**No Performance Baseline:** ❌".
- **Actual:** A one-time benchmark artifact exists (`win64_v030_parity_performance.json`) with 2–3 samples per point, but there is no baseline record tied to a deployment environment, no comparison history, and no regression threshold. The shell32 extraction tail (4.6 s) and analyzer tail (6.6 s) are not analyzed as operational limits.
- **Reproduction:** Read the benchmark artifact; searched for baseline/threshold records.
- **Command:** `$PY -c "import json; print(json.load(open(r'$AUD\win64_v030_parity_performance.json'))['performance'])"`
- **Path:** `win64_v030_parity_performance.json`
- **Reference:** `win64_v030_parity_performance.json`
- **Classification:** **VERIFIED**
- **Limitation:** The statement is true; it does not devalue the measurements, only their use as a baseline.

### F14-06 · Integration points
- **Claim:** PE analyzer, risk engine, API response, and history tracking are integrated.
- **Original:** §14.3.
- **Actual:** The analyzer integration and API response are verified end-to-end. Risk-engine consumption is visible in the response (`risk_score_basis`, `is_scored`). History attribution for an *active* Win64 prediction cannot be observed while the model is inactive; the inactive path records no model name.
- **Reproduction:** Upload tests; response inspection.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Active-path history attribution is untested.

---

## 15. Risk Assessment and Mitigations

### F15-01 · Family-leakage risk row
- **Claim:** Family leakage risk Low/Medium, mitigated by 96.7% unseen-family recall.
- **Original:** §15.1 first row.
- **Actual:** The 96.65% figure is accurate only for the 1,225 attributed unseen-family rows. The 12,729 null-family rows are outside both seen and unseen buckets and have 97.56% recall. 897 of 1,082 attributed families are seen in training (82.9%), which is substantial family reuse even though exact hashes do not leak.
- **Reproduction:** Family accounting.
- **Command:** `$PY $AUD\recon_family_accounting.py`
- **Path:** `$AUD\recon_family_accounting.json`
- **Reference:** `recon_family_accounting.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** The risk rating itself is a judgement; the coverage limitation is factual.

### F15-02 · Threshold-misconfiguration risk row
- **Claim:** Low/High; mitigated by a validation-fixed threshold and sensitivity analysis.
- **Original:** §15.1 second row.
- **Actual:** The threshold was selected on validation only (verified), and a sensitivity table exists. However, the stored value is rounded from the exact argmax, the sensitivity table uses a non-minimal threshold definition at low budgets, and no production threshold study exists. The test-argmax (0.42) differs materially from the operating point (0.468), which is correct behaviour but underlines that the operating point is a policy choice.
- **Reproduction:** Validation re-scoring; FP-budget recomputation.
- **Command:** `$PY $AUD\recon_validation_threshold.py`; `$PY $AUD\recon_metrics.py`
- **Path:** `recon_validation_threshold.json`, `recon_metrics.json`
- **Reference:** both
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** The risk rating is not quantified (no expected-loss model).

### F15-03 · Feature-extraction-bug risk row
- **Claim:** Low/High; mitigated by a parity test.
- **Original:** §15.1 third row.
- **Actual:** Internal parity between the two installed code paths is bitwise-perfect on three real binaries. Cross-version parity with the dataset-generation extractor is unproven. A silent extractor-version change could therefore degrade features without failing this parity test.
- **Reproduction:** Parity harness; absence of paired bytes.
- **Command:** `$PY $AUD\recon_parity.py`
- **Path:** `recon_parity.json`
- **Reference:** `recon_parity.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Structural; see F6-08.

### F15-04 · Activation-bypass risk row
- **Claim:** Low/Critical; mitigated by multiple gates and strict parsing.
- **Original:** §15.1 fourth row.
- **Actual:** The gate is enforced through a real HTTP upload, the spy records zero calls, and the parser is strict. No bypass was found.
- **Reproduction:** Gate tests.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** Absence of evidence after a finite test suite, not a proof.

### F15-05 · Accidental-activation risk row
- **Claim:** Low/Critical; requires explicit owner authorization.
- **Original:** §15.2 first row.
- **Actual:** `auto_activate: false`, `eligible: false`, both activation copies false, and the reason field states owner authorization is required.
- **Reproduction:** Sidecar and registry read.
- **Command:** `$PY $AUD\recon_registry.py`
- **Path:** `experiments/win64_candidate_v0.3.0.json`
- **Reference:** `recon_before.json`
- **Classification:** **VERIFIED**
- **Limitation:** A manual sidecar edit could still activate it; no two-person control is documented.

### F15-06 · Model-drift risk row
- **Claim:** Medium/High; no monitoring plan documented.
- **Original:** §15.2 second row.
- **Actual:** Confirmed absence of a monitoring plan (F14-03). The test set spans 12 weeks and shows a narrow MCC band, but no ongoing distribution monitor exists.
- **Reproduction:** Documentation search.
- **Command:** `Get-ChildItem docs -Recurse -File -Include *.md | Select-String -Pattern "drift|monitor"`
- **Path:** `docs/`
- **Reference:** document search
- **Classification:** **VERIFIED**
- **Limitation:** The likelihood/impact ratings are judgements.

### F15-07 · Integration-issue risk row
- **Claim:** Low/Medium; comprehensive suite verifies integration.
- **Original:** §15.2 third row.
- **Actual:** The 232-test suite passes and covers routing, gate, extraction, and compatibility. It does not cover the active Win64 prediction path (F10-07), so "comprehensive" overstates integration coverage for activation.
- **Reproduction:** Suite audit.
- **Command:** `$PY $AUD\recon_parse_junit.py`
- **Path:** `$AUD\recon_junit_232.xml`
- **Reference:** `recon_test_counts.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** One structural gap, not a test failure.

### F15-08 · Resource-exhaustion risk row
- **Claim:** Low/Medium; benchmarks show reasonable latency/memory.
- **Original:** §15.2 fourth row.
- **Actual:** Load is ~43 ms and RSS delta ~23.7 MB; batch throughput is strong. But extraction and full-analyzer latency are highly file-dependent: shell32.dll takes 4.6 s to extract and 6.6 s end-to-end, while notepad takes 0.16 s / 0.28 s. No concurrency, queue-depth, or sustained-load test exists.
- **Reproduction:** Benchmark artifact.
- **Command:** `$PY -c "import json; print(json.load(open(r'$AUD\win64_v030_parity_performance.json'))['performance'])"`
- **Path:** `win64_v030_parity_performance.json`
- **Reference:** `win64_v030_parity_performance.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Single-process measurements; no production traffic model.

### F15-09 · Unknown unknowns
- **Claim:** Real-world distribution, evasion, and dependency changes are unknown.
- **Original:** §15.3.
- **Actual:** These are correctly framed as unknowns, not findings. They are not measurable with the available evidence.
- **Reproduction:** N/A
- **Command:** N/A
- **Path:** N/A
- **Reference:** N/A
- **Classification:** **NOT APPLICABLE**
- **Limitation:** Narrative.

---

## 16. Comparison with Previous Reports

### F16-01 · v0.1.0 was a 373-feature model
- **Claim:** The v0.1.0 report described a 373-feature model with a different contract.
- **Original:** "**v0.1.0 Report:** Described 373-feature model (different contract)".
- **Actual:** `docs/ml/WIN64_MODEL_REPORT.md` records a 373-feature, schema 1.2.0, `float64` contract (contract id `4e90a866324b0758`), distinct from v0.3.0's 2,568-feature schema 3.0.0.
- **Reproduction:** Read the v0.1.0 report.
- **Command:** `Select-String -Path docs\ml\WIN64_MODEL_REPORT.md -Pattern "373"`
- **Path:** `docs/ml/WIN64_MODEL_REPORT.md`
- **Reference:** document read
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F16-02 · Metrics match the original training report exactly
- **Claim:** All recomputed metrics match the original training report exactly.
- **Original:** §16.2 first bullet.
- **Actual:** Test metrics match exactly. Validation MCC is reported as `0.9701010913643417`, which matches the stored 0.468 operating point, not the exact argmax `0.9701260553158236`. So "exactly" holds for the test set and for the stored operating point, but the threshold is a rounded argmax (F2-06).
- **Reproduction:** Recomputed test and validation metrics.
- **Command:** `$PY $AUD\recon_metrics.py`; `$PY $AUD\recon_validation_threshold.py`
- **Path:** `recon_metrics.json`, `recon_validation_threshold.json`
- **Reference:** both
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** Numerical rounding, not a substantive discrepancy.

### F16-03 · Feature count and threshold versus v0.1.0
- **Claim:** v0.3.0 uses 2,568 features, not 373, and threshold 0.468, not 0.4438.
- **Original:** §16.2 second and third bullets.
- **Actual:** v0.3.0 has 2,568 features and threshold 0.468; the v0.1.0 report records `0.4438249267177033`. Both comparisons are correct.
- **Reproduction:** Read both records.
- **Command:** `Select-String -Path docs\ml\WIN64_MODEL_REPORT.md -Pattern "0.4438"`
- **Path:** `docs/ml/WIN64_MODEL_REPORT.md`, `experiments/win64_candidate_v0.3.0.json`
- **Reference:** document read
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F16-04 · Artifact hash matches provenance
- **Claim:** The artifact hash matches the expected value from training provenance.
- **Original:** §16.2 fourth bullet.
- **Actual:** `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa` matches the sidecar `provenance.artifact_sha256` and the on-disk file.
- **Reproduction:** Recomputed the hash; compared with the sidecar.
- **Command:** `Get-FileHash experiments\win64_candidate_v0.3.0.joblib -Algorithm SHA256`
- **Path:** `experiments/win64_candidate_v0.3.0.joblib`
- **Reference:** `recon_before.json`
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F16-05 · DEF-015 resolved
- **Claim:** DEF-015 (runtime extraction) is resolved.
- **Original:** §16.3.
- **Actual:** The analyzer extracts 2,568 EMBER features from real bytes; the upload test observes ~2,964 features with an `unexpected_feature_names` warning as expected; the parity harness is bitwise-equal. The runtime extraction gap is closed for the installed extractor.
- **Reproduction:** Upload test; parity harness.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py::TestWin64InProcessIntegration -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py:493`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** Resolved for extraction, not for cross-version feature equivalence (F6-08).

### F16-06 · DEF-017 resolved
- **Claim:** DEF-017 (activation boolean) is resolved with strict parsing and tests.
- **Original:** §16.3.
- **Actual:** Strict parser and 71 passing tests confirm the boolean semantics.
- **Reproduction:** Strict-activation suite.
- **Command:** `$PY -m pytest tests/unit/test_ml/test_strict_activation_boolean.py -q`
- **Path:** `tests/unit/test_ml/test_strict_activation_boolean.py`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **VERIFIED**
- **Limitation:** None material.

### F16-07 · "No new defects introduced"
- **Claim:** No new defects were introduced; all changes were audit/readiness work.
- **Original:** §16.3 third bullet.
- **Actual:** Not independently established. No defect-register diff analysis, static analysis, or code review of the ten pre-existing modified tracked files was performed. This reconciliation verified only that the audit made no further changes.
- **Reproduction:** Not performed.
- **Command:** N/A
- **Path:** `docs/release/DEFECT_REGISTER.md`
- **Reference:** none
- **Classification:** **UNVERIFIED**
- **Limitation:** The pre-existing modified files were deliberately not reviewed for defects; that is outside the candidate-readiness scope.

---

## 17. Limitations and Constraints

### F17-01 · No real malware in tests
- **Claim:** Tests use synthetic/benign PE files only.
- **Original:** §17.1 first bullet.
- **Actual:** The fixtures are synthetic PE builders (1,024-byte and similar) and real Windows system binaries; no live malware was used.
- **Reproduction:** Read the fixture builders.
- **Command:** `Select-String -Path tests\integration\test_win64_in_process_integration.py -Pattern "def _build_win64_pe"`
- **Path:** `tests/integration/test_win64_in_process_integration.py:45`
- **Reference:** source read
- **Classification:** **VERIFIED**
- **Limitation:** Consequently, no live-malware end-to-end behaviour is demonstrated.

### F17-02 · "No end-to-end upload test" is false
- **Claim:** "No End-to-End Upload: No live upload test".
- **Original:** "**No End-to-End Upload:** No live upload test (requires owner activation)".
- **Actual:** A real end-to-end upload test exists. `test_win64_upload_through_http_gate_blocks_candidate` posts a Win64 PE to the real `POST /api/v1/analyze/upload`, waits for the real worker pool to finish, exercises the real analyzer, subtype routing, registry, and deployment gate, and asserts the refused response shape and static-score preservation. `test_win64_feature_extraction_executed` does the same and verifies ~2,964 observed features including the 2,568 EMBER columns. An active-prediction upload test does not exist, but that is a different claim.
- **Reproduction:** Read and ran the tests.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py::TestWin64ProductionGate tests/integration/test_win64_in_process_integration.py::TestWin64InProcessIntegration -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py:456`, `:493`, `:282`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **FAILED**
- **Limitation:** The test client is in-process, not a separately deployed server; it still exercises HTTP, upload validation, worker dispatch, and full analysis.

### F17-03 · Limited performance testing
- **Claim:** No load/stress testing under production traffic.
- **Original:** §17.1 third bullet.
- **Actual:** Confirmed. Benchmarks are single-process, 2–3 samples, no concurrency, no queue, no sustained load.
- **Reproduction:** Read the benchmark harness.
- **Command:** `$PY -c "import json; print(json.load(open(r'$AUD\win64_v030_parity_performance.json'))['performance']['model_load'])"`
- **Path:** `parity_performance.py`
- **Reference:** `win64_v030_parity_performance.json`
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F17-04 · Windows-only testing
- **Claim:** Windows-specific testing only.
- **Original:** §17.1 fourth bullet.
- **Actual:** The environment is win32; no Linux or macOS run was performed.
- **Reproduction:** Platform check.
- **Command:** `$PY -c "import sys; print(sys.platform)"`
- **Path:** N/A
- **Reference:** environment probe
- **Classification:** **VERIFIED**
- **Limitation:** The model is for Windows PE files, so cross-platform inference parity is a deployment question, not a model question.

### F17-05 · Model scope limitations
- **Claim:** Win64-only, static features only, no explainability API, fixed threshold.
- **Original:** §17.2.
- **Actual:** `supported_pe_subtypes: ["win64"]`; the feature vector is static EMBER PE v3; no explanation surface is exposed by the model wrapper; threshold is a constant 0.468.
- **Reproduction:** Sidecar and wrapper read.
- **Command:** `$PY $AUD\recon_registry.py`
- **Path:** `experiments/win64_candidate_v0.3.0.json`, `malguard/ml/ember_pe_model.py`
- **Reference:** `recon_lifecycle.json`
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F17-06 · Operational constraints
- **Claim:** Manual activation, no rollback automation, no monitoring, limited operational docs.
- **Original:** §17.3.
- **Actual:** All four are confirmed (F14-02 through F14-05). The registry has an activate code path, but no documented procedure, automation, or reversal test.
- **Reproduction:** Documentation and script inventory.
- **Command:** `Get-ChildItem scripts -Recurse -File | Select-String -Pattern "activate|rollback"`
- **Path:** `scripts/`, `docs/`
- **Reference:** document search
- **Classification:** **VERIFIED**
- **Limitation:** None; absence findings.

---

## 18. Recommendations for Activation

### F18-01 · Prerequisites
- **Claim:** Activation requires owner authorization, a performance baseline, a monitoring plan, a rollback procedure, and a canary strategy.
- **Original:** §18.1.
- **Actual:** These are the right prerequisites for this candidate. Each is currently absent except owner authorization, which is outside this audit and has not been granted for Win64.
- **Reproduction:** Cross-reference F14-02 through F14-05.
- **Command:** N/A
- **Path:** `docs/`
- **Reference:** this document §14
- **Classification:** **VERIFIED** as a requirement set
- **Limitation:** Recommendation, not a factual claim about the model.

### F18-02 · Activation steps are incomplete and unsafe as written
- **Claim:** Activation is: change `is_active` false→true, validate, monitor, document.
- **Original:** §18.2.
- **Actual:** Editing the sidecar flag alone is not a controlled activation. It omits: authority record, eligibility change, provenance/participation checks, artifact re-verification, model reload, a canary or shadow stage, a pre-declared rollback trigger, and a post-activation verification plan. The registry has an explicit activation path, and the sidecar's `activation.eligible` is currently false; flipping the top-level flag without aligning the nested block would leave the record internally inconsistent.
- **Reproduction:** Read registry activation path and sidecar structure.
- **Command:** `$PY $AUD\recon_registry.py`; `Select-String -Path malguard\ml\registry\model_registry.py -Pattern "def activate"`
- **Path:** `malguard/ml/registry/model_registry.py`, `experiments/win64_candidate_v0.3.0.json`
- **Reference:** `recon_lifecycle.json`
- **Classification:** **PARTIALLY VERIFIED**
- **Limitation:** The original frames this as a recommendation; the procedural gap is factual.

### F18-03 · Post-activation monitoring suggestions
- **Claim:** Track accuracy, latency, error rates, and drift.
- **Original:** §18.3.
- **Actual:** Reasonable suggestions, but no thresholds, owners, cadence, telemetry source, or rollback triggers are defined.
- **Reproduction:** N/A
- **Command:** N/A
- **Path:** N/A
- **Reference:** N/A
- **Classification:** **NOT APPLICABLE**
- **Limitation:** Recommendation.

---

## 19. Open Questions and Future Work

### F19-01 · "No real-world upload test"
- **Claim:** No end-to-end test with actual upload.
- **Original:** §19.1 first bullet.
- **Actual:** False; see F17-02. Both the gate and the extraction path are exercised through the real upload endpoint.
- **Reproduction:** Test read and run.
- **Command:** `$PY -m pytest tests/integration/test_win64_in_process_integration.py -q`
- **Path:** `tests/integration/test_win64_in_process_integration.py:456`
- **Reference:** `recon_junit_232.xml`
- **Classification:** **FAILED**
- **Limitation:** An active-prediction upload test is still missing, which is likely what the author meant.

### F19-02 · No adversarial testing
- **Claim:** No testing against evasion techniques.
- **Original:** §19.1 second bullet.
- **Actual:** No adversarial, packed, obfuscated, or mutated PE corpus was used.
- **Reproduction:** Test inventory.
- **Command:** N/A
- **Path:** `tests/`
- **Reference:** test inventory
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F19-03 · No long-term stability tracking
- **Claim:** No multi-week performance tracking.
- **Original:** §19.1 third bullet.
- **Actual:** The test set spans 12 weeks and per-week metrics are computed, but there is no live longitudinal monitoring or retraining cadence.
- **Reproduction:** Test inventory; benchmark inventory.
- **Command:** N/A
- **Path:** `docs/`, `scripts/`
- **Reference:** this document §14
- **Classification:** **VERIFIED**
- **Limitation:** Distinguishes offline per-week evaluation from live tracking, which the original does not.

### F19-04 · No non-Windows testing
- **Claim:** No testing on non-Windows systems.
- **Original:** §19.1 fourth bullet.
- **Actual:** True (F17-04).
- **Reproduction:** Platform check.
- **Command:** `$PY -c "import sys; print(sys.platform)"`
- **Path:** N/A
- **Reference:** environment probe
- **Classification:** **VERIFIED**
- **Limitation:** None.

### F19-05 · "No specific evidence gaps identified"
- **Claim:** The audit found no specific evidence gaps.
- **Original:** "**Evidence:** No specific evidence gaps identified in current audit scope".
- **Actual:** Contradicted by the four gaps listed immediately above it in the same section, and by the operational gaps in §14.2 and §17.3. This reconciliation identifies specific gaps: cross-version extractor parity, active-path testing, null-family attribution, missing-value/full-width dtype audit, tamper rejection, and all operational controls.
- **Reproduction:** Cross-reference §3.8–3.9, §6.8, §10.7, §13.5, §14.
- **Command:** N/A
- **Path:** this document
- **Reference:** this document
- **Classification:** **FAILED**
- **Limitation:** None.

### F19-06 · Future enhancements and research questions
- **Claim:** Dynamic analysis, explainability, adaptive thresholds, ensembles; threshold, feature evolution, family coverage, integration depth.
- **Original:** §19.2–§19.3.
- **Actual:** These are forward-looking proposals, not claims about current state.
- **Reproduction:** N/A
- **Command:** N/A
- **Path:** N/A
- **Reference:** N/A
- **Classification:** **NOT APPLICABLE**
- **Limitation:** Narrative.

---

## 20. Final Readiness Decision

### 20.1 The decision

**`CONDITIONALLY READY`**

The condition is not a hedge. It is a statement of what is and is not proven:

- **Technically**, the candidate is ready for an owner activation review. The model contract, artifact identity, dataset splits, leakage posture, frozen metrics, routing, extraction, and inactive gate all reproduce independently.
- **Operationally**, the candidate is not ready for activation. There is no Win64-specific activation procedure, no rollback procedure, no monitoring or drift design, no canary or shadow plan, and no deployment-tied performance baseline with regression thresholds.
- **Owner authorisation** has not been granted. The candidate remains `is_active: false`, `experimental: true`, `experimental_candidate: true`, with `activation.auto_activate: false` and `activation.eligible: false`. This reconciliation changed none of that.

`CONDITIONALLY READY` therefore means: the *technical evidence package* is ready to be reviewed by the owner, and activation should not proceed until the operational prerequisites in §20.4 are met and documented. It is not `READY`, not `NOT READY`, and not `BLOCKED`; the technical blockers are zero, the operational blockers are four.

### 20.2 Whether the original READY verdict is upheld, downgraded, or rejected

**Downgraded — not upheld, not rejected outright.**

The original verdict is `READY FOR EXPLICIT OWNER ACTIVATION REVIEW`. The *technical* half of that sentence survives reconciliation almost intact, which is why outright rejection would be wrong. The *readiness* framing does not survive, because the original report declared "No Blockers" in §20.3 while its own §14.2 and §17.3 listed four missing operational controls. A document cannot simultaneously certify readiness and enumerate the controls that readiness requires.

The correct reading is that the original audit verified the model, not the deployment. Its title says "Production Activation Readiness"; its evidence is model-and-gate evidence. Those are different scopes, and the verdict inherited the wider scope from the title rather than from the evidence.

Specific claims that force the downgrade:

| Original claim | Reconciliation outcome | Effect |
|---|---|---|
| "No Blockers" | Four operational gaps confirmed | Blocks the word "ready" |
| Dataset arithmetic (440k→220k, 80k→40k) | Wrong; conflates unique totals with per-class counts | Undermines the report's numeracy |
| Family coverage presented as complete | Omits 12,729 null-family malicious rows | Overstates coverage completeness |
| "98 TLSH near-duplicates" | Exact-digest equality, not near-duplicate distance | Overstates the leakage test |
| "No End-to-End Upload" | A real upload test exists | Misstates the test evidence |
| ELF "experimental only" | Production ELF v0.2.0 is active | Misstates the lifecycle |
| Test table (PE inference 20, ELF omitted) | 15 and 9; rows sum to 228 | Misstates the suite |
| RSS delta +13.5 MB | 23.70 MB | Wrong performance figure |
| Benchmark file sizes | All three wrong | Wrong performance context |
| `schema_id` "ordered" | Sorted, order-independent | Wrong identity semantics |
| "No specific evidence gaps" | Six specific gaps identified | Self-contradictory |

### 20.3 Technical readiness — what is verified

These findings are independently reproduced and support an owner review:

| Area | Finding | Reference |
|---|---|---|
| Model identity | Artifact, sidecar, sizes, hashes, 2,568 features, threshold 0.468, `best_iteration` 531 | F2-01, F2-05, F11-01 |
| Contract | Runtime contract equals sidecar contract; 2,568 unique names in identical order | F1-02, F2-04, F12-01 |
| Test metrics | MCC `0.9681512128514665`, ROC-AUC `0.9984550622572633`, AP `0.9986257606548398`, F1 `0.9840549357942078`, precision `0.9852963290948888`, recall `0.9828166666666667` | F4-01 |
| Confusion matrix | TP 58,969 / FP 880 / TN 59,113 / FN 1,031 | F4-01 |
| Per-week stability | MCC `0.9640001890048765`–`0.9761992055689821` across 12 weeks | F4-03 |
| Exact leakage | 0 SHA-256 overlap between test and train+validation | F3-04, F5-01 |
| Near-duplicate leakage | 97 distinct TLSH digests / 98 test rows; MCC shift `0.9681512128514665` → `0.9681585560542861` | F5-02 to F5-04 |
| Family recall | Seen 45,366/46,046 = 98.52%; unseen 1,184/1,225 = 96.65%; null-family 12,419/12,729 = 97.56% | F5-07 to F5-09 |
| Split integrity | 520,000 unique train+validation; 119,993 unique test; 12/12 file hashes match | F3-01 to F3-03 |
| Extraction | Installed extractor bitwise parity on three real binaries; max abs diff 0.0 | F6-02 |
| Integration | 2,568 EMBER + 396 universal = 2,964 analyzer features | F6-04 |
| Gate | Real HTTP upload refused with `withheld`, `is_active=false`, zero spy calls | F9-01 |
| Isolation | Win32 and ELF continue on production models; Win64 features not extracted for them | F9-04 |
| Activation parser | 71 strict-boolean tests pass; malformed metadata cannot resolve active | F8-01 to F8-03 |
| Test suite | 232 unique tests, 232 passed, 0 failed, exit 0 | F10-01, F10-05 |
| Artifact integrity | 26/26 protected hashes and all model flags unchanged before/after | F11-02, F11-05 |

### 20.4 Operational readiness — what is missing

These are activation blockers, not model defects. Each is an absence finding, verified by repository inventory:

| Missing control | Evidence | Consequence |
|---|---|---|
| Win64-specific activation procedure | No document; `docs/ml/WIN32_MODEL_ACTIVATION_PLAN.md` is Win32-scoped and explicitly a plan | Activation would be an undocumented sidecar edit |
| Rollback procedure | `docs/ml/PE_SUBTYPE_ROLLOUT.md` says a rollback plan is separate and does not provide one; P10 unchecked | No defined reversal, no tested reversal |
| Monitoring / drift design | No Win64 telemetry, alerting, or drift metric | Degradation would be invisible |
| Canary / shadow strategy | None found | Activation would be all-at-once |
| Performance baseline with thresholds | One-off benchmark, 2–3 samples, no deployment tie, no regression threshold | No definition of "too slow" or "too memory-heavy" |
| Active-path test coverage | Every Win64 test runs inactive | Active response shape and history attribution unproven |

The shell32 extraction tail (4.62 s to extract, 6.65 s end-to-end) is the clearest operational signal in the benchmark artifact, and the original report reproduces the number without treating it as a capacity question. That single file is 8.4 MiB; a queue of such files at the observed single-process latency is a deployment consideration that no document addresses.

### 20.5 Per-claim classification summary

**VERIFIED** (independently reproduced, no material qualification):

F1-02, F1-05, F2-01, F2-02, F2-04, F2-05, F2-07, F3-03, F3-04, F3-05, F4-01, F4-03, F5-01, F5-02, F5-04, F5-06, F5-07, F5-08, F5-10, F5-11, F6-01, F6-02, F6-04, F6-05, F7-01, F7-02, F7-04, F7-06, F7-07, F8-01, F8-02, F8-03, F8-04, F8-05, F9-01, F9-02, F9-04, F10-01, F10-04, F10-05, F11-01, F11-02, F11-05, F12-01, F12-04, F13-01, F13-02, F13-03, F13-04, F14-02, F14-03, F14-04, F14-05, F15-04, F15-05, F15-06, F16-01, F16-03, F16-04, F16-05, F16-06, F17-01, F17-03, F17-04, F17-05, F17-06, F18-01, F19-02, F19-03, F19-04.

**PARTIALLY VERIFIED** (reproduces in part or only under a qualification):

F1-01, F1-03, F1-04, F2-06, F3-06, F3-10, F4-02, F5-03, F5-05, F6-03, F6-06, F6-07, F9-03, F9-05, F10-02, F10-07, F11-03, F11-04, F12-02, F12-03, F13-05, F13-06, F13-07, F13-08, F14-01, F14-06, F15-01, F15-02, F15-03, F15-07, F15-08, F16-02, F18-02.

**FAILED** (contradicted by evidence):

F2-03 (`schema_id` is sorted, not ordered), F3-01 (train arithmetic), F3-02 (validation arithmetic), F3-07 (week distribution), F5-09 (family-gap completeness), F7-03 (RSS delta), F7-05 (file sizes), F8-06 (ELF lifecycle), F10-03 (test table), F10-06 (named6 subset), F17-02 (no upload test), F19-01 (no real-world upload), F19-05 (no evidence gaps).

**UNVERIFIED** (not disproved, not confirmable with available evidence):

F3-08 (no missing values at full width), F3-09 (all float32), F5-12 (benign rows are historical false positives), F6-08 (cross-version extractor parity), F16-07 (no new defects introduced).

**NOT APPLICABLE** (recommendation or narrative):

F15-09 (unknown unknowns), F18-03 (monitoring suggestions), F19-06 (future work).

### 20.6 What would change the decision

- **`READY` would require:** the six operational controls in §20.4 documented and exercised, plus an active-path test or an owner-approved activation rehearsal in a non-production environment. None of that may be created by this audit.
- **`NOT READY` would require:** a technical regression — for example a failed gate, a reproduced metric mismatch, a non-zero exact-hash overlap, or a schema/artifact mismatch. None was found.
- **`BLOCKED` would require:** an unresolved defect that makes activation unsafe regardless of procedure. None was found.

The candidate sits exactly where the evidence puts it: technically sound, operationally undocumented, and correctly inactive.

---

## 21. Reconciliation Ledger of Original Statements

This ledger classifies the original report's material statements. It is the closing record required by the reconciliation brief.

### 21.1 Confirmed

Statements that survive reconciliation without correction:

1. `win64_candidate` v0.3.0 is an XGBoost `EmberPEModel` for `win64` with 2,568 features and threshold 0.468. (F2-01, F2-05)
2. Artifact SHA-256 `8d9e49f0…` / 2,036,925 bytes and sidecar SHA-256 `66585be0…` / 95,203 bytes are correct. (F2-01, F11-01)
3. `contract_schema_id` `362aac2dd40866ec` is a digest of ordered names plus schema properties. (F2-02)
4. Runtime schema and sidecar feature names match exactly, 2,568 unique. (F2-04)
5. Test metrics and confusion matrix at 0.468 with `>=` reproduce exactly. (F4-01)
6. Per-week MCC range 0.9640–0.9762; all weeks above 0.96. (F4-03)
7. Exact SHA-256 test/train+validation overlap is zero. (F3-04, F5-01)
8. TLSH distinct universes are 519,501 train and 119,969 test. (F5-02)
9. 98 test rows share an exact TLSH digest with train+validation; MCC shift is negligible. (F5-03, F5-04)
10. Seen-family recall 98.52% (45,366/46,046) and unseen 96.65% (1,184/1,225) on attributed rows. (F5-07, F5-08)
11. Test split is 240,000 raw lines → 119,993 unique, with zero label conflicts. (F3-03, F3-05)
12. The model is routable and the inactive gate prevents invocation; a spy records zero calls. (F1-05, F9-01)
13. Win32 and universal models are active; Win64 is not. (F8-04, F8-05)
14. Strict boolean parsing, 71 tests, fail-safe invalid metadata, no auto-activation. (F8-01 to F8-03, F13-02, F13-03)
15. Defense in depth across capability, registry, and inference. (F13-01)
16. Refusal message is explicit and static scoring is preserved. (F13-04, F12-04)
17. The 232-test suite passes: 232 unique, 232 passed, 242 warnings, exit 0. (F10-01, F10-05)
18. No Win64-specific activation plan, monitoring plan, canary strategy, or performance baseline. (F14-02 to F14-05)
19. 26 protected files (superset of the original 19) are unchanged; the audit was read-only. (F11-02, F11-05)
20. DEF-015 and DEF-017 are resolved. (F16-05, F16-06)

### 21.2 Corrected

Statements that are arithmetically or factually wrong and are replaced by the reconciled value:

| # | Original statement | Reconciled value | Finding |
|---|---|---|---|
| 1 | Train 440,000 rows → 220,000 unique | 440,000 unique (220,000 malicious + 220,000 benign); 880,000 raw | F3-01 |
| 2 | Validation 80,000 rows → 40,000 unique | 80,000 unique (40,000 + 40,000); 160,000 raw | F3-02 |
| 3 | 10,000 rows per test week | Five weeks short: 9,997 / 9,999 / 9,999 / 9,999 / 9,999 | F3-07 |
| 4 | Malicious 50.00%, benign 50.01% | 50.0029% and 49.9971% | F3-06 |
| 5 | 1,999 distinct malicious families in train+val | 1,997 malicious (1,999 total strings, 2 benign-only) | F5-05 |
| 6 | Family overlap 83.0% | 82.902% | F5-06 |
| 7 | Family analysis covers test malicious rows | Covers 47,271 of 60,000; 12,729 null-family rows omitted (97.56% detected) | F5-09 |
| 8 | `schema_id` is digest of *ordered* feature names | Sorted, order-independent; ordered digest is `f5ca8b04…` | F2-03 |
| 9 | RSS delta +13.5 MB | 23,695,360 bytes = 23.70 MB | F7-03 |
| 10 | notepad ~100 KB; shell32 ~1.5 MB; kernel32 ~2.0 MB | 364,544 B; 8,806,864 B; 815,456 B | F7-05 |
| 11 | `test_pe_inference.py` has 20 tests; table sums to 232 | 15 tests; ELF 9 omitted; rows sum to 228 | F10-03 |
| 12 | Named6 is a subset of 232 including 51 extra tests | Not a subset: adds 51, omits 94, overlap 138, union 283 | F10-06 |
| 13 | ELF candidate is `is_active: false` (experimental only) | Production `models/ember_elf_candidate_v0.2.0.json` is `is_active: true` | F8-06 |
| 14 | 80 untracked files | 81 untracked porcelain entries | F11-04 |
| 15 | Registry method `verify_binding()` | `verify_bindings()` (plural), line 621 | F12-03 |
| 16 | "Required Threshold" FP-budget table | Reproduces only under the most conservative boundary; most-inclusive differs at budgets 1, 10, 100 | F4-02 |
| 17 | 98 TLSH "near-duplicates" | Exact-digest equality only; no distance test | F1-03, F5-03 |
| 18 | Threshold 0.468 is the max-MCC argmax | Rounded from exact validation argmax `0.4679379165172577` | F2-06 |
| 19 | Test duration 54.52 s is a property of the suite | Original artifact backs it, but a fresh run took 84.56 s | F10-02 |
| 20 | Parity table shows four bitwise-equal rows | Fourth (synthetic) has no byte comparison | F6-03 |

### 21.3 Superseded

Statements that were superseded by later evidence in the same repository, or that are true only under a narrower reading:

1. **"No Blockers" (§20.3)** is superseded by the report's own §14.2 and §17.3. Four operational controls are missing; they are blockers to the word "ready".
2. **"No End-to-End Upload: No live upload test (requires owner activation)"** is superseded by `test_win64_upload_through_http_gate_blocks_candidate` and `test_win64_feature_extraction_executed`, which use the real upload endpoint. An *active-prediction* upload test is still missing. (F17-02, F19-01)
3. **"No specific evidence gaps identified"** is superseded by the four gaps listed immediately above it and by the six gaps this reconciliation names. (F19-05)
4. **"This audit confirms the model is technically ready for explicit owner activation review"** is superseded as a *readiness* verdict by the separation of technical from operational readiness in §20. The technical evidence is upheld; the readiness label is not.
5. **"All 19 protected artifacts unchanged"** is superseded (strengthened) by 26 independently verified protected files.
6. **"The model is routable but never invoked"** remains true, but is now known to be enforced by a tested gate rather than only asserted.

### 21.4 Still unverified

Claims that were neither confirmed nor refuted, and what would be needed:

1. **Cross-version extractor parity** (F6-08). Requires PE bytes paired with training rows, or a documented extractor build digest. The corpus ships pre-extracted raw groups only.
2. **"No missing values" at full feature width** (F3-08). Requires a scan of all 2,568 keys across 119,993 raw records. Feasible, not performed.
3. **"All features float32"** (F3-09). Requires a per-row dtype audit of the stored representation.
4. **Benign detection-positive rows are historical false positives, not label errors** (F5-12). Requires sample access and label adjudication.
5. **"No new defects introduced"** (F16-07). Requires diff review and static analysis of the ten pre-existing modified tracked files.
6. **Active Win64 prediction behaviour** (F10-07). Requires activation, which this audit must not perform. Response shape, history attribution, active error handling, and active latency remain unobserved.
7. **Production canary, rollback, monitoring, and capacity behaviour** (F14-02 to F14-05). Requires documents and procedures that do not exist and may not be created here.

### 21.5 Closing statement

The candidate is correctly inactive and should remain so until the owner reviews the technical package and the four operational prerequisites are satisfied. Nothing in this reconciliation supports flipping `is_active` to `true`, and nothing in it requires changing the model, its artifact, its sidecar, or any test.

The original report's technical evidence is, in the main, sound. Its arithmetic, several of its lifecycle and test claims, and its readiness conclusion are not. Both the original values and the reconciled values are preserved above so that the owner can see exactly where they diverge.

— End of reconciliation —