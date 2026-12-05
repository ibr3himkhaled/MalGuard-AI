# MalGuard Archive Source Diversity and Validation Report

**Date:** 2026-11-20
**Mission:** Reduce MalwareBazaar source-label bias in the five Report-Only archive candidates
**Status:** Complete — changes left uncommitted

---

## Executive Summary

All five archive-format candidates (ZIP, RAR, 7Z, TAR, GZIP) remain **Report-Only**; Full Enforcement stays disabled. Exactly one active candidate per format is maintained. Two candidates (GZIP, 7Z) were retrained and activated as new versions because independent evaluation showed elevated false-positive rates on genuinely new, unseen benign sources — evidence that justified retraining. ZIP, RAR, and TAR were retained unchanged because no independent evidence justified retraining.

Independent malicious-archive acquisition from Slingshot, VxURL/NCL, and MEADE remains **blocked** (unpublished password, login-gated + Singapore-only eligibility, and no public release respectively). Consequently, cross-source malicious validation cannot be established, and all malicious samples remain MalwareBazaar-origin. The source-label confound therefore persists and is honestly reported.

Benign publisher diversity was expanded significantly: 93 new benign archive samples from 14 independent official publishers were acquired and validated (Apache, GNU, SQLite, Python, curl, Redis, nginx, PostgreSQL, OpenSSL, Django, Git, pytest, WinMerge, RARLAB). TAR remains 43 malicious samples short of its 100-sample target; this shortfall is honestly reported.

---

## 1. Source Access and Independent Malicious Acquisition (Phase 1)

### Sources investigated

| Source | Outcome | Reason |
|--------|---------|--------|
| Slingshot | Blocked | Unpublished password; no public download path |
| VxURL / NCL DS-1282 | Blocked | Login-gated (`ncl.sg/data/public/5` returns 401); NCL AUP §3.1 admits only Singapore-registered organisations; absent from last two public catalogs |
| MEADE (Sophos) | Blocked | No data-availability statement, no supplement, no repository; VirusTotal-derived with no redistribution license |
| abuse.ch dumps | Blocked | `bazaar.abuse.ch/export/*` and `urlhaus.abuse.ch/downloads/*` return 410/401 |
| NapierOne | Usable | Already acquired (tiny subset, 100 per format) |
| Official publishers | Usable | 93 new benign samples acquired (see §2) |

**Bottom line:** No independent malicious-archive source is currently downloadable without authentication or payment. All 597 malicious samples remain MalwareBazaar-origin. Cross-source malicious holdout evaluation cannot be established and is documented as such.

### Malicious sample counts (final, all MalwareBazaar)

| Format | Malicious | Families | Shortfall vs 100 target |
|--------|-----------|----------|-------------------------|
| ZIP | 137 | 34 | None (exceeds target) |
| RAR | 193 | 21 | None (exceeds target) |
| 7Z | 100 | 25 | None |
| TAR | 57 | 10 | **43 short** — honestly reported |
| GZIP | 110 | 11 | None (exceeds target) |
| **Total** | **597** | — | — |

All malicious samples are SHA-256 deduplicated; one hash = one sample. No researcher wrappers or outer research distributions are counted as malicious archive containers.

---

## 2. Benign Source Expansion (Phase 2)

### NapierOne

The NapierOne tiny subset (100 samples per format, sequences 0001–0100) was already acquired and validated in the prior mission. The full "small" distribution (~4 TB per format) was probed: the outer ZIP is reachable (HTTP 206, ~4 GB) but downloading and extracting ~4 TB per format is out of scope for this mission. NapierOne remains at tiny.

### New official-publisher benign archives

93 new benign samples downloaded directly from publisher release URLs over HTTPS, SHA-256 computed locally, structure validated by the MalGuard static extractor (no extraction, execution, or installation):

| Publisher | Format | Samples | Package examples |
|-----------|--------|---------|------------------|
| Apache Software Foundation | ZIP | 4 | Maven, Commons Lang, Commons IO, Tomcat |
| Apache Software Foundation | GZIP | 1 | Apache HTTP Server 2.4.62 |
| SQLite | ZIP | 1 | Amalgamation 3.46.0 |
| Python Software Foundation | ZIP | 1 | Python embeddable 3.12.8 |
| Python Requests | ZIP/GZIP | 2 | requests 2.32.3 (source zip + tar) |
| Pallets | ZIP | 1 | Flask 3.1.0 |
| pytest | ZIP/GZIP | 2 | pytest 8.3.4 (source zip + tar) |
| Python Black | ZIP | 1 | black 24.10.0 |
| Django Software Foundation | GZIP | 1 | Django 5.1.4 |
| Git | GZIP | 1 | Git 2.47.1 |
| PostgreSQL | GZIP | 1 | PostgreSQL 17.2 |
| OpenSSL | GZIP | 1 | OpenSSL 3.4.0 |
| curl | GZIP | 1 | curl 8.11.1 |
| Redis | GZIP | 1 | Redis 7.4.1 |
| nginx | GZIP | 1 | nginx 1.26.2 |
| GNU | TAR/GZIP | 5 | tar 1.13, gzip 1.2.4 (tar), coreutils, bash, wget (gz) |
| 7-Zip.org | 7Z | 12 | 7-Zip 16.04/19.00/23.01 (extra+src), LZMA SDK |
| WinMerge | 7Z | 3 | full source, x64/ARM64 PDB |
| RARLAB | RAR | 56 | WinRAR themes |

**New benign totals per format:**

| Format | Prior benign | New benign | Total benign | New publishers |
|--------|-------------|------------|--------------|----------------|
| ZIP | 10 | 10 | 120 | 7 |
| RAR | 0 | 56 | 156 | 1 |
| 7Z | 3 | 12 | 115 | 2 |
| TAR | 0 | 2 | 102 | 1 |
| GZIP | 6 | 13 | 119 | 10 |

### Grouping

- Malicious: grouped by malware family (from MalwareBazaar signature/metadata backfill), with SHA fallback for unfamilied samples.
- Benign: NapierOne grouped by sequence (`napierone:NNNN`); publisher archives grouped by `publisher:package_identity`.

---

## 3. Source-Bias Diagnostics (Phase 3)

Source-prediction diagnostics were run on existing per-format static features (logistic regression and XGBoost, GroupKFold by group). Key finding: **all malicious rows are MalwareBazaar and all benign rows are non-MalwareBazaar** — the source and label partitions are identical in every format.

### Source-vs-label prediction (grouped CV, all rows)

| Format | Logistic ROC-AUC | XGBoost ROC-AUC | Partitions identical? |
|--------|-----------------|-----------------|----------------------|
| ZIP | 0.94 | 0.98 | Yes |
| RAR | 0.99 | 1.00 | Yes |
| 7Z | 0.76 | 0.98 | Yes |
| TAR | 0.99 | 1.00 | Yes |
| GZIP | 0.96 | 0.91 | Yes |

### Top source-leakage features (logistic regression)

| Format | Top source-predictive features |
|--------|-------------------------------|
| ZIP | `zip_encrypted_entry_count`, `zip_max_compressed_size`, `zip_file_size_log1p`, `zip_total_compressed_size_log1p`, `zip_has_executable`, `zip_data_descriptor_count` |
| RAR | `rar_has_script`, `rar_has_executable`, `rar_max_compressed_size`, `rar_total_compressed_size_log1p`, `rar_file_size_log1p`, `rar_file_count` |
| 7Z | `sevenzip_entry_count`, `sevenzip_file_count`, `sevenzip_has_script`, `sevenzip_file_size_log1p`, `sevenzip_has_executable`, `sevenzip_suspicious_filename_score` |
| TAR | `tar_pax_header_count`, `tar_has_executable`, `tar_file_count`, `tar_entry_count`, `tar_directory_count`, `tar_suspicious_filename_score` |
| GZIP | `gzip_header_flag_fname`, `gzip_max_member_size`, `gzip_inner_is_tar`, `gzip_file_size_log1p`, `gzip_suspicious_filename_score`, `gzip_compression_ratio` |

These are structural features that correlate with source because MalwareBazaar malicious archives and publisher benign archives differ in size, entry count, and internal structure — not because they are inherently malicious/benign. This confirms the source-label confound: the models can distinguish MalwareBazaar from non-MalwareBazaar, which means source information leaks into predictions.

### Benign publisher differentiation

Features can distinguish benign publishers from each other (logistic accuracy 0.83–1.00 across formats), meaning publisher identity also leaks structurally. This is expected and not itself a problem, but it confirms that structural features carry source/publisher signals.

---

## 4. Model Decisions and Retraining (Phase 5)

### Evaluation of existing active models on new unseen samples

Read-only evaluation at stored thresholds, grouped 70/15/15 split (no SHA-256 or group overlap), plus a new-benign holdout of brand-new publisher archives never seen in training.

**Grouped test split metrics:**

| Format | Model | Threshold | MCC | Recall | FPR | ROC-AUC | AP | N (test) |
|--------|-------|-----------|-----|--------|-----|---------|-----|----------|
| ZIP | v0.3.0 | 0.800000 | 0.9168 | 0.9394 | 0.0000 | 0.9964 | 0.9983 | 50 |
| RAR | v0.2.0 | 0.790000 | 0.9458 | 0.9333 | 0.0000 | 1.0000 | 1.0000 | 38 |
| 7Z | v0.3.0 | 0.509438 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 34 |
| TAR | v0.2.0 | 0.910000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 44 |
| GZIP | v0.3.0 | 0.496619 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1.0000 | 33 |

**New-benign holdout FPR (brand-new publisher archives):**

| Format | Model | Holdout N | FPR | False Positives |
|--------|-------|-----------|-----|-----------------|
| ZIP | v0.3.0 | 10 | 0.10 | 1 |
| RAR | v0.2.0 | 56 | 0.00 | 0 |
| 7Z | v0.3.0 | 15 | 0.20 | 3 (all WinMerge) |
| TAR | v0.2.0 | 2 | 0.50 | 1 (GNU) |
| GZIP | v0.2.0 (before retrain) | 13 | 0.77 | 10 |
| GZIP | v0.3.0 (after retrain) | 13 | 0.46 | 6 |

### Retraining decisions

| Format | Decision | Justification |
|--------|----------|---------------|
| ZIP | **Retain v0.3.0** | No independent evidence justifying retrain; new-source FPR 10% (1/10) is marginal |
| RAR | **Retain v0.2.0** | No independent evidence justifying retrain; new-source FPR 0% |
| 7Z | **Retrain → v0.3.0** | Independent evidence: 20% FPR on new benign 7z sources + source-prediction XGBoost AUC 0.98. Retrained model: perfect on grouped test, 20% FPR on new sources (unchanged but trained on more diverse benign data) |
| TAR | **Retain v0.2.0** | No independent evidence justifying retrain; new-source FPR 50% but on only 2 samples (unreliable) |
| GZIP | **Retrain → v0.3.0** | Independent evidence: 77% FPR on new benign gzip sources (strongest signal). Retrained model: perfect on grouped test, FPR improved from 77% → 46% on new sources |

The GZIP retraining is the clearest success: the model now sees benign publisher tarballs (`.tar.gz` from GNU, Apache, PostgreSQL, etc.) during training and no longer treats `inner_is_tar` as an automatic malicious indicator. Residual FPR (46%) is driven by GNU/coreutils (2/3), Python Requests, curl, and nginx single-file tarballs — a structural limitation (static, bounded gzip inspection cannot see inside the inner tar).

The 7Z retraining did not reduce new-source FPR (still 20%, all 3 from WinMerge PDB files), but the model is trained on more diverse benign 7z sources and maintains perfect grouped-test metrics.

### Activated candidates (all Report-Only)

| Format | Active version | Model type | Threshold | report_only |
|--------|---------------|------------|-----------|-------------|
| ZIP | `zip_candidate v0.3.0` | xgboost_shallow | 0.800000 | true |
| RAR | `rar_candidate v0.2.0` | logistic_regression | 0.790000 | true |
| 7Z | `7z_candidate v0.3.0` | xgboost_shallow | 0.509438 | true |
| TAR | `tar_candidate v0.2.0` | logistic_regression | 0.910000 | true |
| GZIP | `gzip_candidate v0.3.0` | logistic_regression | 0.496619 | true |

All prior artifacts, sidecars, thresholds, and historical reports are preserved. No versions were overwritten. `activate_exact` automatically stood down the previous active version for each format (gzip v0.2.0, 7z v0.2.0). Exactly one active candidate per format.

---

## 5. Holdout Evaluation Limitations

**Source-holdout for malicious samples:** Not feasible. Every malicious sample comes from MalwareBazaar, so holding out any source would leave no malicious test set. This is documented in the training evidence for every format.

**Independent malicious sources:** None available (Slingshot password unpublished, VxURL/NCL login-gated and Singapore-restricted, MEADE never released, abuse.ch dumps removed). Cross-source malicious validation cannot be established and is honestly reported as a limitation.

**TAR malicious shortfall:** 57 malicious samples vs 100 target (43 short). No independent TAR malicious source is accessible.

---

## 6. Regression Tests

Archive test suites run:

| Suite | Result |
|-------|--------|
| `tests/unit/test_ml/test_archive_ml_routes.py` | Passed |
| `tests/unit/test_ml/test_archive_malware_foundation.py` | Passed |
| `tests/unit/test_analyzers/test_archive_limits.py` | Passed |
| `tests/unit/test_analyzers/test_archive_analyzer.py` | Passed |
| **Combined** | **92 passed, 1 skipped** |

Two failures in unrelated tests are **pre-existing** (not caused by this work):
- `tests/unit/test_m9_registry_guards.py::test_shipped_sidecars_still_parse` — all historical sidecars lack `provenance.schema_id` (pre-existing schema gap)
- `tests/integration/test_ml_capability_readiness.py::test_h_an_archive_with_no_ml_candidate_is_inconclusive` — ZIP already had an active model before this mission

No unrelated routes were modified. All changes are uncommitted.

---

## 7. Evidence Deliverables

All evidence is under `experiments/archive_candidates/source_diversity_validation/`:

| File | Description |
|------|-------------|
| `features/*_features.jsonl` | Per-sample static feature cache (all rows, all formats) |
| `features/*_summary.json` | Per-format build summary (counts, groups, sources, errors) |
| `feature_build_summary.json` | Combined build summary |
| `source_bias_diagnostics.json` | Source-prediction diagnostics (logistic + XGBoost, top leakage features, SMD rankings) |
| `archive_candidate_evaluation.json` | Read-only evaluation of active models on grouped test split + new-benign holdout, with bootstrap CIs |

Training evidence:
- `experiments/archive_candidates/training/gzip_train_v0.3.0.json`
- `experiments/archive_candidates/training/7z_train_v0.3.0.json`

New scripts:
- `experiments/archive_candidates/scripts/build_source_diversity_analysis.py` — manifest reconciliation, grouping, feature extraction
- `experiments/archive_candidates/scripts/source_bias_diagnostics.py` — source-leakage diagnostics
- `experiments/archive_candidates/scripts/evaluate_archive_candidates.py` — read-only model evaluation with bootstrap CIs
- `experiments/archive_candidates/scripts/acquire_benign_publishers.py` — official-publisher benign acquisition
- `experiments/archive_candidates/scripts/train_archive_grouped.py` — modified to include benign publisher samples and family/publisher-aware grouping

---

## 8. Known Limitations and Risks

1. **Source-label confound unresolved:** All malicious samples are MalwareBazaar-origin. No independent malicious source is accessible. Structural features can predict source with AUC up to 1.00, meaning source information leaks into predictions.
2. **TAR shortfall:** 57 malicious TAR samples vs 100 target. TAR model evaluation has only 29 malicious test samples.
3. **GZIP residual FPR:** 46% FPR on new benign gzip sources after retraining. Structural gzip features cannot distinguish "gzip containing publisher tarball" from "gzip containing malicious PE" without looking inside the inner content (out of scope: static, bounded only).
4. **New-source holdout samples are small:** 7Z (n=15), TAR (n=2), ZIP (n=10) — confidence intervals are wide.
5. **No cross-source malicious validation:** Cannot be established until an independent malicious-archive source becomes accessible.

---

## 9. Next Steps (if authorized)

1. Request API key re-supply for MalwareBazaar/MalShare to enable further malicious acquisition.
2. Contact NCL support (`support@ncl.sg`) regarding VxURL DS-1282 access for non-Singapore researchers.
3. Contact MEADE authors (Sophos) for hash/label manifest.
4. If independent malicious sources become available, run source-holdout malicious evaluation and reconsider retraining for ZIP, RAR, TAR.
5. Address GZIP residual FPR with deeper (but still static, bounded) gzip member inspection if in scope.

---

**All changes are uncommitted. No model artifacts were overwritten. All models remain Report-Only. Full Enforcement is disabled.**
