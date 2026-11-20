# APK Dataset Quality Audit — MalGuard AI

**Status:** in progress — mandatory pre-training gate
**Phase:** Android APK dedicated candidate program
**Date:** 2026-11-03
**Depends on:** `docs/research/APK_DATASET_RESEARCH.md`, `docs/datasets/*`

---

## 1. Purpose

This audit is the mandatory pre-training gate of the Android APK dataset phase. It
verifies, before any model training:

1. **Integrity** of downloaded artifacts (hashes, formats, truncation, invalid records,
   feature dimensions, NaN/inf, duplicate columns, duplicate hashes).
2. **Duplicate handling** policy (exact SHA-256 identity; conflicting labels; package-name
   repeats; near-duplicates).
3. **Label quality** (uncertainty handling; VT-threshold consistency; family metadata).
4. **Feature-leakage prevention** (target-derived fields must not become features).

Nothing in this audit may be bypassed, relaxed, or papered over. Any exclusion must be
documented with reason.

---

## 2. Audit Scope

- **In scope now:** EMBER2024 APK corpus (local, fully audited previously) and LAMDA
  (identified as provisional primary candidate; full audit pending first acquisition).
- **Pending:** LAMDA integrity/duplicate/label audits after download; external corpora
  (CCCS-CIC-AndMal-2020, Droidware, AndroMD, MH-1M) pending acquisition and audit.

## 3. Integrity Audit

| Check | EMBER2024 APK (verified) | LAMDA (pending download) |
|---|---|---|
| Source hash / file hash verification | via `datasets/MANIFEST.json` + HF cache refs | pending acquisition |
| Format validation (JSONL / parquet) | done via pipeline `prepare` reconciliation (`reconciles: true`) | pending |
| Truncated / corrupted files | not observed | pending |
| Invalid records | 0 excluded | pending |
| Expected feature dimensions | 231-name universal contract enforced (`check_record_coverage`) | pending |
| NaN / infinite values | not applicable (floats zero-filled / finite) | pending |
| Duplicate feature columns | not applicable (fixed contract) | pending |
| Duplicate sample hashes | 256,000 duplicate rows removed (512,000 → 256,000) | pending |

## 4. Duplicate Handling

Policy applied by `scripts/ml/train_apk_candidate.py` and reviewed in the expansion
reports:

- Identity: sample SHA-256 (`sha256`); one row per hash.
- Runs before splitting; survivor independence preserved.
- Label-conflict policy: group whose members disagree on label is **excluded entirely**,
  never majority-voted, never first-writer resolved.
- Duplicate rows with different hashes: reported separately (near-duplicate analysis is
  not yet performed for LAMDA).

EMBER2024 APK result: `duplicates_removed = 256,000`, `label_conflict_rows_excluded = 0`,
`reconciles = true`.

## 5. Label Quality

### 5.1 LAMDA label policy (as documented by LAMDA; to be re-verified post-download)

- `vt_detection >= 4` → malicious.
- `vt_detection == 0` → benign.
- `1 <= vt_detection <= 3` → uncertain → **excluded from supervised binary training** unless
  the research justifies separate treatment (LAMDA does not; it uses the threshold).
- `vt_count` retained as label-confidence metadata only.
- Family labels via AVClass2 retained for evaluation; not used as a training feature.

### 5.2 Consistency and leakage-relevant checks pending

- Consistency between supplied binary label and documented VirusTotal rule: **pending**.
- Do not assume benign-labeled samples are independently proven harmless: **accepted
  risk, documented** (VT consensus).

## 6. Feature-Leakage Prevention

The following must never become predictive features merely because they are present:

- SHA-256, MD5/SHA-1, sample filename.
- Package name (unless a controlled experiment justifies it).
- Malware family label, binary target, VirusTotal detection count.
- Submission timestamps, year/month (used only to define temporal splits).
- Post-analysis verdicts / target-derived metadata.

These may be used for deduplication, stratification, labeling, grouping, reporting only.

LAMDA-specific: BoW token features derived from static analysis are model-eligible; the
metadata fields above are not.

## 7. Final Usable Counts and Exclusions

| Corpus | Stage | Rows | Exclusions | Notes |
|---|---|---:|---|---|
| EMBER2024 APK | before dedup | 512,000 | 0 invalid | digest `2cfc3f7e…`, split `d60b00b2…` |
| EMBER2024 APK | after SHA dedup | 256,000 | 256,000 duplicates removed | label conflicts 0 |
| EMBER2024 APK | fit population | 208,000 (176,000 train + 32,000 validation) | — | temporal carve-out |
| EMBER2024 APK | held-out test | 48,000 | — | read once, final evaluation |
| LAMDA | advertised | 2,016,762 (earlier revision) | — | current snapshot ≈1.01M |
| LAMDA | usable (pending download) | **TBD** | — | final ledger to be written post-acquisition |

Exclusions ledger for EMBER2024 APK: 256,000 duplicate rows removed; 0 invalid; 0 label
conflicts. No rows silently dropped beyond those with documented reasons.

## 8. Open Quality Items

1. LAMDA: post-download SHA-256 dedup, conflicting-label detection, year/month coverage,
   class distribution, effective variance threshold confirmation.
2. LAMDA: resolve advertised-vs-snapshot row count.
3. LAMDA: label-vs-VT-rule consistency verification.
4. External corpora: pending acquisition and integrity audits.

## 9. Conclusion

The mandatory pre-training quality gate has been **partially cleared** by repository
evidence for the incumbent APK corpus and **not yet cleared** for the provisional LAMDA
candidate. No training may proceed on LAMDA until Section 7's LAMDA usable counts are
finalized and the open items in Section 8 are closed.

## 10. LAMDA Acquisition and Integrity Status (2026-11-03 update)

After the live Hugging Face acquisition (`scripts/ml/lamda_acquire_baseline.py`) and
inspection (`scripts/ml/lamda_inspect.py`, `scripts/ml/lamda_dedup_summary.py`,
`scripts/ml/lamda_feature_diag.py`):

- **Acquisition:** Baseline config files for years 2013, 2014, 2016–2025 downloaded to
  `E:/Malguard_External/android/lamda_baseline` (git-ignored external root).
- **Measured contents:** 1,008,381 rows across train+test; 0 null hashes; 0 duplicate
  SHA-256 hashes; 4,561 binary Int8 feature columns (`feat_0..feat_4560`), **0 nulls**,
  max value **1**.
- **Dedup audit:** **cleared** — all 1,008,381 rows have unique SHA-256 hashes; no
  duplicates to remove; no label conflicts detected at the hash level.
- **Advertised-vs-measured:** resolved — advertised 2,016,762 = 2 × measured 1,008,381.
- **Integrity gate status: NOT YET CLEARED** — label-conflict audit (within/between
  hash groups) and final usable-row ledger still pending before training.

## 11. Reading Order for the Quality Audit

1. `docs/research/APK_DATASET_RESEARCH.md`
2. `docs/reports/WIN64_OPERATIONAL_READINESS_IMPLEMENTATION.md`
3. `docs/ml/APK_MODEL_EXPANSION_REPORT.md`
4. Project brief: Sections 2, 5, 7, 8.