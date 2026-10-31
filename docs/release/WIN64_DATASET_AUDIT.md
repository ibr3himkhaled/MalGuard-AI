# Win64 Dataset Audit — EMBER2024

**Date:** 2026-10-31
**Scope:** Win64 PE only (no Win32, DotNet, APK, PDF, or ELF rows are used)
**Source:** Official EMBER2024 release, `file_type="Win64"`
**Raw samples:** none downloaded, none executed — feature rows only

---

## 1. What was acquired

| Item | Value |
|------|-------|
| Dataset | EMBER2024 (arXiv:2506.05074) |
| Distribution | `https://huggingface.co/datasets/joyce8/EMBER2024` |
| Train archive | `Win64_train.zip` |
| Train archive bytes | 5,853,142,901 |
| Train archive SHA-256 | `7b050100ce7bd87149bbfca442de3e02d4bf97d51251566caec2581eebe799fd` |
| Train archive members | 52 weekly JSONL files |
| Uncompressed size | 26.20 GB |
| Test files | 12 weekly `*_Win64_test.jsonl` (weeks 52–63) |
| Local root | `D:\MalGuard-ResearchData\EMBER2024\Win64\` |
| Feature extractor | `thrember 0.1.0` `PEFeatureExtractor` (EMBER2024 PE Feature Version 3) |

The train archive was **streamed** member-by-member out of the zip. It was never
unpacked to disk: free space on `D:` was ~1.9 GB during this work, so a full
extraction was not possible and not attempted.

## 2. Corpus identity

A one-time digest is computed over the sorted `[name, sha256]` pairs of every
corpus file (archive + 12 test files):

```
bb59f3638e6e4b4d442b3bcc0e82467f3b2842d5a621064988d32ccbf3143bab
```

Recorded in `experiments/win64_v030/dataset_identity.json` together with the
per-file byte counts and SHA-256 values.

### 2.1 Test files (official weeks 52–63)

| Week | File | Bytes | SHA-256 |
|------|------|-------|---------|
| 52 | `2024-09-22_2024-09-28_Win64_test.jsonl` | 482,385,466 | `0391343fff5b8d1f310732f9950318d82c8c3d8bf55ac4ee4053ed4143f0cd44` |
| 53 | `2024-09-29_2024-10-05_Win64_test.jsonl` | 447,871,748 | `0f41c07914861135f66c53fe53a86e4660b861592a579726754a04e87051be43` |
| 54 | `2024-10-06_2024-10-12_Win64_test.jsonl` | 463,854,205 | `4b7a0fbab6dbdce4b940b7f84d3cfdace56f175cafd1432d23a8bb22b0181588` |
| 55 | `2024-10-13_2024-10-19_Win64_test.jsonl` | 477,021,676 | `872a5084172edca635d9f20407e5e049274fa526cb22fdf537d25b95a3b499b2` |
| 56 | `2024-10-20_2024-10-26_Win64_test.jsonl` | 464,091,283 | `563c247bf2f7838a4edc4d46bf08b5f7583eff6658ed8404db2af0bd39b9e135` |
| 57 | `2024-10-27_2024-11-02_Win64_test.jsonl` | 433,715,922 | `655f52ce81f73cc003146060f1cbf7d552c224fa72253df62a838d947e9c01ef` |
| 58 | `2024-11-03_2024-11-09_Win64_test.jsonl` | 460,953,307 | `8e925b5090da0ce4357fbf3829707b729ee60d75b37d23433b08dfebd36d234d` |
| 59 | `2024-11-10_2024-11-16_Win64_test.jsonl` | 430,735,760 | `da3a6f4e806b70718f589635cb53ee0a3876ff4af21c8b10cfa16e89963567c7` |
| 60 | `2024-11-17_2024-11-23_Win64_test.jsonl` | 406,667,539 | `09655d223faca798f286d7bdd3c4ddfc726132dbd26f2800a0423ee3064a2d44` |
| 61 | `2024-11-24_2024-11-30_Win64_test.jsonl` | 432,344,455 | `cb1cfdff97b86334fe0167dabc3c602fc1d0346b40936936d074d6e82d39ea0f` |
| 62 | `2024-12-01_2024-12-07_Win64_test.jsonl` | 470,729,197 | `c51e2f7826eefd6609d4fe82bc0d05412421ddcad9a30f6cc3947644ee7e5a58` |
| 63 | `2024-12-08_2024-12-14_Win64_test.jsonl` | 448,606,061 | `8ceaad2bd5a736abc35a308dc177ba08ea326faf52402f1b2f1b9f8f39e090c1` |

## 3. Duplicate rows — why deduplication is mandatory

The train split ships **two rows per unique file**: 1,040,000 lines reduce to
520,000 unique SHA-256 values. Every one of the 52 weekly files is affected
identically: 20,000 lines / 10,000 unique.

Training on the raw line count would therefore double-count every sample and
leak each file into both a "positive" and "negative" ordering pass. The trainer
performs **global SHA-256 deduplication across the whole corpus**, keeping the
first occurrence in week order, before any row reaches a feature matrix.

| Split | Raw lines | Unique SHA-256 |
|-------|-----------|----------------|
| Train weeks 0–51 | 1,040,000 | 520,000 |
| Test weeks 52–63 | — | 119,993 (59,993 benign / 60,000 malicious) |

The test split is already unique: 119,993 rows, not 120,000, because the
official files contain seven duplicate identities across the twelve weeks.

## 4. Chronological split (never randomised, official test frozen)

| Purpose | Weeks | Unique rows | Notes |
|---------|-------|-------------|-------|
| Train | 0–43 | 440,000 | earliest 44 weeks |
| Validation | 44–51 | 80,000 | used for the decision threshold only |
| Official test | 52–63 | 119,993 | scored **once**, after the threshold was frozen |

The test weeks are the official EMBER2024 test weeks. They were not used for
hyper-parameter choice, early stopping, threshold selection, or any comparison
between runs. Threshold selection is argmax MCC on validation weeks 44–51 and is
never re-chosen after the test pass.

Any test row whose SHA-256 also appears in the train split is excluded and
counted in the training record rather than being trained on.

## 5. Feature contract

The model consumes the **full EMBER2024 PE Feature Version 3** vector: 2,568
float32 values in 12 fixed groups.

| Group | Dims | Group | Dims |
|-------|------|-------|------|
| general | 7 | imports | 1,282 |
| histogram | 256 | exports | 129 |
| byteentropy | 256 | datadirectories | 34 |
| strings | 177 | richheader | 33 |
| header | 74 | authenticode | 8 |
| section | 224 | pefilewarnings | 88 |
| **total** | | | **2,568** |

The dataset rows carry these groups as top-level keys (`general`, `histogram`,
`byteentropy`, `strings`, `header`, `section`, `imports`, `exports`,
`datadirectories`, `richheader`, `authenticode`, `pefilewarnings`) alongside
`week_id`, `file_type`, `sha256`, and `label`. There is **no** top-level
`features` dictionary; `PEFeatureExtractor.process_raw_features(row)` consumes a
row directly and returns the ordered `(2568,)` vector.

This contract is deliberately **not** the 373-column MalGuard PE contract used
by `win32_candidate`, nor the 619-column EMBER ELF contract. See
`WIN64_AI_IMPLEMENTATION_REPORT.md` for why the two PE contracts are kept
separate in the registry.

## 6. What this audit does not claim

- No raw Win64 binaries were downloaded, extracted, or executed.
- No pretrained EMBER model or baseline checkpoint was used.
- No Win32, DotNet, APK, PDF, or ELF record entered the Win64 training or
  evaluation matrices.
- No row was synthesised, relabelled, or reassigned to a different week.
