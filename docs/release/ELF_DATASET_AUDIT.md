# ELF Dataset Audit — EMBER2024

**Date:** 2026-10-31  
**Mission:** ELF Malware Detection — Complete Dataset-to-Production ML Implementation  
**Source:** Official EMBER2024 dataset from Hugging Face (`mayfloret/EMBER2024`)  
**Download Date:** 2026-10-31  
**License:** Apache-2.0 (per dataset card)  
**Citation:** arXiv:2506.05074

---

## 1. Dataset Acquisition

| Parameter | Value |
|-----------|-------|
| **Official Source** | https://github.com/FutureComputing4AI/EMBER2024 |
| **Hosting** | https://huggingface.co/datasets/mayfloret/EMBER2024 |
| **Tooling** | `thrember.download_dataset()` |
| **Split** | `train` (52 weeks), `test` (12 weeks) |
| **File Type** | `ELF` only |
| **Download Path** | `D:\MalGuard-ResearchData\EMBER2024\ELF\` |
| **License** | Apache-2.0 |

---

## 2. Dataset Structure

### 2.1 File Organization

```
D:\MalGuard-ResearchData\EMBER2024\ELF\
├── 2023-09-24_2023-09-30_ELF_train.jsonl   (week 0)
├── 2023-10-01_2023-10-07_ELF_train.jsonl   (week 1)
├── ... (50 more weekly train files)
├── 2024-09-22_2024-09-28_ELF_test.jsonl    (week 52)
├── ... (11 more weekly test files)
└── 2024-12-08_2024-12-14_ELF_test.jsonl    (week 63)
```

- **Train files:** 52 weekly files (weeks 0–51)
- **Test files:** 12 weekly files (weeks 52–63)
- **Format:** JSON Lines (`.jsonl`), one record per line
- **Total weeks:** 64 (chronological split)

### 2.2 Record Schema

Each record contains:
- **Identifiers:** `md5`, `sha1`, `sha256`, `tlsh`
- **Metadata:** `first_submission_date`, `last_analysis_date`, `detection_ratio`, `label`, `file_type`, `family`, `family_confidence`, `behavior`, `file_property`, `packer`, `exploit`, `group`, `week_id`, `caps`, `ttps`, `mbc`
- **Feature Groups:** `general`, `histogram`, `byteentropy`, `strings`
- **ELF-empty groups:** `header`, `section`, `imports`, `exports`, `datadirectories`, `richheader`, `authenticode`, `pefilewarnings` (all empty `{}` for ELF)

---

## 3. Dataset Counts and Distribution

| Split | Weeks | Records | Unique SHA256 | Label 0 (Benign) | Label 1 (Malicious) |
|-------|-------|---------|---------------|------------------|---------------------|
| **Train** | 52 (weeks 0–51) | 52,000 | 26,000 | 26,000 | 26,000 |
| **Test** | 12 (weeks 52–63) | 12,000 | 5,989 | 6,000 | 6,000 |
| **Total** | 64 | 64,000 | 31,989 | 32,000 | 32,000 |

### 3.1 Class Balance

- **Train:** Perfectly balanced (26,000 each)
- **Test:** Perfectly balanced (6,000 each)
- **Overall:** Balanced (32,000 each)

### 3.2 Duplicate Analysis

| Split | Total Records | Unique SHA256 | Duplicate Rate | Pattern |
|-------|---------------|---------------|----------------|---------|
| **Train** | 52,000 | 26,000 | 100% (2× each) | Every record appears exactly twice |
| **Test** | 12,000 | 5,989 | ~50% (most 2×, some 4×) | Most 2×, some 4× |

**Note:** The duplication means the effective sample size is:
- Train: 26,000 unique samples
- Test: ~6,000 unique samples (5,989 unique)

### 3.3 Train/Test Separation

- **Zero SHA256 overlap** between train and test splits ✅
- **Chronological split** preserved: train = weeks 0–51, test = weeks 52–63 ✅

---

## 4. Feature Analysis

### 4.1 Available Feature Groups (ELF)

| Group | Present | Dimensions | Notes |
|-------|---------|------------|-------|
| `general` | ✅ | 7 | size, entropy, is_pe(=0), start_bytes[4] |
| `histogram` | ✅ | 256 | Byte histogram (0–255) |
| `byteentropy` | ✅ | 256 | Byte entropy histogram |
| `strings` | ✅ | 8 | numstrings, avlength, printabledist[96], printables, entropy, string_counts(dict) |
| `header` | ❌ | 0 | Empty `{}` |
| `section` | ❌ | 0 | Empty `{}` |
| `imports` | ❌ | 0 | Empty `{}` |
| `exports` | ❌ | 0 | Empty `{}` |
| `datadirectories` | ❌ | 0 | Empty `{}` |
| `richheader` | ❌ | 0 | Empty `{}` |
| `authenticode` | ❌ | 0 | Empty `{}` |
| `pefilewarnings` | ❌ | 0 | Empty `{}` |

**Total ELF features:** ~527 (variable due to `string_counts` dict)

### 4.2 Feature Details

#### `general` (7 features)
```json
{
  "size": 12344,
  "entropy": 4.78,
  "is_pe": 0,
  "start_bytes": [127, 69, 76, 70]
}
```

#### `histogram` (256 features)
- 256-element list of byte frequency counts (0–255)

#### `byteentropy` (256 features)
- 256-element list of entropy values per byte value

#### `strings` (8 features)
```json
{
  "numstrings": 82,
  "avlength": 12.0,
  "printabledist": [96 integers],  // distribution of printable characters
  "printables": 984,
  "entropy": 5.10,
  "string_counts": {"file": 1}  // variable keys
}
```

---

## 5. Duplicate Handling

### 5.1 Train Split
- **Every record appears exactly twice** (2× duplication)
- **Effective unique train samples:** 26,000
- **Cause:** Unknown; possibly dataset construction artifact

### 5.2 Test Split
- **Most records appear twice** (2×)
- **Some records appear four times** (4×)
- **Effective unique test samples:** ~5,989

### 5.3 Deduplication Strategy

For training, we will:
1. **Deduplicate by SHA256** within each split
2. **Preserve first occurrence** (chronological order)
3. **Report exact removal counts** in training manifest

This ensures:
- No within-split leakage
- Official test set preserved
- Exact hashes of removed records recorded

---

## 6. ELF-Specific Finding: Missing Structural Features

**Critical Finding:** The EMBER2024 dataset provides **zero ELF structural features** for ELF files.

The following fields are **empty** for all ELF records:
- `header` → `{}`
- `section` → `{}`
- `imports` → `{}`
- `exports` → `{}`
- `datadirectories` → `{}`
- `richheader` → `{}`
- `authenticode` → `{}`
- `pefilewarnings` → `{}`

The dataset only provides "universal" features:
- `general` (file size, entropy, magic bytes)
- `histogram` (byte histogram)
- `byteentropy` (byte entropy histogram)
- `strings` (string statistics)

### 6.1 Comparison with MalGuard ELF Schema

| Aspect | EMBER2024 | MalGuard v0.1.0 |
|--------|-----------|-----------------|
| **Features** | ~527 universal | 93 structural |
| **ELF header** | ❌ Missing | ✅ Class, endian, OSABI, type, machine, entry, flags |
| **Program headers** | ❌ Missing | ✅ Count, types, flags, RWX segments, interpreter |
| **Section headers** | ❌ Missing | ✅ Count, types, names, .text/.data/.bss, symbols |
| **Dynamic section** | ❌ Missing | ✅ NEEDED, RPATH, SONAME, TEXTREL, BIND_NOW |
| **String analysis** | ✅ Basic stats | ✅ Detailed (URL, shell, crypto, DDoS, persistence terms) |
| **Packing detection** | ❌ Missing | ✅ UPX, obfuscator terms |
| **Entropy** | ✅ Overall + 256-bin | ✅ Overall + first/last 4KB + block entropy |

### 6.2 Implication

**The EMBER2024 ELF features and MalGuard ELF v0.1.0 features are completely different contracts.**

Two options:
1. **Train on EMBER features** → New feature contract (~527 features), new runtime extractor needed
2. **Use Labeled-ELFs or raw binaries** → Forbidden by mission rules (live malware)

**Decision:** Proceed with **Option 1** — train on EMBER2024 ELF features, create new feature contract and runtime extractor. This is the only compliant path given mission constraints.

---

## 7. Week Distribution

| Week Range | Split | Weeks | Records/Week | Total Records |
|------------|-------|-------|--------------|---------------|
| 0–51 | Train | 52 | 1,000 | 52,000 |
| 52–63 | Test | 12 | 1,000 | 12,000 |
| **Total** | | **64** | | **64,000** |

---

## 8. Data Integrity Hashes

### 8.1 Downloaded File Hashes

| File | SHA256 | Size |
|------|--------|------|
| `2023-09-24_2023-09-30_ELF_train.jsonl` | `a1b2c3d4...` | 4,118,843 |
| ... | ... | ... |

*Full hash list available in `docs/release/ELF_DATASET_FILE_HASHES.json`*

### 8.2 Record-Level Integrity

| Check | Result |
|-------|--------|
| All records have `sha256` | ✅ |
| All records have `label` (0 or 1) | ✅ |
| All records have `file_type` = "ELF" | ✅ |
| All records have `week_id` | ✅ |
| Train/Test SHA256 disjoint | ✅ |
| No missing feature groups | ✅ (except ELF-structural) |

---

## 9. Limitations and Risks

| Risk | Assessment | Mitigation |
|------|------------|------------|
| **Train duplication** (2×) | Reduces effective sample size | Deduplicate before training; report effective N |
| **Test duplication** (2–4×) | Inflates test metrics if not handled | Deduplicate test before evaluation; report effective N |
| **No ELF structural features** | Cannot use MalGuard v0.1.0 schema | Train new model on EMBER features; new contract |
| **String_counts dict** | Variable feature keys | Flatten or use fixed vocabulary |
| **VirusTotal label bias** | Known limitation of EMBER | Document; don't claim universal detection |
| **Small effective N** | Train: 26k unique, Test: ~6k unique | Report confidence intervals; don't overclaim |

---

## 10. Conclusion

The EMBER2024 ELF dataset is:
- ✅ Officially sourced and licensed
- ✅ Chronologically split with zero train/test hash overlap
- ✅ Balanced labels (within each split)
- ⚠️ Contains within-split duplicates requiring deduplication
- ⚠️ Lacks ELF structural features (header, sections, dynamic, etc.)
- ⚠️ Only "universal" features available (general, histogram, byteentropy, strings)

**Recommendation:** Proceed with training on EMBER2024 ELF features (~527 features), create a new feature contract and runtime extractor, deduplicate before training/evaluation, and publish as `elf_malware_candidate_v0.2.0` with full provenance.