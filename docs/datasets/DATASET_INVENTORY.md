# Dataset Inventory

**Scope:** what is actually on disk under `datasets/`, what can be proven about
it, and what cannot.

**Rule for this document:** a number appears here only if a command in this
repository produced it. Anything unmeasured is written `unknown`, never `0`.

---

## 1. The collection

`datasets/` is a local, read-only collection. The application never writes to it:
the validation tiers only read, and the manifest generator writes exactly one
file, `datasets/MANIFEST.json`, which is excluded from its own digest. The 336
data files themselves are never modified.

| Property | Value |
| --- | --- |
| Files | **336** |
| Total bytes | **14,409,987,092** |
| Content digest (checkpoint recipe) | `af19bc4828f9c5c98de6591953dc63afdd4e4c649f86f41848dcc747c3774357` |
| Generated-manifest digest (different recipe) | `0efe86cbe90bf8ad8f05fba3c7f09c48c442b5453b6c8ad4c4103063b6bed7bb` |
| Coverage | `complete=true`, 336/336 hashed, 0 unhashed |

Reproduce with:

```powershell
python -m scripts.datasets.build_manifest            # rewrite the manifest
python -m scripts.datasets.build_manifest --check    # exit 1 on drift
```

### The two digests differ on purpose

`datasets/MANIFEST.json` and the checkpoint manifests use **different digest
recipes**, so their digests are *expected* to differ for identical content:

| Source | Line format | Relative paths | Sort |
| --- | --- | --- | --- |
| `datasets/MANIFEST.json` | `<sha256>  <relpath>` | relative to `datasets/` | `os.walk` order (dirs then files, each sorted) |
| Checkpoint `.manifest.txt` | `<relpath>:<sha256>` | relative to the **repo root** (`datasets/...`) | the joined line, **as a string** |

Both join the lines with a single `\n` and are not newline-terminated.

`datasets/MANIFEST.json` is **excluded** from the checkpoint digest: the M8
starting checkpoint predates the manifest, and including a file that is
regenerated on every run would make the digest change without any data moving.
Including it would give 337 files and 14,410,072,381 bytes.

The manifest records its own recipe under a `recipe` key so this is not
mistaken for corruption later. To prove the collection is byte-identical to the
M8 starting checkpoint, use the checkpoint recipe and compare the file count,
the total bytes, and the digest together — all three match.

---

## 2. Registered datasets

Ten adapters are registered. Two have data present; eight are configured but
absent. **Configured is not present, and present is not validated.**

| Dataset | State | Tier reached | Files | File count known | Samples |
| --- | --- | --- | --- | --- | --- |
| `ember` | `missing` | probe | 0 | yes | unknown |
| `ember2024_pe` | `missing` | probe | 0 | yes | unknown |
| `ember2024_apk` | `available` | probe | 134 | yes | unknown |
| `ember2024_pdf` | `available` | probe | 198 | yes | unknown |
| `bodmas` | `missing` | probe | 0 | yes | unknown |
| `sorel` | `missing` | probe | 0 | yes | unknown |
| `drebin` | `missing` | probe | 0 | yes | unknown |
| `cic_maldroid` | `missing` | probe | 0 | yes | unknown |
| `contagio_pdf` | `missing` | probe | 0 | yes | unknown |
| `powershell_malware` | `missing` | probe | 0 | yes | unknown |

`samples` is `unknown` for every row, including the two that have files. The
cheap metadata path is a *stat-only* probe, so it knows the file count and the
byte count and nothing else. Populating `samples` requires a full label scan.
That census exists — see §3 for the measured counts, and
`datasets/MANIFEST.json` `sources` for the machine-readable form — but the cheap
list path deliberately does not trigger a multi-minute parse to fill it in.

> **M9.1 — a row is not a sample.** The `samples` column is now `unknown` *and
> measurably half the row count*. Every JSONL row in the local APK and PDF
> corpora appears exactly twice, so 512,000 rows are 256,000 distinct APK
> samples and 128,000 rows are 64,000 distinct PDF samples. This was verified
> independently, without importing the split code, in
> `docs/audit/evidence/m9_1/cardinality_verification.json`; see
> `docs/ml/DATASET_CARDINALITY_CORRECTION.md`. Any confidence interval, power
> calculation or per-sample throughput figure computed from the row count
> overstates precision by 2x.

An adapter is not deleted or disabled because its data is missing. The eight
missing entries are the honest statement that MalGuard ships with two
collections locally and knows how to talk about ten.

---

## 3. The two populated collections

| | `ember2024_apk` | `ember2024_pdf` |
| --- | --- | --- |
| Files | 70 | 70 |
| Bytes | 8,827,322,029 | 1,970,437,902 |
| Files with a recognised layout | 68/68 | 68/68 |
| **Labelled rows** | **512,000** | **128,000** |
| **Positive / negative (rows)** | **256,000 / 256,000** | **64,000 / 64,000** |
| **Distinct samples** | **256,000** | **64,000** |
| **Positive / negative (distinct)** | **128,000 / 128,000** | **32,000 / 32,000** |
| **Row multiplicity** | **2.0** | **2.0** |
| Class balance | 1.0 | 1.0 |
| Label column | `label` | `label` |
| Required features present | 55/55 | 55/55 |
| Optional keys absent (zero-filled) | 38 | 38 |
| Raw key coverage | 83.5% | 83.5% |
| Feature schema id | `d0382dd831d6348a` | `d0382dd831d6348a` |
| Per-source SHA-256 | `b74d8cff2a01bd9f` | `2d4090436cf2e5c8` |

Row counts come from parsing **every** record (`max_rows=None`, `truncated:
false`), never a sample. Both sources are exactly balanced.

> **Corrected in G8.** The file counts, byte counts, and row counts above were
> previously recorded as 134/198 files, 11,432,201,559 / 2,977,785,298 bytes, and
> 1,024,000 / 384,000 rows. They were inflated because the census walked
> `ember2024/*/flat/` as well as `raw/`, and the flat/ JSONL were byte-identical
> copies produced by `shutil.copy2` in the adapter. Removing them is what exposed
> the true figures. The per-source SHA-256 values changed for the same reason.
> APK is 416,000 train + 96,000 test; PDF is 104,000 train + 24,000 test, and
> both test halves match the M3 held-out evidence exactly.

Both resolve to the **same** feature schema id, which is the point: one
analyzer contract, two input formats. Coverage of 83.5% is not a warning. The
55 *required* keys are what the trained model was fitted on, and all 55 are
present. The 38 absent keys are documented optional features that the training
pipeline itself filled with `0.0`, so zero-filling them at inference is
reproducing training, not inventing data.

The per-source digests, row counts, and histograms are recorded in
`datasets/MANIFEST.json` under `sources`, and `--check` compares them:

```powershell
python -m scripts.datasets.build_manifest --with-labels          # ~3 min
python -m scripts.datasets.build_manifest --with-labels --check  # drift check
```

Each of the eight absent sources is listed explicitly with `state: missing` and
`row_count: null`. A missing source is never omitted and never given a count.

---

## 4. Duplication: 3.6 GB removed in G8

Before G8, an unbounded content-hash scan (`max_bytes=None`, exact, no sampling)
found the collection carried its data twice:

| | `ember2024_apk` | `ember2024_pdf` | Total |
| --- | --- | --- | --- |
| Files hashed | 132 | 196 | 336 |
| Unique contents | 68 | 68 | — |
| Duplicate files | 64 | 128 | **192** |
| **Redundant bytes** | **2,604,879,530** | **1,007,347,396** | **3,612,226,926** |
| Duplicate share | 48.48% | 65.31% | — |

A collection-wide manifest scan reported **322** redundant files across **129**
content groups, also totalling **3,612,226,926** bytes. The byte total agrees
exactly between the two tools; the file count differs because the manifest walks
every file while the integrity tier samples recognised layouts.

### Cause

`ember2024`'s preparation step copies each raw split into `flat/` before
vectorizing, with `shutil.copy2`. The copies are byte-identical, so the
collection carried roughly twice the data it needed.

### Resolution

`raw/` is the canonical copy. **194** files and **3,612,226,926** bytes were
removed after a full recovery copy was written outside the tree and re-verified
against per-file digests. The layout is now:

| Directory | Files | Bytes | Contents |
| --- | --- | --- | --- |
| `ember2024/apk/raw` | 66 | 3,566,010,029 | 64 canonical JSONL + 2 archives |
| `ember2024/apk/flat` | 4 | 5,261,312,000 | vectorised `.dat` only |
| `ember2024/pdf/raw` | 66 | 655,109,902 | 64 canonical JSONL + 2 archives |
| `ember2024/pdf/flat` | 4 | 1,315,328,000 | vectorised `.dat` only |
| `ember2024/_hfcache` | 2 | 235 | `CACHEDIR.TAG`, `refs/main` |

The `.dat` files are not duplicates — they are int32/matrix vectorised features
whose rows match `raw/` exactly (APK 416,000 train + 96,000 test; PDF 104,000 +
24,000), so they are retained. The regenerated manifest reports **0 duplicate
groups, 0 redundant bytes**. Details and the restore procedure are in
`DEDUPLICATION_REPORT.md`.

---

## 5. Integrity is bounded by default

The integrity tier hashes file contents, so it is capped at **2 GiB** by
default — it is reachable from an admin endpoint.

A bounded scan reports `validation_pending`, never `validated`. This is the
intended behaviour: a partial hash is not a clean bill of health. The per-dataset
file counts and truncated-hash counts moved after G8 removed the flat/ copies;
the *semantics* did not.

```powershell
# bounded (default, safe for a request handler)
python -c "from malguard.datasets.validation import validate_integrity, ValidationTier; ..."

# exhaustive, offline
#   validate_integrity(name, root, max_bytes=None)
```

---

## 6. What this document does not claim

- It does not claim the two populated datasets are *good* malware corpora, only
  that their structure and schema are understood.
- It does not claim the eight missing datasets are unavailable in the world,
  only that they are not on this disk.
- It does not claim a sample count. Counting labels means reading every record,
  which is a separate, explicit operation.

See `DATASET_VALIDATION.md` for the tier semantics and
`DATASET_COMPATIBILITY.md` for what may be used for training.
