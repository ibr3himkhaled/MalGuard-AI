# M8_FINAL_GATE_REPORT.md

**Milestone:** M8 — Dataset Recovery & Honesty
**Gate:** G8
**Date:** 2026-09-27
**Verdict:** **PASS — 3 of 3 criteria met**
**Predecessor:** [`M8_COMPLETION_REPORT.md`](M8_COMPLETION_REPORT.md) (G8 2 of 3, pre-deduplication)
**Detail:** [`../datasets/DEDUPLICATION_REPORT.md`](../datasets/DEDUPLICATION_REPORT.md)

---

## Gate criteria

G8 requires three things. All three are now met.

| # | Criterion | Verdict | Evidence |
| --- | --- | --- | --- |
| 1 | All 10 adapters report their true status | **met** | 2 `available`, 8 `missing`, no `available` verdict reachable without a real check |
| 2 | No byte-identical file pair remains | **met** | manifest: 0 groups, 0 redundant bytes; independent re-hash: 142 files, 142 distinct digests |
| 3 | `datasets/MANIFEST.json` records SHA-256 + row count + label histogram per source | **met** | 10/10 sources carry sha256, row_count, positives, negatives; `complete=true` over 142/142 files |

**G8 is closed.** M9 may begin.

---

## 1. Criterion 1 — adapters report true status

| Dataset | State | Tier | Samples |
| --- | --- | --- | ---: |
| `ember2024_apk` | `available` | `probe` → `labels` | 512,000 |
| `ember2024_pdf` | `available` | `probe` → `labels` | 128,000 |
| `bodmas` | `missing` | `probe` | — |
| `cic_maldroid` | `missing` | `probe` | — |
| `contagio_pdf` | `missing` | `probe` | — |
| `drebin` | `missing` | `probe` | — |
| `ember` | `missing` | `probe` | — |
| `ember2024_pe` | `missing` | `probe` | — |
| `powershell_malware` | `missing` | `probe` | — |
| `sorel` | `missing` | `probe` | — |

Ten adapters, two collections, eight honest absences. Unknown counts stay `null`
end to end; a bounded scan reports `validation_pending`, never `validated`;
`truncated` is propagated rather than swallowed.

## 2. Criterion 2 — deduplication

194 files and 3,612,226,926 bytes removed after an out-of-tree recovery copy was
written and re-verified. `raw/` is canonical; the `.dat` vectorised features and
the two unique cache files are retained because they are not duplicates.

| Metric | Before | After |
| --- | ---: | ---: |
| Files | 336 | 142 |
| Bytes | 14,409,987,092 | 10,797,760,166 |
| Duplicate groups | 129 | **0** |
| Redundant bytes | 3,612,226,926 | **0** |
| Canonical digest | `0efe86cb…` | `2b92489b…` |

Two findings beyond the deletion itself:

- **A latent regression was found and fixed.** The adapter copied all 64 raw
  splits into `flat/` *before* checking whether the `.dat` features already
  existed, so any training preparation would have restored 2.6 GB of duplicates.
  Vectorization now uses a disposable workspace and keeps only the `.dat`
  output. Six regression tests pin this, including a negative control.
- **The M8 source census was wrong.** It had been counting each row twice under
  `apk/` and three times under `pdf/`, reporting 1,024,000 and 384,000 rows
  against true values of 512,000 and 128,000. The deduplication is what exposed
  it. The M3 held-out evidence (96,000 APK / 24,000 PDF test rows) was always
  correct and reproduces bit-identically.

## 3. Criterion 3 — manifest

`--with-labels --check` reports no drift over 142/142 files and 10,797,760,166
bytes, matching disk exactly. Before regeneration the same command correctly
failed with exit 1, proving the check can detect the change.

| Source | State | Rows | Positive | Negative | SHA-256 |
| --- | --- | ---: | ---: | ---: | --- |
| `ember2024_apk` | `validated` | 512,000 | 256,000 | 256,000 | `b74d8cff2a01bd9f…` |
| `ember2024_pdf` | `validated` | 128,000 | 64,000 | 64,000 | `2d4090436cf2e5c8…` |
| the other 8 | `missing` | `null` | `null` | `null` | `e3b0c442…` (empty) |

---

## Verification matrix

| Check | Command / method | Result |
| --- | --- | --- |
| 10 adapter checks | `DatasetManager` + `register_default_datasets` | 2 available, 8 missing |
| APK validation | `validate(…, LABELS, max_rows=None)` | `validated`, 512,000 rows, `truncated=false` |
| PDF validation | `validate(…, LABELS, max_rows=None)` | `validated`, 128,000 rows, `truncated=false` |
| Manifest drift detection | `build_manifest --check` | exit 1, drift correctly detected |
| Manifest regeneration | `build_manifest --with-labels` | 142 files, 0 duplicate groups |
| Manifest no drift | `build_manifest --with-labels --check` | OK, digests match |
| Held-out reproduction | `eval_heldout_split` | 26/26 metrics identical |
| Full test suite | `pytest -q` | **790 passed**, 0 failed |
| Ruff (M8 scope) | `ruff check` | clean |
| mypy (M8 scope) | `mypy` (26 files) | clean |
| Alembic head | `alembic current` | `8c1d4f2a9b30 (head)` |
| Alembic drift | `alembic check` | no new upgrade operations |
| Models unchanged | SHA-256 vs pre-dedup baseline | 4/4 byte-identical |
| Analysis record unchanged | SHA-256 | identical |
| Delete targets gone | filesystem scan | 194/194 absent |
| Survivors intact | filesystem scan | 142/142 present |
| Plan == journal | byte totals | equal at 3,612,226,926 |
| Recovery archive | SHA-256 | digest still matches |
| Idempotency | re-ran deletion | 194 `already_absent`, 0 deleted |
| Independent collision scan | re-hash all 142 files | 142 distinct digests, 0 collisions |

`ruff check .` repo-wide reports 141 pre-existing findings, all in files outside
M8 (M7 migrations, notebooks, analyzer extractors, `train_*.py`). No new
finding was introduced by M8.

---

## Deliberate state changes

Recorded so they are never mistaken for corruption. The dataset numbers moved
because the duplicates are gone; nothing else did.

| Field | Before | After |
| --- | --- | --- |
| Dataset file count | 336 | 142 |
| Dataset bytes | 14,409,987,092 | 10,797,760,166 |
| Canonical digest | `0efe86cbe90bf8ad8f05fba3c7f09c48c442b5453b6c8ad4c4103063b6bed7bb` | `2b92489b50b9f15494bf1a7abc899f101e6bc406cf74056afcb55008d3a4a62d` |
| APK rows | 1,024,000 (inflated) | 512,000 |
| PDF rows | 384,000 (inflated) | 128,000 |
| APK bytes | 11,432,201,559 | 8,827,322,029 |
| PDF bytes | 2,977,785,298 | 1,970,437,902 |
| APK per-source digest | `082edf47…` | `b74d8cff2a01bd9f…` |
| PDF per-source digest | see manifest | `2d4090436cf2e5c8…` |
| Test count | 784 | 790 (6 dedup regression tests) |

Model artifacts, `data/analyses.json`, and the M3 evidence metrics are all
byte-identical to their pre-deduplication values.

---

## M8 scope completion

M8 scope was dataset recovery and honesty. Delivered:

- **D1** — duplicate content measured exactly, then removed under a verified
  recovery copy, with the manifest regenerated and the adapter repaired so the
  waste cannot return.
- **D2** — EMBER2024 PE **not** recovered; the adapter reports `missing` rather
  than pretending otherwise.
- **D4** — `deduplicator` measured and the flat-copy mechanism identified. The
  `balancer` remains unwired and `imblearn` remains unavailable; both are
  recorded as open and are outside G8.
- **H2** — `/api/v1/datasets` reports real `validate()` status.
- **F-11** — `datasets/MANIFEST.json` ships with per-source digests, row counts,
  and label histograms for all 10 adapters.

The gate is defined by the three criteria above, and all three are met. The
open items in the last two bullets are honest statements about unfinished
recovery work, not unmet gate criteria.

## Known open items (not G8 blockers)

- EMBER2024 PE still absent; no dataset was downloaded during M8.
- `balancer` unwired, `imblearn` not installed.
- `models/*.json` metadata files are not covered by the protected-digest
  baseline; only the `.joblib` binaries are. Worth extending in a later
  milestone.

## Next milestone

G8 is closed, so M9 (reproducible ML) is unblocked. It has not been started.

## Checkpoints

| Checkpoint | Contents |
| --- | --- |
| `m8_start_20260927_012907.zip` | pre-M8 protected state |
| `m8_complete_20260927_035720.zip` | M8 before deduplication (336 data files) |
| `m8_g8_pass_20260927_054522.zip` | **M8 final**, G8 closed (142 data files) |
| `dedup_recovery_20260927_080437.zip` | all 194 deleted files, recoverable |

Each checkpoint carries a manifest with per-file SHA-256 digests of the whole
dataset tree, so drift is detectable on restore without storing 10.8 GB.
