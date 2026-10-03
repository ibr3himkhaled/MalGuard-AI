# Core Feature Engineering

**Milestone:** M12.1 · **Schema introduced:** `1.1.0` · **Date:** 2026-10-03
**Code:** `malguard/ml/pe_features.py`, `malguard/ml/pe_schema.py`
**Schema id:** `b8ea3cc711f85c2b` · **names digest:** `112d6d7bb041e796`

---

## 1. What exists, and what is actually broken

The production contract `1.0.0` (`malguard/ml/universal_schema.py`) declares
**231 features** and is loaded by the active `xgboost_v1.0` model. It was not
replaced. The new contract was added **alongside** it, and §6 explains why that
was the only safe option.

Before adding anything, the existing extractor was read line by line against a
real EMBER2024 record. That found **three defects that made five of its 231
columns constant.** None of them was a design choice.

### 1.1 `timestamp` was 0.0 for every PE ever seen

```python
# v1.0.0 — universal_features.py
coff.get("time_date_stamp")

# thrember emits
coff["timestamp"]
```

`time_date_stamp` is not a key thrember produces, so `.get()` returned `None`
and the arithmetic produced `0.0`. The COFF header's only timestamp column was
identically zero across the entire corpus.

**Consequence:** `timestamp` is now the **single highest-importance feature in
the trained model** (0.02847 gain share, ranked #1 of 373). A column that carried
no information for the v1.0.0 model is the one the v1.1.0 model leans on most.

### 1.2 `vc_0_size` and `vc_1_size` were 0.0 for every PE ever seen

```python
# v1.0.0
section.get("virtual_size")

# thrember emits
section["vsize"]
```

Section virtual size is one of the standard PE packing heuristics — a section
whose virtual size greatly exceeds its raw size is unpacked code in a loader
stub. Both columns were identically zero, so the heuristic was never available.

### 1.3 `size_of_headers` and `size_of_image` were read one level too high

The optional header is nested at `header.optional`. The v1.0.0 extractor read it
from the record root, so `optional` resolved to `None` and the entire 20-column
optional-header block — `size_of_image`, `size_of_headers`, `image_base`,
linker versions, subsystem version, `sizeof_stack_*`, `sizeof_heap_*` — was read
out of a `None` and defaulted to zero. Note that some columns in the block
(`pe_major_linker_version`, `pe_sizeof_initialized_data`) appear in the v1.1.0
model's top 50, which is consistent: they were zero before and are not now.

### 1.4 The complete disagreement set is exactly these five

Asserted as an **exact set** in
`TestTrainInferenceParity::test_inherited_columns_differ_only_where_v1_0_0_was_broken`:
of the 155 inherited names both extractors emit for a given record, 150 agree
bit-for-bit and 5 differ. A sixth difference would mean v1.1.0's inherited path
had recomputed something differently, and the control experiment (§5 of
`TRAINING_EXPERIMENT_001.md`) would no longer be measuring "old vs new".

## 2. The machine / subsystem discrepancy

This was investigated before any new feature was written, as the discrepancy has
an obvious explanation and an unacceptable consequence.

**What it is.** `malguard/analyzers/pe/analyzer.py` reports
`IMAGE_FILE_MACHINE_AMD64` and `IMAGE_SUBSYSTEM_WINDOWS_CUI` as **strings**. The
feature extractor then encodes them as numbers. In v1.0.0 that encoding was:

```python
hash(value) % 1000      # or similar
```

Python's `hash()` on `str` is **salted per process** (`PYTHONHASHSEED`). So the
integer column differed on every run.

**Why this is not cosmetic.** A tree can only split a numeric column at a
threshold. `hash("IMAGE_FILE_MACHINE_AMD64") % 1000 = 571` in the training
process and `= 283` in the serving process. The model learned splits at
thresholds drawn from a space the serving process cannot reproduce, so those
splits are **unfalsifiable**: the feature contributes noise whose distribution
shifts on every restart. The defect is invisible in every offline metric — the
training run trains and validates on a *consistent* salted space, so it looks
perfectly healthy — and manifests only in production, as accuracy that decays
with each service restart.

**Fix.** `stable_string_key(value)` in `pe_features.py`: a deterministic
encoding derived from the bytes of the string, not from the interpreter's hash
table.

```python
def stable_string_key(value: str) -> float:
    digest = hashlib.sha256(value.encode("utf-8")).digest()
    return float(int.from_bytes(digest[:8], "big") % 1_000_003) / 1_000_003.0
```

Values land in `[0, 1)` and are comparable across processes, machines and
Python versions. Pinned by
`test_stable_string_key_is_stable_across_processes`, which spawns three
subprocesses under different `PYTHONHASHSEED` values and requires one answer.
Within a single process that assertion is vacuous — the seed is already fixed —
so the test had to cross a process boundary to mean anything.

**The production schema was not edited.** The v1.0.0 defect is documented here
and its column remains part of the 1.0.0 contract. Changing the encoding in
place would invalidate the active model's inputs without changing the model's
file, which is worse than leaving a known-bad column in a superseded contract.

## 3. The new contract

`malguard/ml/pe_schema.py`, version `1.1.0`, id `b8ea3cc711f85c2b`.

| | |
| --- | --- |
| Total features | **373** |
| Inherited from 1.0.0 | 231 (**prefix**, byte-identical ordering) |
| New | **142** |
| Required keys | 158 |
| Optional keys | 215 |
| dtype | `float64` |
| extractor | `thrember.PEFeatureExtractor` (`thrember-0.1.0`) |

Ordering is a module-level `tuple`, asserted to reproduce in a fresh subprocess
(`test_ordering_is_stable_across_processes`). It is never derived from a set or a
dict view, because `PYTHONHASHSEED` would reorder it between the training process
and the serving process — the same class of defect as §2, one column wider.

### 3.1 The 142 new features, by group

| Group | n | What it is | Why it is here |
| --- | ---: | --- | --- |
| `optional_header` | 19 | `size_of_image`, `image_base`, linker versions, `sizeof_stack/heap`, subsystem version | The block was entirely dead under 1.0.0 (§1.3). `size_of_image` vs actual file size is a packer signal. |
| `dos_header` | 17 | `e_lfanew`, `e_magic`, stub size, DOS stub byte distribution | A mismatched or hand-built DOS stub is a builder fingerprint. |
| `coff_characteristics` | 15 | `EXECUTABLE_IMAGE`, `LARGE_ADDRESS_AWARE`, `DLL`, `32BIT_MACHINE`, … | Declared capabilities, as bits. A 64-bit PE with `32BIT_MACHINE` set is contradictory. |
| `section_permissions` | 15 | per-slot `rwx` bits, `CODE`/`INITIALIZED`/`UNINITIALIZED`/`DISCARDABLE` | Writable-and-executable is the strongest single packing hint in a PE. |
| `section_ratios` | 15 | per-slot `size_ratio`, `vsize_ratio`, `vsize_over_size`, entropy ratios | The section-packing heuristic from §1.2, with the ratio rather than the raw value. |
| `dll_characteristics` | 11 | `DYNAMIC_BASE` (ASLR), `NX_COMPAT` (DEP), `NO_SEH`, `GUARD_CF`, `TERMINAL_SERVER_AWARE` | Modern-legitimate PEs enable ASLR+DEP; malware written for older toolchains often does not. A 2024-dated corpus separates "old" from "malicious" less cleanly than a static corpus would, which is a caveat (§7). |
| `import_api_categories` | 10 | counts of imports in each of 10 API families — process injection, persistence, anti-analysis, crypto, networking, … | `CreateRemoteThread` + `VirtualAllocEx` + `WriteProcessMemory` is a near-conclusive pattern that no single import name gives you. |
| `section_shape` | 9 | per-slot raw size, virtual size, entropy | The unpacked shape of the body, plus the repaired `vc_*` columns. |
| `authenticode` | 6 | signed flag, signer count, signing-time deltas, certificate chain length | A timestamp inconsistency (`ac_signing_time_diff`) means a signature was re-applied — a real tampering signal. |
| `section_naming` | 5 | per-slot name length, digit fraction, non-printable fraction, standard-name match | UPX0/UPX1/`.themida`/`.vmp` are packer names. Named `avg_section_name_len` in the top 50. |
| `import_dll_categories` | 5 | counts across kernel32/advapi32/ws2_32/user32/ntdll | Which subsystem the binary talks to, as opposed to which functions. |
| `timestamp_consistency` | 4 | COFF vs signing time, both mod 2³² | Detects a forged or copied COFF timestamp. |
| `coff_scalars` | 3 | `machine` (encoded), `characteristics` count, `symbol_table_ptr` presence | The encoded machine value, now deterministic per §2. |
| `import_shape` | 3 | total imports, total DLLs, DLL-per-import ratio | Capstone-like breadth signatures. |
| `rich_header` | 3 | entry count, tool-id diversity, count vs entry count | The Rich header records the *toolchain* that built the file. A build with 40 tool ids is a professional build; 2 is a script. |
| `overlay` | 2 | presence, entropy | Data appended past the last section. Signed PEs cannot legally carry one, so its presence on a signed binary is a strong signal. |
| `inherited_scalar` | 1 | `subsystem` (deterministically encoded) | The other half of §2. |

### 3.2 What was deliberately *not* added

Seven derived features were written, measured, and **removed** before the schema
was frozen:

`imports_api_category_total`, `overlay_present`, `rich_entry_pairs`,
`rich_cleancode_count`, `rich_cleancode_ratio`, `ac_signed_and_not_self_signed`,
`timestamp_year`, `timestamp_age_days`.

Each is a **strict function of features already in the contract**:

- `imports_api_category_total` = sum of the 10 `import_api_categories` columns.
- `overlay_present` = `overlay_size > 0`.
- `rich_entry_pairs` = `rich_entry_count / 2`.
- `timestamp_year` = `timestamp // 31556952`.

A gradient-boosted tree derives any of these in a single split, at no cost.
Adding them buys no signal and spends correlation, and the per-feature gain share
would misattribute importance to the invented columns rather than to the raw ones.
The `api_category_total` group still carries 0.00% gain share — the categories
are individually uninformative and collectively weak — but that is a measurement,
not something to paper over with a redundant sum.

`timestamp_age_days` was the most tempting of the seven: a 2024 corpus cannot
separate "compiled in 2024" from "malicious" because the benign files were
compiled in 2024 too. It would have learned a spurious date signal.

### 3.3 Leakage-critical exclusions

Enforced by test, not convention. The EMBER2024 record carries fields that are the
label in disguise and **none appears in `FEATURE_NAMES`**:

| Excluded | Reason |
| --- | --- |
| `detection_ratio` | the label, as a float |
| `family`, `family_confidence`, `group` | analyst judgement *about* the label |
| `capa`, `mbc`, `ttps`, `caps` | behaviour reports EMBER computes **only for malicious files**. Their presence is a perfect label proxy. |
| `week_id`, `first_submission_date`, `last_analysis_date` | collection time. A 2024-corpus model that reads the date learns when it was asked. |
| `label` | the target |

The `capa` field is the dangerous one and is worth restating: EMBER runs capa
analysis on malicious samples only, so an empty-vs-present flag alone would be a
near-perfect classifier that means nothing.

## 4. Required / optional, and the zero-fill policy

**158 required / 215 optional.** A required key must be present in the feature
dict; a missing one is a schema violation and `MLEngine.predict` raises
`FeatureSchemaMismatch`. An optional key may be absent and is zero-filled.

Section slots `sec_0..sec_4` are **required**, and that is deliberate: a
one-section PE is not *missing* `sec_4_size`, it has a zero-sized fourth section.
The distinction only survives if the extractor always emits the key. A test
asserts that a one-section record and a five-section record produce the **same
key set**, so no column's presence is a function of the input file.

The optional set is dominated by fields that depend on structures a minimal PE may
not have: `richheader` is a list that is often empty, `datadirectories` entries
2–16 are usually zero-length, `imports` is empty in packed binaries, section-name
statistics need sections to exist.

**Measured zero-fill cost** on the real corpus: mean **0.117** zeros per row out
of 373 features, max **52**. Zero is a legitimate value here (a PE genuinely can
have no overlay, no imports, no Rich header), so absent → 0.0 does not
manufacture a signal; it records a fact.

## 5. Train / inference parity

A model is fitted on a vector built by one call to the extractor and scored on a
vector built by another. If those differ for any reason other than the bytes of
the file, the model is scoring a vector it was never fitted on — and **no schema
check will catch it**, because the names, the count and the dtype are all
identical. This is the failure mode that produced §2.

What is asserted:

| Property | Test |
| --- | --- |
| Same record → same vector, twice | `test_the_same_record_vectorises_identically_twice` |
| JSON key insertion order does not reach the features | `test_vector_is_independent_of_record_key_insertion_order` |
| Ordering reproducible in a fresh interpreter | `test_ordering_is_stable_across_processes` |
| Inherited columns differ **only** on the 5 repaired ones | `test_inherited_columns_differ_only_where_v1_0_0_was_broken` |
| Each of those 5 was constant `0.0` under v1.0.0 | `test_each_repaired_column_was_constant_zero_in_v1_0_0` |
| Every inherited name is emitted or declared optional | `test_v1_1_0_emits_every_inherited_name_or_declares_it_optional` |
| Row dtype matches the contract dtype | `test_row_dtype_matches_the_declared_contract_dtype` |
| String encoding survives a hash-seed change | `test_stable_string_key_is_stable_across_processes` |

### 5.1 Why `float64` and not `float32`

The contract declares `float64`, and `ROW_DTYPE` in `preparation.py` is
`np.float64`. Casting the cache to float32 halves the disk and the RAM — 776 MB
per split, ~2.3 GB across three — and the *relative* error is negligible
(measured max **5.96e-08**).

That measurement is what makes the cast dangerous rather than merely
unnecessary. `image_base` reaches **1.4e14**, where float32 carries an absolute
error of **3.28e6**. A feature whose value is 1.4e14 and whose error is 3.3e6 has
no significant digits left; a tree splitting on it is splitting on rounding noise.
A float32 cache is exactly the quiet contract-vs-reality discrepancy this
milestone exists to remove, so the row store is float64 and the cache extension
is derived from the dtype (`f64`/`f32`) rather than fixed.

## 6. Why `1.1.0` is a new contract and not a bump of `1.0.0`

`MLEngine._schema_for` originally hard-bound `target_analyzer == "universal"` to
`UNIVERSAL_SCHEMA` (231 names). Bumping `1.0.0` to 373 names in place would mean
the **active production `xgboost_v1.0` model** — whose sidecar records the 231
names — could no longer be resolved to a contract, and the inference path would
fail on startup.

So the new contract was registered as a **second entry** and
`MLEngine._schema_for` was generalised to resolve by *registered contracts* and
by *feature names*, falling back to the label. Its behaviour is pinned:

| Input | Result |
| --- | --- |
| universal contract, 231 correct names | universal schema |
| PE contract, 373 correct names | PE schema |
| PE contract, correct names, `target_analyzer` drifted to `"universal"` | PE schema — a mislabelled model still scores; a label defect is not an outage |
| PE names against the universal schema | `FeatureSchemaMismatch` |
| PE model declaring `target_analyzer="universal"` | refused, with a hint naming the contract it *does* match |

`UNIVERSAL_SCHEMA.schema_version` is still `1.0.0`, its `schema_id` still
`9e8169dd826762ec`, and all 160 pre-existing ML tests still pass. Verified by
digest — see `TRAINING_EXPERIMENT_001.md` §7.

## 7. What the model actually uses

Gain share from the fitted LightGBM, `experiments/exp-001-dotnet-pe/metrics.json`:

| Group | Share | n |
| --- | ---: | ---: |
| `byte_histogram` | 31.76% | 68 |
| `string_keywords` | 15.16% | 15 |
| `inherited_scalar` | 13.73% | 27 |
| `byte_entropy` | 8.42% | 68 |
| `data_directories` | 6.28% | 32 |
| `section_shape` | 5.64% | 15 |
| `printable_distribution` | 5.08% | 10 |
| `section_ratios` | 4.65% | 15 |
| `authenticode` | 2.53% | 9 |
| `optional_header` | 2.29% | 20 |
| `overlay` | 1.89% | 3 |
| `coff_characteristics` | 1.46% | 15 |
| *(12 further groups)* | 0.77% | |

New-feature groups total **33.30%** of total gain. Of the 50 highest-gain
features, **10 are new**: `ac_latest_signing_time`, `sec_1_vsize_ratio`,
`sec_0_size_ratio`, `ac_signing_time_diff`, `cc_DLL`, `overlay_entropy`,
`sec_1_size_ratio`, `pe_major_linker_version`, `sec_1_vsize_over_size`,
`pe_sizeof_initialized_data`.

And the top-ranked feature overall is `timestamp` — **a column that carried zero
information under v1.0.0**. It is rank 1 because it is now a real value, not
because §3 added it. That single line is the most useful diagnostic in this
milestone.

The honest counterweight: `dll_characteristics` (0.37%), `section_permissions`
(0.25%), `dos_header` (0.08%) and `import_api_categories` (0.00%) are
near-invisible to this model. ASLR/DEP flags and API-family counts were among the
better-motivated additions on paper. The plausible explanation is that EMBER2024's
benign files are collected from the same 2024 software population as its malware,
so "compiled with modern tooling" no longer predicts "benign" the way it did in
static malware corpora. This is a property of a **temporally current** corpus and
would look different on a 2015-era one.

## 8. Limits

- **Single-arch contract.** `.NET` only. See `CORE_DATASET_EXPANSION.md` §2.
- **142 features is not 142 independent signals.** The 68 histogram and 68 entropy
  columns are highly correlated with each other and with `byte_histogram`'s 32%
  share. LightGBM's default `feature_fraction` samples them, so the effective
  dimensionality is far lower than 373.
- **Gain share is not attribution.** It is a split-count-weighted measure, biased
  toward continuous columns a tree can split finely. It does not establish causal
  importance, and the per-group totals in §7 are not an ablation.
- **No native-PE validation.** Nothing here has been measured on Win32/Win64.
- **Importance is measured on one corpus, one model, one seed.** A different
  LightGBM configuration reorders the lower half of the table.

## 9. See also

- `CORE_DATASET_EXPANSION.md` — the corpus these features are computed from
- `TRAINING_PROTOCOL.md` — splitting, isolation, thresholds, undefined metrics
- `TRAINING_EXPERIMENT_001.md` — the controlled run, and what the features bought