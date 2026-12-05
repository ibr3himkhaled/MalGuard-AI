# Dataset Compatibility

**Scope:** what may be used for training, what may be used for evaluation, and
which claims are unsupported.

The central rule: **a compatible dataset is one whose data provably matches the
contract the model was trained under.** File count, feature count, or a
directory existing proves none of that.

---

## 1. Six distinct claims

These are not synonyms. Conflating them is how an unvalidated corpus becomes a
training set.

| Claim | Question | Evidence required |
| --- | --- | --- |
| **configured** | is an adapter registered? | an entry in the dataset registry |
| **exists** | are the files on disk? | a stat-only probe |
| **structurally valid** | is the tree readable and are layouts recognised? | the `structure` tier |
| **schema-valid** | does the data satisfy the declared feature contract? | the `schema` tier, all required keys present |
| **training-compatible** | may it be split and used to fit a model? | schema-**validated** *and* a declared `expected_features` contract *and* a non-empty load |
| **independently evaluation-compatible** | may its metrics be quoted as evidence? | a held-out split the model never saw, plus a durable reproduction harness |

`available` satisfies *exists* and nothing else. It is not a quality signal.

---

## 2. Training compatibility

`DatasetManager.prepare_for_training()` enforces:

| Requirement | Failure mode it prevents |
| --- | --- |
| adapter declares `expected_features` | a split with no contract to validate against |
| `schema` tier state is **`validated`** | training on a bounded, unrun, or contradicted check |
| load returns `>= 1` row | an empty split presented as a dataset |
| stratified split with a fixed `random_state` | non-reproducible and class-imbalanced splits |

The schema requirement is deliberately positive-evidence. A state of
`validation_pending` is not a pass: a check that hit its budget, or never ran,
has established nothing. See `DATASET_VALIDATION.md` §6.

The test/train split is computed relative to the intermediate split, so
`test_size` and `val_size` mean what they say:

```
X_temp = train_test_split(X, y, test_size=test_size + val_size, ...)
test_ratio = test_size / (test_size + val_size)   # relative to X_temp
X_val, X_test, y_val, y_test = train_test_split(X_temp, y_temp,
                                                test_size=test_ratio, ...)
```

---

## 3. Input-format compatibility

The universal contract is **231 features**: 55 required and 176 optional. The
optional tier is zero-filled, which reproduces the training pipeline rather than
inventing data.

| Input | Feature extractor | Contract |
| --- | --- | --- |
| PE | `extract_universal_features` | all 231 |
| APK | `extract_universal_features` | all 231 |
| PDF | `extract_universal_features` | all 231 |

`extract_raw_features` returns exactly the keys the analyzer can supply;
`extract_universal_features` is the padded, ordered, 231-wide vector the model
consumes. Schema comparison is on the **full ordered name list**, not the count:
a vector with the right length and the wrong names is a different dataset.

### The one documented deviation

`machine` and `subsystem` were historically derived from Python's built-in
`hash()`, which is salted per process. Under a fixed `PYTHONHASHSEED` they are
stable, but across processes they are not, so exact reproduction of a legacy
feature vector is impossible in principle.

The shipped code derives both deterministically. The consequence is stated
plainly: those features **deviate from legacy values** and a legacy-trained
model's scores for them are not exactly reproducible. This is why
`machine`/`subsystem` carry the largest material gain in the importance
ranking (426449.4) and why they are documented rather than quietly patched.

---

## 4. Independently evaluation-compatible corpora

Of the ten registered datasets, two are on disk and neither is claimed to be
independently evaluation-compatible for the shipped model.

| Dataset | On disk | Held-out split available | Independently evaluated |
| --- | --- | --- | --- |
| `ember2024_apk` | yes | yes (96k APK test rows) | yes — see `../ml/METRIC_PROVENANCE.md` |
| `ember2024_pdf` | yes | yes (24k PDF test rows) | yes — see `../ml/METRIC_PROVENANCE.md` |
| the other eight | no | unknown | **no** |

The held-out row counts are the evaluated split, not the corpus: the APK
corpus holds 512,000 rows and the PDF corpus 128,000 (see
`DATASET_INVENTORY.md`). The two splits differ in size because they were drawn
independently during the M3 reproduction; both are class-balanced.

> **M9.1 — the evaluated splits are half the size they look.** The APK test
> split's 96,000 rows are 48,000 distinct samples and the PDF test split's
> 24,000 rows are 12,000 distinct samples: every row appears exactly twice
> (multiplicity 2.0, `docs/audit/evidence/m9_1/cardinality_verification.json`).
> The point estimates are unaffected — a classifier evaluated on each sample
> twice makes the same predictions twice — but the effective sample size is
> half, so the confidence intervals and any power calculation derived from the
> row counts overstate precision 2x. "96k test samples" is not a defensible
> phrase for this split; "96,000 rows = 48,000 distinct samples" is.

The eight absent corpora (EMBER, EMBER2024 PE, BODMAS, SOREL, DREBIN,
CIC-MalDroid, CONTAGIO, PowerShell malware) are configured but unavailable.
Nothing is claimed about their contents, their licenses, or their fitness.

Known format constraints, for when any of them is obtained:

| Corpus | Expected shape | Note |
| --- | --- | --- |
| EMBER (legacy) | positional **2381**-wide vectors | matches the 2381-column CSV contract, not the 231-feature universal one |
| SOREL | `.npz` per-sample | needs a loader path, not a directory walk |
| BODMAS | CSV with 256 raw byte values | its own preprocessing, not the universal extractor |
| DREBIN | Android XML permission dumps | analyzer-mapped, no universal vector |
| CIC-MalDroid | CSV with many derived columns | analyzer-mapped |
| CONTAGIO | mixed PDFs and executables | split by type first |
| PowerShell | script text | analyzer-mapped |

EMBER's 2381 positional width is the sharpest trap: a 2381-length vector is
*not* a superset of the 231-feature contract, and neither is compatible with
it. Length alone must never be used to decide.

---

## 5. Independently evaluated PE evidence

Twelve System32 binaries were scored to characterize the universal feature
extractor, and are preserved in
`docs/audit/evidence/m3/pe_inference_samples.json`.

They are **clean, legitimate Microsoft binaries**. They are evidence that the
extractor runs deterministically and produces contract-conformant vectors. They
are **not** a malware evaluation, carry no accuracy claim, and are not a PE
precision/recall measurement. See `../ml/PE_EVALUATION_READINESS.md`.

---

## 6. Claims this document refuses to make

- That a dataset is usable because it has files.
- That a vector is compatible because it has 231 elements.
- That a pooled multi-format metric describes any single format.
- That a metric is trustworthy because it appears in a sidecar. Sidecar metrics
  are *recorded claims* until an evidence class says otherwise; see
  `../ml/METRIC_PROVENANCE.md`.
- That a missing dataset is unobtainable. It is absent locally.

## 7. Tests

- `tests/unit/test_m8_provenance.py` — training-refusal states, contract and
  schema-id checks, migration parity.
- `tests/unit/test_m8_regressions.py` — the train/test split regression and
  throughput labelling.
- `tests/unit/test_dataset_manifest.py` — collection coverage and drift.
