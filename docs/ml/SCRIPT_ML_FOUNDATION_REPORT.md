# Script ML Foundation: experimental `script_candidate v0.1.0`

**Status:** experimental, `is_active: false` — production routing is untouched.
**Machine record:** `experiments/script_ml_foundation.json`
**Artifact:** `experiments/exp-009-script-model/exp-009-script-model.joblib`
**Sidecar:** `experiments/exp-009-script-model/script_candidate.sidecar.json`
**Entry points:** `scripts/datasets/fetch_powershell_corpus.py`, `scripts/ml/train_script_candidate.py`
**Schema:** `malguard/ml/script_schema.py` (`script schema v0.1.0`)
**Extractor:** `malguard/ml/script_features.py`
**Tests:** `tests/unit/test_ml/test_script_candidate.py` (10 focused tests)
**Run date:** 2026-10-06 · **Seed:** `20261006`

# DECISION: SCRIPT_CANDIDATE_CREATED

---

## 1. Objective, scope and final decision

This sprint took MalGuard's script ML capability from zero. It discovered and
selected a script malware dataset, defined a dedicated static feature schema,
extracted features under a hard "never execute a sample" rule, trained the first
script candidate, and evaluated it **exactly once** on a held-out test set.

It did **not** activate anything, did not change routing, did not touch PE,
Win32, Win64, .NET, APK or PDF models, did not modify any production schema or
artifact, and did not modify the experimental APK candidate.

**Decision: `SCRIPT_CANDIDATE_CREATED`.**

| | |
|---|---|
| Dataset | `wwe123/Benign_and_malicious_PowerShell_scripts` (Hugging Face) |
| Archive | `ast_ps1_by_label.tar.gz`, `5,211,688,057` bytes |
| SHA-256 | `1faaea0e93851f98f74a27e9d64430e1db1da80bd6c56b58c5ffbe7ae12f9fa0` |
| Supported script type | **PowerShell (`.ps1`) only** |
| Rows before deduplication | `30,595` |
| Rows after deduplication | `26,242` |
| Duplicates removed | `4,313` |
| Label-conflict rows excluded | `40` |
| Feature count | **55** (script schema v0.1.0, `26869606c400d673`) |
| Model | `xgboost` (`xgboost_d6_lr030`) |
| Split | stratified random after deduplication, seed `20261006`, fingerprint `70cbf9194c2c32655561430c22f12efd` |
| Validation MCC (primary) | **0.943434** |
| Validation ROC AUC | 0.994456 |
| Held-out test MCC | **0.943608** |
| Held-out test ROC AUC | 0.994927 |
| Held-out test F1 / FPR / FNR | 0.970008 / 0.016949 / 0.040620 |
| Candidate | `script_candidate v0.1.0`, `experimental_candidate`, `is_active: false` |

**Production safety:** no production model, schema, artifact, routing path, UI,
Docker file or CI configuration was modified. The candidate is written to
`experiments/`, never to `models/`, and the round-trip smoke check records
`production_dir_hit: false`.

---

## 2. Dataset discovery and selection

### 2.1 Local discovery first

`git status --short` was clean at `3ec30f2` before anything was written. Every
non-`ember2024` directory under `datasets/` is empty: `datasets/powershell/`,
`bodmas`, `cic_maldroid`, `drebin`, `sorel`, `contagio_pdf` all contain no data.
There is **no local script dataset**, so an external candidate was required.

Existing script-related code was inspected (not audited): the 19-feature
extension-driven extractor in `malguard/analyzers/script/features.py`, the
`PowerShellAdapter` in `malguard/datasets/adapters/powershell_adapter.py`, and
`SCRIPT_EXTENSIONS` in `malguard/common/constants.py`. The project's own
`PowerShellAdapter` points at a GitHub repository that now returns 404, so it
supplied no data.

### 2.2 Candidates considered

| Candidate | What it offers | Why not / why yes |
|---|---|---|
| **`wwe123/Benign_and_malicious_PowerShell_scripts`** | 30,595 raw `.ps1` files, 15,173 benign / 15,422 malicious, `tar.gz` | **Selected.** A plain archive readable with the standard library, matching the file-based pipeline, with filenames that retain source split/shard/row for traceable provenance. |
| `rr4433/Powershell_Malware_Detection_Dataset` | 37,559 rows of `filename`/`content`/`label` in 7.36 GB of Parquet | Rejected: `pyarrow` and `datasets` are **not installed** in this environment, so reading it would have required new dependencies installed purely for dataset access. |

No other script candidate was close: local corpora are empty, and the remaining
public options either required an unavailable reader, a scraped corpus with no
label provenance, or executables rather than scripts.

### 2.3 Verification before committing to the download

The archive prefix was streamed and inspected **before** the full download
began. It contains genuine PowerShell source (CRLF line endings, comments,
`param(...)` blocks), not AST JSON as the dataset card's AST framing might
suggest. Only after that check was the 5 GiB fetch started.

**Decision point respected:** the download happened *after* selection, and only
one candidate was downloaded.

---

## 3. Provenance, license and honesty about both

| Field | Value |
|---|---|
| Source | `https://huggingface.co/datasets/wwe123/Benign_and_malicious_PowerShell_scripts/resolve/main/ast_ps1_by_label.tar.gz` |
| Local path | `datasets/powershell/raw/ast_ps1_by_label.tar.gz` (gitignored via `.gitignore:33`) |
| Bytes | `5,211,688,057` — exactly the published size |
| SHA-256 | `1faaea0e93851f98f74a27e9d64430e1db1da80bd6c56b58c5ffbe7ae12f9fa0` |
| Label convention | directory `0/` = benign (15,173), `1/` = malicious (15,422), carried **verbatim** |
| Resumable fetch | HTTP `Range` resume, with a fallback that restarts cleanly if the server answers `200` instead of `206` |

`datasets/powershell/raw/PROVENANCE.json` records source URL, byte length,
SHA-256 and retrieval time, and the trainer refuses to run if the file on disk
disagrees with it.

### 3.1 License — recorded as a limitation, not assumed away

**Neither Hugging Face candidate declares a license.** This is recorded
honestly as a limitation rather than inferred. Without a declared license the
default copyright position applies to the corpus, so this dataset is suitable
for research and internal evaluation but a production activation would need a
licence that actually grants redistribution and commercial use. That is one of
the reasons the candidate stays experimental — see section 15.

### 3.2 Dataset safety framing matches the sprint's rule

The dataset card carries an explicit do-not-execute warning and states that all
samples were validated as parseable by Microsoft's
`System.Management.Automation.Language.Parser`. That is consistent with how this
sprint treats every sample: untrusted data, read as bytes, never run.

---

## 4. Dataset quality check

A fast quality check only — totals, distinctness, duplicates, class ratio,
missing labels, invalid samples, label conflicts, script-type distribution and
temporal coverage. No forensics.

| Check | Result |
|---|---|
| Rows before deduplication | `30,595` |
| Distinct SHA-256 | `26,260` |
| Class ratio (malicious : benign) | `1.0164` |
| Class balance | `0 15,173 (49.59%), 1 15,422 (50.41%)` |
| Empty / invalid samples | `0` |
| Missing labels (not 0/1) | `0` |
| Byte size min / median / mean / max | `13 / 15,177 / 289,004 / 48,259,706` |
| Filename-extension distribution | `.ps1 30,595` |
| Detected script-type distribution | `batch 5 (0.02%), javascript 119 (0.39%), powershell 30,386 (99.32%), python 4 (0.01%), shell 2 (0.01%), unknown 79 (0.26%)` |
| Rows used for training | `26,242` |

### 4.1 Temporal coverage

**Timestamps unavailable.** The dataset carries no collection timestamps — the
members are plain `.ps1` files with no date metadata, and the archive records
only file order. A temporal split is therefore impossible for this corpus, and
claiming one would be a lie about the data. The split is **stratified random
after deduplication** (section 10), and the absence of timestamps is recorded in
the machine-readable record rather than left to the reader to infer.

---

## 5. Deduplication and label handling

Deduplication happens **before** the split, never after, and the source dataset
is never modified: the archive is opened read-only and members are read as
bytes.

**Identity: SHA-256 of the raw file bytes** — the same convention PE and APK
samples use, so "duplicate" means byte-identical everywhere in the project
rather than "looks similar" in one place and "hashes to the same thing" in
another.

| Accounting | Count |
|---|---|
| Rows before deduplication | `30,595` |
| Distinct SHA-256 | `26,260` |
| Duplicates removed | `4,313` |
| Label-conflict rows excluded | `40` |
| Label-conflict hashes | `18` |
| Missing-label rows excluded | `0` |
| Empty rows excluded | `0` |
| **Rows after deduplication** | **`26,242`** |
| Source dataset modified | `false` |

### 5.1 Label conflicts: excluded and counted, never silently relabelled

A SHA-256 whose rows disagree on the label is excluded **wholesale**. The two
alternatives are both unacceptable: keeping one of two contradictory labels
would mean inventing a label the publisher did not supply, and keeping both
would put byte-identical files on opposite sides of the split, leaking the same
content into training and test. Every excluded row is counted and reported; no
label is edited, inferred or corrected anywhere in this sprint.

Empty files and files whose label is not `0` or `1` are likewise excluded and
counted rather than being coerced into a class.

---

## 6. Script type detection: content first, extension last

The brief requires the detected type to be distinguished from the file
extension, and any disagreement with dataset-provided metadata to be reported.
Both are done.

**Detection is content-based.** `detect_script_type()` scores five candidate
types (PowerShell, Python, batch, JavaScript, shell) against marker sets in the
*bytes*, then lets the extension contribute a tie-break of at most `+0.1` to the
type it names. The extension can never create a type on its own:

* Shell content inside a file named `setup.ps1` is reported as **shell**, not
  PowerShell.
* A file with no language evidence at all is reported as **unknown**, even when
  its name says `.ps1` — a name is not detection.
* An empty file scores `0.0` and reports `unknown`, with the extension hint
  recorded as *"unconfirmed by content"*.

All five content scores are also emitted as **features**, so a non-PowerShell
file scored by this PowerShell-only candidate is visible as *"this input is not
what the model was trained on"* instead of being silently scored as if it were.

### 6.1 Disagreement with dataset metadata

| | |
|---|---|
| Expected type | `powershell` (from the dataset card) |
| Agreements | `26,040` |
| Disagreements | `202` |
| Agreement rate | `0.992302` |
| Detected-type counts | `batch 5 (0.02%), javascript 119 (0.39%), powershell 30,386 (99.32%), python 4 (0.01%), shell 2 (0.01%), unknown 79 (0.26%)` |

Disagreements are **reported, not suppressed** — first 25 examples are in
`experiments/script_ml_foundation.json` under `script_type_detection`,
each with filename, class label, detected type, detection score and byte size.
A file the detector does not recognise as PowerShell is a fact about the data
that belongs in the report, not an error to paper over.

---

## 7. Feature schema v0.1.0 — dedicated and versioned

The 231-feature PE/APK contract was **not** reused. Scripts have no sections,
imports, entropy histograms or API call tables, so borrowing those names would
have produced a vector whose every element means something different from what a
PE model was trained on. `malguard/ml/script_schema.py` defines a dedicated
contract:

* **`SCHEMA_VERSION = "0.1.0"`**, `SCHEMA_ID = 26869606c400d673` (order- and
  content-sensitive via the project's existing `contract_schema_id`, so any
  change to a name, its order or its content produces a *new* schema id and an
  old model refuses the new vector rather than silently scoring a different
  meaning).
* **`FEATURE_COUNT = 55`**, all `float64`, in a fixed, documented order.
* **Missing-value policy:** every key is always present and finite; an empty or
  undecodable input yields `0.0` for every measurement rather than an absent
  key, so *"missing"* can never be confused with *"we measured zero"*.

| Group | Count | Contents |
|---|---:|---|
| File/text statistics | 8 | byte/char/line counts, average and maximum line length, whitespace/printable/non-ASCII ratios |
| Lexical statistics | 8 | token, identifier, numeric, string and comment counts and ratios, average token length, unique-identifier ratio |
| Entropy/encoding | 8 | byte entropy, character diversity, base64-like and hex-like runs, long encoded strings, URL and IP counts |
| Obfuscation | 8 | maximum string length, escape density, char-code construction, concatenation, replace chains, short-identifier ratio, format operator, composite `obfuscation_score` |
| PowerShell indicators | 16 | IEX, encoded command, download, process execution, registry, credential, AMSI, hidden window, `Add-Type`, bypass, base64, error-silencing, WMI, COM, distinct cmdlets, dangerous-cmdlet hits |
| Type detection | 5 | content scores for PowerShell, Python, batch, JavaScript, shell |
| Provenance signals | 2 | `has_shebang`, UTF-8 replacement ratio |
| **Total** | **55** | |

The dangerous-cmdlet vocabulary is **imported read-only** from the project's
existing `DANGEROUS_POWERSHELL_CMDLETS` rather than copied, so the model and the
heuristic analyzer cannot drift apart while still appearing to agree. The
analyzer module itself is not modified.

Extraction cost is **bounded per sample, regardless of file size**. All content
statistics -- pattern scans, entropy, character counts and ratios, line metrics
-- are computed over the deterministic first `SCAN_LIMIT_BYTES = 512 KiB`, and
only `byte_size` keeps its true full-file length. The corpus's malicious files
reach 48 MB in this sprint; a 48 MB sample costs no more to extract than a
512 KiB one, and the window is recorded in the schema contract. For the
overwhelming majority of files (under 512 KiB) the window is the whole file, so
the features are unaffected there.

---

## 8. Extraction: pure, static, and provable

`extract_script_features(raw: bytes, filename: str)` is a pure function of raw
bytes: no I/O, no execution, no subprocess, no interpreter. Every sample is
treated as untrusted data.

**The claim is checked, not asserted.** `assert_static_extractor()` parses the
extractor module's **AST** and refuses to process the corpus if it imports any
of `subprocess`, `os`, `pty`, `ctypes`, `importlib`, `shutil`, `webbrowser`,
`runpy`, or calls `eval`, `exec`, `compile`, `__import__` or `breakpoint`.
A docstring is not evidence; parsing the source makes the claim re-runnable by a
later reader instead of re-readable.

This sprint added no `subprocess`, `os.system`, `exec`, `eval`, `compile` or
`__import__` anywhere in the extraction path, and no interpreter was ever
launched on a sample. The archive is decompressed by `tarfile` in stream mode,
member by member, in memory — no member is ever extracted to a path, because a
file on disk is a file something else could run.

`_complete()` in the extractor **raises** on a missing contract key or a stray
one rather than defaulting it to `0.0`. Silently filling would hand downstream a
feature that was never measured while the schema still claimed it had been.

### 8.1 Regex cost is linear by construction, not by luck

The first full-corpus extraction stalled for 25+ minutes on a single ~2 MiB
benign sample and had to be killed. A quoted run with no matching close made
`_CONCAT_RE`'s `"[^"]*"` alternative before a mandatory `+` backtrack
quadratically; measured 4× input → ~16× time, extrapolating to hours on that
one sample. The pattern was rewritten to be linear: quoted and identifier
operands are length-capped, and an ident look-behind refuses starts inside long
tokens in constant time. The same 2 MiB input went from **> 180 s to ~0.02 s**
with realistic concatenation counts unchanged, and `SCAN_LIMIT_BYTES` was
tightened to 512 KiB so no future pattern can amortise a large cost per byte.
No sample is excluded because of this — the pathological file is still in the
corpus and still extracted.

### 8.1 Dataset contents are never stored

No raw script text is written anywhere. The cache holds only a `float64` matrix
plus a metadata index (SHA-256, label, filename, byte size, detected type) — the
feature extraction is streaming, so peak memory stays small and the 5 GiB
archive is never loaded whole.

---

## 9. Tiny-sample extraction smoke — before the full corpus

Before a single corpus byte was read, the pipeline ran its pre-training gate
(`--self-check-only` also exposes it standalone) on six synthetic, in-memory
fixtures: a benign script, a malicious script, shell content in a `.ps1` name,
an empty file, a binary blob and an obfuscated script.

| Assertion | Result |
|---|---|
| Deterministic (two runs identical per fixture) | `passed` |
| Feature count exactly 55, key order == contract | `passed` |
| All values finite (no NaN/Inf) | `passed` |
| No crash on any fixture | `passed (no exception on any fixture)` |
| Extractor static-only (AST proof) | `passed` |
| Shell content in `.ps1` detected as `shell` | `passed` |
| Empty file detected as `unknown` | `passed` |
| Samples executed | **0** |
| Subprocess calls | **0** |

A failure here aborts the run. The fixtures are bytes in memory — never written
to disk and never executed.

---

## 10. Split: stratified after deduplication, with leakage guards

| | |
|---|---|
| Strategy | `stratified_random_after_deduplication` |
| Why not temporal | no timestamps in the corpus (section 4.1) |
| Seed | `20261006` |
| Fractions | train 70% / validation 15% / test 15% (challenge: unused) |
| Sizes | `train 18,369, validation 3,937, test 3,936, challenge 0` |
| Positives per split | `train 8,730, validation 1,871, test 1,871, challenge 0` |
| **Fingerprint** | **`70cbf9194c2c32655561430c22f12efd`** |

The split is a deterministic function of `(seed, fractions, labels)`: a single
explicit `numpy` RNG, class-stratified so each partition keeps the corpus's
near-balanced ratio, applied to positional indices of the **deduplicated** rows
so a duplicate can never straddle two partitions.

**Guards enforced by code, not by convention:**

* `SplitBundle.assert_disjoint()` — no row in two partitions.
* `assert_both_classes()` — every partition contains both classes, so ROC AUC
  and MCC cannot silently come back `nan`.
* `SplitBundle.test_rows()` — every test access is written to the selection
  ledger with a purpose and a decision.
* `assert_test_untouched(ledger, allow=1)` — the run **fails** if the test set
  was read more than once, or read for a selection purpose at all.

The train/val/test sizes, positives and fingerprint are all recorded in the
machine-readable record, and the fingerprint is what a later run compares
against before it calls any number "the same".

---

## 11. Training configurations and selection protocol

**Three fixed configurations, one of them the baseline. This is a fixed grid,
not a search**: no grid, random or Bayesian search was performed.

| # | Name | Model | Role | Why it is here |
|---|---|---|---|---|
| 1 | `xgboost_d6_lr030` | XGBoost | baseline | conventional high-learning-rate boosting; the honest starting point |
| 2 | `xgboost_d6_lr010_es` | XGBoost | candidate | same tree shape, 1/10 the rate, 10× the budget, regularised and early-stopped on validation — tests whether the baseline is under-trained rather than mis-specified |
| 3 | `lightgbm_lr010_es` | LightGBM | candidate | leaf-wise growth from a different implementation, so a result shared with the XGBoost candidates is a property of the data, not of one library |

**Selection: validation MCC (primary), validation ROC AUC (tie-break), on the
validation split only.** Early stopping also reads validation only — never
test.

| Candidate | Val MCC | Val ROC AUC | Val F1 | Val FPR | Val FNR | Threshold |
|---|---:|---:|---:|---:|---:|---:|
| `xgboost_d6_lr030` | 0.943434 | 0.994456 | 0.969516 | 0.010649 | 0.048103 | 0.4617880 |
| `xgboost_d6_lr010_es` | 0.939942 | 0.994594 | 0.968263 | 0.022749 | 0.037948 | 0.3113037 |
| `lightgbm_lr010_es` | 0.939578 | 0.994847 | 0.967812 | 0.017909 | 0.043827 | 0.3547036 |

**Selected: `xgboost_d6_lr030`** (validation MCC `0.943434`).

---

## 12. Threshold selection

Chosen by **Youden's J (TPR − FPR) from validation data only**, ties broken
toward the higher threshold — the project's existing `select_threshold()`, which
is the single place a threshold is ever chosen.

| | |
|---|---|
| Threshold | `0.4617880` |
| Objective | `youden_j` |
| Selected on | **validation** |
| Candidates considered | `999 (from the ledger's threshold_selection entry)` |

The threshold is recorded in the sidecar alongside the method and the split it
came from, so a reader can confirm it was never fitted to the test set. It is
not a defaulted `0.5`.

---

## 13. Held-out test result — read exactly once

The test split was scored **once**, for the already-selected candidate, at its
already-chosen threshold, through `bundle.test_rows(purpose=FINAL_EVALUATION,
decision="final_evaluation")`. No parameter, feature or threshold was chosen
with knowledge of these rows.

| Metric (held-out test, n = `3,936`) | `script_candidate v0.1.0` |
|---|---:|
| **MCC (primary)** | **0.943608** |
| ROC AUC | 0.994927 |
| F1 | 0.970008 |
| Precision | 0.980874 |
| Recall | 0.959380 |
| False positive rate | 0.016949 |
| False negative rate | 0.040620 |
| Accuracy | 0.971799 |
| Confusion matrix (TP/FP/TN/FN) | TP 1,795 / FP 35 / TN 2,030 / FN 76 |

Ledger state after the run:

| | |
|---|---|
| Held-out test read count | **1** |
| Test used for selection | **false** |
| `assert_test_untouched(allow=1)` | passed |

There is no incumbent script model to compare against — this sprint starts from
zero — so no delta table is produced and none is implied. The numbers above are
an absolute first measurement, not an improvement over anything.

---

## 14. Candidate artifact, sidecar and activation status

| Field | Value |
|---|---|
| Name / version | `script_candidate` / `0.1.0` |
| Status | `experimental_candidate` |
| **`is_active`** | **`false`** |
| Capability | `script_malware_classification` |
| Supported format | `script` |
| Supported script types | `["powershell"]` |
| Model type / params | `xgboost` / `{"n_estimators": 400, "max_depth": 6, "learning_rate": 0.3, "min_child_weight": 1, "subsample": 1.0, "colsample_bytree": 1.0, "reg_lambda": 1.0}` |
| Random seed | `20261006` |
| Schema ID / feature count | `26869606c400d673` / `55` |
| Dataset identity | `wwe123/Benign_and_malicious_PowerShell_scripts` |
| Dataset digest | `1faaea0e93851f98f74a27e9d64430e1db1da80bd6c56b58c5ffbe7ae12f9fa0` |
| Split fingerprint | `70cbf9194c2c32655561430c22f12efd` |
| Threshold / method / split | `0.4617880` / `youden_j` / **validation** |
| Trained at | `2026-10-06T18:53:52.315510+00:00` |
| Artifact SHA-256 | `c362608873cf754dbbf2d73ec41167eabb6085df9b68ff8e08810bf55d6e7fc2` |
| Model-payload SHA-256 | `4873cf75d771751152436e00e9f7c1d97a271256ab149786426d1a727ca3dd65` |

### 14.1 Activation is withheld deliberately

`is_active: false` is **not a parameter** of `build_sidecar()` — no caller can
ask for an active candidate. The sidecar carries an explicit `activation` block
recording `eligible: false`, `auto_activate: false`, and the reason:

> This sprint establishes a dataset, a feature schema and a first candidate.
> Activation is a separate decision with its own authority, its own routing
> impact and its own rollback plan, and the brief withholds it.

### 14.2 Why this stops at a candidate artifact

Routing this model would require a new serving path: the existing production
router has no script ML branch, the current script handling is a 19-feature
heuristic in `PowerShellAdapter`'s analyzer, and adding a learned scorer would
mean touching production routing — explicitly out of scope. Per the brief, the
sprint stops at the candidate artifact. **No UI work was done.**

### 14.3 Round-trip smoke check

The artifact is reloaded from disk and used to score training rows before the
run reports success:

| Assertion | Result |
|---|---|
| Feature names match the contract on reload | `True` |
| Schema ID matches | `True` |
| Threshold matches the trained threshold | `True` |
| Reloaded scores identical to in-memory | `True` |
| Scores finite, in range | `yes (min 0.000000, max 0.021469, finite=True)` |
| `activated` flag | `False` |
| `wrote_production_model_dir(...)` | **`false`** |

A candidate that unpickles but cannot score fails at first inference in someone
else's process; this exercises the real path — estimator, feature order,
threshold — before the run claims success.

---

## 15. Limitations, risks and rejected alternatives

Stated plainly, because an experimental candidate is only useful if its
weaknesses are on the record.

1. **No declared license.** Neither HF candidate declares one (section 3.1).
   This alone blocks production activation until terms are clarified.
2. **PowerShell only.** The dataset genuinely supports one script type, so this
   is deliberately *not* a universal multi-language model. A `.py`, `.bat` or
   `.js` sample reaching this candidate is out-of-distribution — which is why
   the five content-detection scores are features rather than a filter.
3. **No temporal split.** The corpus has no timestamps (section 4.1), so the
   split is stratified random. A temporal split would have been the stronger
   test; it was not available and is not claimed.
4. **No incumbent comparison.** There is no previous script model, so nothing
   here is proven *better* than what shipped — only that it works.
5. **Third-party corpus, unknown label methodology.** Labels are carried
   verbatim. How the publisher produced them is not documented, so label noise
   is unknown and unmeasurable from the outside. Conflicts were excluded
   (section 5.1), but *undetected* label noise cannot be excluded at all.
6. **`SCAN_LIMIT_BYTES = 512 KiB` analysis window.** All content statistics are
   measured over the first 512 KiB; only the byte size is full-file. Documented
   and deterministic -- a sample whose malicious content sits past 512 KiB would
   have those patterns and statistics missed. In return, extraction cost is hard
   bounded per sample (the corpus contains a 48 MB file) and cannot be used to
   run away.
7. **Tokenizer is heuristic, not a PowerShell parser.** Multi-line here-strings
   (`@" ... "@`) are not tokenised as strings, so their contents contribute
   identifier tokens. The dataset is parser-validated, which bounds but does not
   eliminate this.
8. **Detection markers are lexical.** They are deliberately weak per marker and
   strong in aggregate; a sufficiently obfuscated non-PowerShell file could be
   misdetected. The scores are features so the model can compensate, but the
   disagreement rate in section 6.1 is the honest number to look at.
9. **Rejected alternative — `rr4433/...` Parquet dataset** (section 2.2):
   rejected on missing `pyarrow`/`datasets`, i.e. on environment grounds, not on
   data-quality grounds. It may well be the better corpus; it was not the
   *available* one.
10. **Rejected alternative — reusing the 231-feature PE/APK schema**
    (section 7): rejected because every name would mean something different.
11. **Rejected alternative — a universal multi-language script model:** rejected
    because the selected dataset does not support it. Claiming universality from
    one language's corpus would be a claim the evidence cannot carry.

---

## 16. Verification, reproduction and final decision

### 16.1 Verification performed

| Check | Result |
|---|---|
| `ruff check` on all changed/new files | **All checks passed** |
| Focused tests (`tests/unit/test_ml/test_script_candidate.py`) | **10 passed** |
| Whole ML test directory (`tests/unit/test_ml`) | **1024 passed, 1 xfailed** |
| Pre-training gate (`--self-check-only`) | passed (6 fixtures, 55 features, static-only proven) |
| End-to-end dry run before the real corpus run | passed, `SCRIPT_CANDIDATE_CREATED` |
| Held-out test read count | 1 (`assert_test_untouched(allow=1)` passed) |
| Production directory written | no |

**FULL SUITE SKIPPED — time-constrained script ML foundation sprint; focused
verification passed.**

### 16.2 Git scope

`git status --short` after the sprint shows **only new files** — no existing
file was modified:

```
malguard/ml/script_features.py            (new)
malguard/ml/script_schema.py              (new)
scripts/datasets/fetch_powershell_corpus.py  (new)
scripts/ml/train_script_candidate.py      (new)
tests/unit/test_ml/test_script_candidate.py  (new)
docs/ml/SCRIPT_ML_FOUNDATION_REPORT.md    (new)
experiments/script_ml_foundation.json     (new)
experiments/exp-009-script-model/...      (new)
```

Nothing under `models/`, no production schema, no routing, no UI, no Docker, no
CI. The APK candidate at `3ec30f2` is untouched. `datasets/` is gitignored, so
the 5 GiB corpus is never committed.

### 16.3 Reproduction

```bash
# 1. fetch (resumable; verifies byte length and SHA-256, writes PROVENANCE.json)
python -m scripts.datasets.fetch_powershell_corpus

# 2. pre-training gate only, without touching the corpus
python -m scripts.ml.train_script_candidate --self-check-only

# 3. full pipeline: extract -> dedup -> split -> 3 configs -> validate ->
#    single test read -> artifact + sidecar + record
#    (`--workers N` fans cold-cache extraction across N processes; the cache is
#    identical for any worker count, and a cached matrix is always reused)
python -m scripts.ml.train_script_candidate --workers 10
```

Deterministic inputs: `SEED = 20261006`, a fixed 3-configuration grid, a
content-hash deduplication and a seed-driven stratified split. Re-running
reproduces the same split fingerprint and the same feature matrix from the same
archive digest.

### 16.4 Final decision

# `SCRIPT_CANDIDATE_CREATED`

`script_candidate v0.1.0` exists as an experimental artifact with a full
sidecar, a dedicated versioned schema, a documented dataset with a verified
digest, and a single held-out test measurement. It is **not active**, and
nothing in the production system changed.
