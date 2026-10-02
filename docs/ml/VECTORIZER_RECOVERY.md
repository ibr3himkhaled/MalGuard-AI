# VECTORIZER_RECOVERY.md

**Milestone:** M9.2
**Date:** 2026-09-28
**Status:** complete
**Scope:** recover, pin and prove the EMBER2024 `thrember` feature vectorizer, so
that MalGuard's models can be re-evaluated and eventually retrained against the
features they were actually trained on.

M9.1 left one defect open that blocked everything downstream: the vectorizer
these models depend on was uninstallable. This document records what it was, how
it was recovered, and — just as important — what is still unproven.

---

## 1. The problem

`thrember` is the feature extractor from the EMBER2024 malware dataset. MalGuard
consumes it in `malguard/analyzers/pe/features.py`. It was installed in the audit
`.venv` from a source checkout that no longer existed:

```
file:///C:/Users/Ibrahim/AppData/Local/Temp/ember2024/EMBER2024-main
```

It is not on PyPI. So the situation at the end of M9.1 was:

- the package was importable, so tests passed and nobody noticed;
- it could not be reinstalled, because the source path was gone;
- the clean-environment suite failed 7 tests and errored 6 times, all because of it;
- the *only* environment able to regenerate EMBER2024 features was the one
  `.venv` that happened to survive.

A lockfile that cannot reconstruct its own environment is not a lockfile.

## 2. What was recovered

### 2.1 The surviving installation, preserved first

Before touching anything, the working installation was copied verbatim to
`artifacts/m9_2/thrember_backup/`, with per-file SHA-256 recorded in
`thrember_backup_manifest.json`. It was then checked against pip's own `RECORD`
from both locations: **24 hash comparisons, 0 mismatches.** The backup is
therefore a faithful copy, and the manifest is the evidence for that claim.

It also captured metadata that the source repo does not: `direct_url.json`,
`RECORD`, `METADATA`, `top_level.txt` and the `WHEEL` file.

### 2.2 The original source

| | |
|---|---|
| Repository | `https://github.com/FutureComputing4AI/EMBER2024.git` |
| Pinned revision | `0ef753e81d98bf209f71b03cd331dfc190b5b54d` (main) |
| License | Apache-2.0 |
| Python requirement | `>=3.10` |
| Platform of record | Windows x64, CPython 3.12.0 |

The recovered tree was diffed against the backup before being trusted. Two
commits carry byte-identical `thrember` sources, `0ef753e…` and `5d75acde…`;
`0ef753e…` was pinned as the branch head, so the reference is unambiguous and
future upstream changes cannot move it.

The five source files matched the backup exactly, so this is the original code
and not a same-named substitute.

> One reproducibility trap is worth recording. `git archive` was initially
> exported with `core.autocrlf=true`, which rewrote line endings and produced
> files that hashed differently from the installation. The clone was re-exported
> with `core.autocrlf=false` and `core.eol=lf` to get byte-exact output. A
> line-ending difference is enough to defeat a hash check and to invalidate a
> compatibility claim.

### 2.3 The wheel

A wheel was built from the pinned revision and vendored into the repository:

```
artifacts/m9_2/thrember_dist/thrember-0.1.0-py3-none-any.whl
sha256  412109e22110a1a5dbf8aeee5f667dc2a2cb3b1326307f3709321609dcaf3265
size    26808 bytes
```

The wheel's payload — all five source modules, `METADATA`, `top_level.txt` and
`LICENSE` — is byte-identical to the surviving installation. The single
difference is the `Generator` field in `WHEEL`, which records setuptools `84.0.0`
on the rebuild against `83.0.0` in the original install. That is build
provenance, not behaviour.

The Apache-2.0 license text is kept alongside it at
`artifacts/m9_2/thrember_dist/LICENSE.thrember` (11358 bytes,
`cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30`) and is also
embedded in the wheel's `dist-info/licenses/`. Redistribution is permitted on
condition the license and attribution travel with the code, which is why it is
vendored rather than stripped.

## 3. Proving the install is the recovered one

`scripts/ml/verify_vectorizer_install.py` compares the live installation against
the backup manifest and sorts differences into two classes, because not every
file is supposed to match:

**Must match — the 5 `.py` sources.** These are the behaviour. Any difference
would mean the installed vectorizer is not the recovered one.

**Expected to differ — 7 files, each for a stated reason.**

| Files | Why it is expected |
|---|---|
| 4 × `__pycache__/*.pyc` | CPython embeds the source path and timestamp, so recompiling in a new prefix yields different bytes from identical source |
| `RECORD` | Lists *this* install's own paths and hashes |
| `WHEEL` | `Generator` records the setuptools that built the wheel |
| `direct_url.json` | Must now name the recovered wheel rather than the original temp checkout |

`direct_url.json` is the one that matters most, so it is also asserted in the
other direction: the live value must name the recovered wheel and must **not**
contain `/Temp/ember2024` or `EMBER2024-main`. A silent reappearance of the temp
path would mean the recovery was bypassed, and the check fails.

Result in the clean environment: **10 files identical, 7 expected differences, 0
unexpected.** The same script run against the original `.venv` correctly reports
`NOT THE RECOVERED VECTORIZER`, which is the behaviour a negative control needs.

## 4. Behavioural compatibility

A matching file hash says the code is the same; it does not say the numbers are
the same. `artifacts/m9_2/fixtures/vectorizer_reference.json` was generated from
the working environment and records, for 18 cases, the exact float32 vector
digest, feature count, nonzero count, labels, file type, and any exception raised.

`tests/unit/test_ml/test_vectorizer_compatibility.py` re-derives all of it.

### 4.1 Feature layout

Ordered blocks, with widths:

| Block | Width | | Block | Width |
|---|---|---|---|---|
| `general` | 7 | | `imports` | 1282 |
| `histogram` | 256 | | `exports` | 129 |
| `byteentropy` | 256 | | `datadirectories` | 34 |
| `strings` | 177 | | `richheader` | 33 |
| `header` | 74 | | `authenticode` | 8 |
| `section` | 224 | | `pefilewarnings` | 88 |

**2568** features total, `float32`: 1872 PE-structural and 696 non-PE.

This is *not* the MalGuard universal contract, which is **231** features with
order-sensitive schema ID `9e8169dd826762ec`. The universal feature vector is a
derived, versioned projection. Any change to the 2568 layout invalidates the
projected 231 in a way that a dimension check cannot detect, which is why the
compatibility suite compares digests and block order rather than lengths.

### 4.2 Failure modes are part of the contract

The reference deliberately pins cases that raise, because a *more robust*
replacement is still an incompatible one:

| Case | Observed behaviour |
|---|---|
| empty histogram block | yields **2056** features, not 2568 |
| missing PE block | `KeyError` on `header` |
| `None` PE blocks | produces 2568 (zero-filled) |
| empty byte input | `IndexError` |
| empty strings list | `KeyError` |
| many PE sections | `TypeError` |
| non-ASCII strings | `TypeError` |

The last one is the sharpest trap: a replacement that sanitises text rather than
raising would differ from the original *and* appear to work.

### 4.3 What the fixtures can and cannot cover

- **PE**: 10 committed byte inputs — valid, truncated, malformed, non-PE.
- **APK / PDF**: 12 real records each, taken from `datasets/ember2024/{apk,pdf}/raw/`.
  These are raw *feature records*, not binaries, because `thrember` consumes
  pre-extracted records for these formats. No raw APK or PDF binaries exist
  locally, so binary parsing of those formats is **not** covered.
- **`.dat` cross-check**: `datasets/ember2024/apk/flat/X_train.dat` confirms the
  shipped feature width and tail shape, but the test does not assert row-for-row
  equality with the reference and does not claim to.

The compatibility suite reports **40 passed** in the clean environment. The
provenance test is an `xfail` in the original `.venv` and passes in the clean one,
because there the origin is genuinely verifiable rather than merely asserted.

## 5. What is still not proven

Stated plainly, because the recovery is only useful if its limits are known.

### 5.1 Format coverage

| Format | Local suitable data | Usable for feature work | Usable for evaluation |
|---|---|---|---|
| APK | yes | yes | yes |
| PDF | yes | yes | yes |
| Win32 | no | no | **no** |
| Win64 | no | no | **no** |
| .NET | no | no | **no** |
| ELF | no | no | **no** |

**No PE evaluation set exists.** The extractor handles PE, and PE is where
compatibility matters most, but there is no local labelled PE data to measure
against. Any PE accuracy figure would be unbacked. The synthetic PE cases prove
the *code path* is unchanged; they prove nothing about accuracy.

The six-format historical metrics in `docs/audit/evidence/m9_1/historical_metrics.json`
remain marked unverified and withheld.

### 5.2 A safe retrain has not been done

No retrain was authorised or attempted. `train_universal.py:491` still selects
the best model on **test** AUC and reports that same split at line 520, which
makes its own reported performance optimistic. That defect cannot be fixed
without retraining, so it is a prerequisite for M10-scale work rather than M9.2
scope.

A retrain that does not repeat this mistake must:

1. **Split first, fit second.** Partition by sample identity before any fitting.
   The corpus is two identical halves, so dedupe on distinct sample id
   (M9.1 measured multiplicity exactly 2.0, cross-split overlap 0) and assert
   zero overlap after splitting rather than assuming it.
2. **Touch the test split exactly once**, at the very end. Preprocessing
   statistics — imputation values, vocabulary, scaler parameters — are fitted on
   train only and applied to validation and test. Fitting an imputer on the full
   corpus leaks test information into the model even when test labels are never
   read.
3. **Select on validation only.** Choose model and hyper-parameters by
   validation AUC. The test split then yields one unbiased estimate.
4. **Preserve the feature contract.** The 2568 layout and the projected 231
   order-sensitive schema must be produced by the recovered, verified
   `thrember`. `tests/unit/test_ml/test_vectorizer_compatibility.py` is the gate.
5. **Report per format, with denominators.** No single pooled number across
   formats with unequal support. Report per-format AUC with sample counts, and
   state distinctly which formats were actually evaluated.
6. **Prove reproducibility.** Re-run the same command in a clean environment built
   from `requirements.lock.txt` and confirm identical artefacts.

`scripts/ml/train_universal_safe.py` remains a validation-only scaffold. It is
not a substitute for steps 1–6 above and should not be presented as one.

## 6. Reproducing this

```powershell
# from the repository root
.venv\Scripts\python scripts\ml\verify_vectorizer_install.py   # is this the recovered code?
.venv\Scripts\python scripts\ml\build_vectorizer_reference.py --check  # same numbers?
.venv\Scripts\python -m pytest tests\unit\test_ml\test_vectorizer_compatibility.py
```

Environment setup, including the pip pin that this step depends on, is in
[`CLEAN_ENVIRONMENT_VERIFICATION.md`](CLEAN_ENVIRONMENT_VERIFICATION.md).
The audit outcome is in
[`../audit/M9_2_COMPLETION_REPORT.md`](../audit/M9_2_COMPLETION_REPORT.md).
