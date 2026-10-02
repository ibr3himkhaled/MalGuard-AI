# M9.2 Completion Report

**Milestone:** M9.2 — Vectorizer recovery
**Date:** 2026-09-28
**Status:** complete
**Predecessor:** [M9.1](M9_1_COMPLETION_REPORT.md)

---

## What this milestone was for

M9.1 ended with one open defect that blocked everything downstream:

> `thrember` is not on PyPI and was installed from a source checkout that no
> longer exists. It is uninstallable, survives only in the existing `.venv`, and
> is the only environment able to regenerate EMBER2024 features. The
> environment is not fully reproducible.

That is a load-bearing defect, not a tidiness issue. MalGuard's models consume
features produced by this package. While it was unrecoverable, no one could
re-evaluate those models, audit their inputs, or retrain them — and the failure
was invisible, because the package imported fine.

M9.2 recovered the original source, pinned it immutably, proved the recovered
code is behaviourally identical to the original, and made the whole environment
rebuildable from committed files.

**No retrain was performed. No production artifact was modified. No M9 metric was
retracted.**

## What was recovered

| | |
|---|---|
| Source | `https://github.com/FutureComputing4AI/EMBER2024.git` |
| Pinned revision | `0ef753e81d98bf209f71b03cd331dfc190b5b54d` (main) |
| License | Apache-2.0, retained with the code |
| Wheel | `artifacts/m9_2/thrember_dist/thrember-0.1.0-py3-none-any.whl` |
| SHA-256 | `412109e22110a1a5dbf8aeee5f667dc2a2cb3b1326307f3709321609dcaf3265` |

The surviving installation was backed up first and checked against pip's own
`RECORD` from both locations — **24 hash comparisons, 0 mismatches** — so the
backup is a demonstrably faithful copy rather than an assumed one. The recovered
source was then diffed against that backup and the five modules matched exactly.
This is the original code, not a similarly named substitute.

Two commits carry byte-identical `thrember` sources; the branch head was pinned
so the reference cannot drift.

Detail, including the `core.autocrlf` trap that produced a byte mismatch on the
first export: [`../ml/VECTORIZER_RECOVERY.md`](../ml/VECTORIZER_RECOVERY.md).

## Compatibility is proven behaviourally, not by file hash

A matching hash says the code is the same. It does not say the numbers are the
same. `artifacts/m9_2/fixtures/vectorizer_reference.json` records, for 18 cases,
the exact float32 digests, feature counts, nonzero counts, labels, file types and
raised exceptions, generated from the **original** environment.

In the clean environment that reference reproduces exactly: **2568 features, 18
cases identical.** The ordered 2568-feature layout (1872 PE-structural, 696
non-PE) is pinned, as are seven failure modes — including that an empty
histogram yields 2056 features and that non-ASCII strings raise `TypeError`.

That last one is the point. A replacement that sanitised text instead of raising
would be *more robust* and still numerically incompatible. The reference pins the
failure modes as deliberately as the successes, because robustness here is a
regression.

The MalGuard universal contract is a separate **231**-feature projection with
order-sensitive schema ID `9e8169dd826762ec`. The compatibility suite compares
digests and block order rather than lengths precisely because a same-length
reordering is invisible to a dimension check.

## Three reproducibility defects found, none visible to a passing install

Building the clean environment surfaced problems that M9.1's audit could not
have caught. All three were found by checking rather than assuming.

**1. A direct dependency had no metadata at all.** `androguard` is declared in
`pyproject.toml` and used at `malguard/analyzers/script/features.py:75`, but in
the audit `.venv` it was a bare directory with no `dist-info`, no `RECORD` and no
`PKG-INFO`. M9.1 generated the lock by dumping `pip list`, so the lock silently
omitted a direct dependency — pip does not report what it does not know about.
Its version was knowable only by importing it. Because the import is wrapped in
a graceful fallback, no test failed. Pinned as `androguard==4.1.4`, confirmed
against PyPI.

**2. The installer was unpinned, and the default one could not read the lock.**
Python 3.12.0's `ensurepip` ships pip 23.2.1; the audit environment runs
pip 26.1.2. A default fresh venv fails outright:

```
ERROR: Invalid requirement: 'thrember @ file:.../thrember-0.1.0-py3-none-any.whl'
```

This was found by running it, not by reasoning about it. Resolved with
`requirements-toolchain.txt` pinning `pip==26.1.2`, `setuptools==84.0.0`,
`wheel==0.45.1`. The installer reads the lock, so it belongs in version control
with the lock.

**3. A `--hash` option silently broke the entire install.** Pinning the local
wheel with pip's own mechanism puts the file into `--require-hashes` mode, which
then rejects every unhashed PyPI pin alongside it. The digest is now verified
cryptographically by `audit_lockfile.py` instead, which recomputes the SHA-256 of
every referenced local artefact — confirmed to catch a single flipped bit.

## Environment is now rebuildable

`docs/ml/CLEAN_ENVIRONMENT_VERIFICATION.md` records the full procedure. The
substantive result is the comparison:

| Environment | Result |
|---|---|
| M9.1 audit `.venv` | 1014 passed |
| M9.1 clean env (no `thrember`) | 1001 passed, **7 failed, 6 errors** |
| **M9.2 clean env** | **1054 passed, 0 failed, 0 errors** (336 s) |

The 13 failures are resolved and the count rose by exactly the 40 new
compatibility tests.

The clean environment was verified to be genuinely isolated: no project `.venv`
on `sys.path`, user site-packages disabled, no outside `.pth` files, and
`thrember` resolving from the new venv's own `site-packages`.

`verify_env.py` asserts **zero version mismatches** against the lock. A
successful `pip install` proves only that pip was satisfiable; `lightgbm>=4.5.0`
could have resolved to a newer release and the install would still have
succeeded.

## Deliberately not fixed

**The vectorizer's failure modes.** `thrember` raises on empty input, missing PE
blocks, many sections and non-ASCII strings. These are pinned as the contract
because models depend on them. Making it robust is a separate piece of work that
would require retraining. Recorded, not silently changed.

**Test-set model selection.** `train_universal.py:491` still selects on test AUC
and reports that split at line 520. Unfixable without an authorised retrain, and
a prerequisite for M10-scale training rather than M9.2 scope.
`scripts/ml/train_universal_safe.py` remains a validation-only scaffold and is
**not** a substitute for the full protocol in `VECTORIZER_RECOVERY.md` §5.2.

**The four missing formats.** No local data for Win32, Win64, .NET or ELF, and no
labelled PE evaluation set. The extractor handles PE and compatibility is proven
for it, but there is nothing local to measure PE accuracy against. Any PE figure
would be unbacked, so none is offered. The six-format historical metrics stay
marked unverified and withheld.

**Pre-existing lint and type findings.** 121 ruff findings (12 in notebooks, 109
in Python files) and 30 mypy errors in 10 files, all in files M9.2 did not
touch. M9.2 added zero. These are M11 quality-gate work.

`extend-exclude = ["artifacts"]` was added to the ruff config, because M9.2's
backup is a verbatim third-party copy carrying 54 upstream findings that must not
be reformatted — doing so would destroy the evidence. The first attempt used
`exclude`, which replaces ruff's defaults and made the luster descend into
`.venv` for 87,997 findings; `extend-exclude` is the correct key. No project
source was suppressed.

## Verification

| Check | Result |
|---|---|
| Full suite, clean env | **1054 passed, 0 failed, 0 errors** |
| Compatibility suite | 40 passed |
| Reference reproduction | 2568 features, 18 cases identical |
| Vectorizer identity | 10 files identical, 7 expected differences, **0 unexpected** |
| Lockfile audit | 0 malformed, 0 commented-out pins, sorted, all 31 direct deps present |
| Environment vs lock | 0 missing, 0 mismatched, 0 unexpected extras |
| `ruff` on M9.2 files | 0 findings |
| `mypy` on M9.2 modules | no issues |
| Corpus manifest | 142/142, 10,797,760,166 bytes, digest match |
| Production models | **0 drift**, all 6 SHA-256 unchanged |

The provenance check is a two-way assertion. In the clean environment
`direct_url.json` must name the recovered wheel **and must not** contain
`/Temp/ember2024`; run against the original `.venv` the same script correctly
reports `NOT THE RECOVERED VECTORIZER`. A negative control that cannot fail is
not a check.

## Files added

| File | Purpose |
|---|---|
| `artifacts/m9_2/thrember_backup/` | verbatim backup + `thrember_backup_manifest.json` |
| `artifacts/m9_2/thrember_dist/` | recovered wheel, Apache-2.0 `LICENSE.thrember` |
| `artifacts/m9_2/fixtures/` | 18 reference cases + `vectorizer_reference.json` |
| `scripts/ml/build_vectorizer_reference.py` | reference generator, `--check` mode |
| `scripts/ml/audit_lockfile.py` | lockfile well-formedness + artefact digests |
| `scripts/ml/verify_env.py` | asserts environment equals the lock exactly |
| `scripts/ml/verify_vectorizer_install.py` | asserts the install is the recovered one |
| `tests/unit/test_ml/test_vectorizer_compatibility.py` | 40 behavioural tests |
| `requirements-toolchain.txt` | pinned installer and build tools |
| `docs/ml/VECTORIZER_RECOVERY.md` | recovery, compatibility, format limits, retrain protocol |
| `docs/ml/CLEAN_ENVIRONMENT_VERIFICATION.md` | procedure, results, lock limits |

## Files modified

| File | Change |
|---|---|
| `requirements.lock.txt` | `thrember` pinned to the hash-verified wheel; `androguard` added; unsorted, and the stale "unreproducible" note replaced with the three real limits |
| `pyproject.toml` | `extend-exclude = ["artifacts"]`, with the reason recorded inline |
| `docs/audit/RECOVERY_ROADMAP.md` | M9.2 section; M9.1's environment paragraph superseded |

## What M9.2 authorises next

M10-scale retraining is now **technically possible** and still **not
authorised**. Three preconditions stand between here and a defensible retrain:

1. Authorisation to retrain, with a rollback plan for the production models.
2. Data for the formats that will be claimed. Without PE, Win32, Win64, .NET and
   ELF, results can only be reported for APK and PDF.
3. The protocol in `VECTORIZER_RECOVERY.md` §5.2 — split before fitting, fit
   preprocessing on train only, select on validation, touch test once, report per
   format with denominators, and reproduce in a clean environment.

Until then, production models remain untouched and the historical six-format
metrics remain withheld.
