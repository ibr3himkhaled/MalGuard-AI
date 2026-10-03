# PE Reproducibility — what is bit-reproducible, what is not, and why

**Status:** investigated to a root cause. The claim in the sprint brief —
"artifact not bit-reproducible at fixed seed" — was **partly wrong, and the part
that was wrong mattered**.

**Evidence:** `experiments/repro-probe.json`,
`experiments/exp-002-pe-dotnet-win64/ablation.json`,
`experiments/incumbent-comparison.json`,
`tests/unit/test_ml/test_experiment_protocol.py::TestModelDigestIsReproducible`.

---

## 1. The claim, and what actually happens

The premise was that a model artifact is not bit-reproducible at a fixed seed.
That is true of the artifact **file** and false of the **model**.

```python
provenance = {
    ...,
    "trained_at": datetime.now(timezone.utc).isoformat(),   # <-- wall clock
    ...,
}
```

`trained_at` is embedded in the payload, so the file's SHA-256 necessarily
changes on every run even when every learned number is identical. Nothing is
non-deterministic about the learning; the *provenance record* is, by design, and
it should be.

So two digests are now recorded, and conflating them was the whole bug:

| Digest | What it covers | Reproducible? |
| --- | --- | --- |
| `artifact.sha256` | the file on disk, wall clock included | **No, by design** |
| `artifact.model_sha256` | the payload digest with `trained_at` removed | **Yes** |

`trained_at` is **kept** in the payload. It is real provenance and deleting it
would be a lie about when the model was trained; the fix is to hash around it, not
to erase it.

`NONDETERMINISTIC_PAYLOAD_KEYS = frozenset({"trained_at"})` is the single
allow-list. A new wall-clock field added later will not be excluded until someone
adds it here — which is the intended friction.

### 1.1 `run_name` is deliberately retained

`run_name` **is** inside `model_payload_digest`. It is an identity claim, not
model content: two runs that disagree about their name should not produce equal
digests. The consequence is that a reproducibility re-run must hold `run_name`
fixed and vary only `output_root`.

`model_payload_digest` hashes the estimator through
`pickle.dumps(..., protocol=5)` and everything else through canonical JSON
(`sort_keys=True`, `default=repr`). The estimator needs pickle because a
tree ensemble has no meaningful JSON form; `protocol=5` is pinned because the
default protocol is version-dependent.

## 2. Estimator-level probe

`scripts/ml/probe_reproducibility.py` fits each candidate estimator on a
120,000 × 60 synthetic matrix (data digest
`a1e1f51fb610adc8c2479045f94376cb…`, seed `20261004`) under three conditions:

1. same process, fitted twice
2. fresh process per `PYTHONHASHSEED ∈ {0, 1}`
3. fresh process, every thread knob pinned to 1

Three digests are compared per fit: the pickle digest, a digest over reachable
numpy parameter arrays, and a **tree digest** over the vendor's own
serialisation — `get_booster().save_raw()` for XGBoost,
`booster_.model_to_string()` for LightGBM.

### 2.1 Two probe bugs that produced wrong answers first

Both are recorded because both would have led to a confident false statement.

**Bug 1 — walking a booster finds no trees.** XGBoost's `Booster` holds its
trees in C++ structures with **zero** numpy attributes. Walking the object graph
found three arrays on the Python wrapper (the logistic head) and nothing else, so
the probe would have reported "trees identical" while comparing a six-element
coefficient vector. `PARAMETER_ACCESSORS` was wrong
(`{"xgboost": ("get_booster",)}` reaches a `Booster` that still exposes no
arrays). The tree digest had to go through the vendor serialisations.

**Bug 2 — a rung that never ran is not a rung that agreed.** The first version
crashed on single-threaded XGBoost and LightGBM; its children all failed, and
`None == None` evaluated to `True`, so a rung where *nothing* was computed
reported agreement. `summarise_rung` now distinguishes ran-and-agreed,
ran-and-disagreed, and **did not run** (`ran: false`, stderr attached), and
`tree_identical` reports `None` when no native serialisation exists rather than
`None`.

The single-threaded XGBoost and LightGBM numbers from that first run are garbage
and are not cited anywhere.

### 2.2 Result

**All three estimators — XGBoost 3.3.0, LightGBM 4.7.0, scikit-learn 1.9.0
logistic regression — are bit-reproducible in every condition tested.**

```json
{"bit_reproducible": true, "cause": null,
 "scope": "within and across processes, single- and multi-threaded",
 "rungs_that_did_not_run": []}
```

Environment: Python 3.12.0, numpy 2.4.6, scipy 1.18.0, joblib 1.5.3,
Windows 11 22631, AMD64, 12 CPUs.

`cause: null` is the substantive finding: **there is no nondeterminism to explain
away.** The reported problem was a wall-clock field in a provenance dict.

`tree_identical` is reported as `None` for logistic regression, which has no
trees. That is not the same as `true`, and not the same as a rung that did not
run — three states, three renderings.

### 2.3 A negative control, because "it agreed" is cheap

A digest that always compares equal proves nothing. Perturbing one input row
changes the XGBoost tree digest. A probe that cannot fail is not a probe.

### 2.4 Seed use is not uniform, and that is correct

XGBoost's tree digest is **identical across seeds 7 and 8** under full
subsampling. That is not a bug: with `subsample < 1` the estimator is
distribution-invariant in its output, so the seed should not matter. LightGBM and
logistic regression, which do consume the seed, differ. Reporting "the seed is
ignored" as a defect would have been wrong.

## 3. Pipeline-level reproducibility

`test_two_identical_runs_agree_on_fingerprints_and_model_digest` asserts both
halves of the distinction, which is the point:

```python
assert a.artifact_model_sha256 == b.artifact_model_sha256   # model identical
assert a.artifact_sha256       != b.artifact_sha256         # file differs
```

Plus `TestModelDigestIsReproducible` (6 tests): dataset fingerprint, split
fingerprint, feature vectors and model digest all stable across repeated runs.

The corpus cache is keyed on the dataset digest, so a second run with the same
inputs reuses the cache rather than re-deriving it — which is what makes the test
fast enough to keep.

## 4. Determinism of the *features*, separately

Reproducible training is worthless if the features feeding it are not
reproducible, so feature generation is pinned independently
(`tests/unit/test_ml/test_pe_determinism.py`, 41 tests, three layers):

1. **Golden vectors.** 15 hand-checked enum encodings, digest
   `d95f8611aeb532ec65f81c11f219438d7601a7e2e70a3f0d05fa0cbb7e944d4d`.
2. **Process independence.** Five subprocesses under `PYTHONHASHSEED ∈
   {0, 1, 12345, 99999, random}` → **one** identical digest.
3. **Static analysis.** AST scan of the feature path finds no `hash`, `getenv`,
   `environ`, `time`, `monotonic`, `perf_counter` or `random`.

The user's premise was that current behaviour uses runtime-randomised `hash()`.
That was true of *historical training* code; the shipped path has used
`stable_string_key` (SHA-256 prefix → `[0, 65536)`) since before the baseline
commit `4fe92f0`. Fixing a determinism bug that was not there would have meant
changing correct code and calling it a repair.

Determinism and meaning were separate problems, and only the second was real:
`machine` and `subsystem` were deterministic and meaningless, carrying opaque
hash values where canonical PE/COFF codes belong. See
`docs/ml/FEATURE_SCHEMA_SPECIFICATION.md` and §2.1 of the sprint report.

## 5. Feature-vector stability across the schema change

Schema 1.1.0 → 1.2.0 changed **two feature values and no names or ordering**:
`machine` and `subsystem` now carry canonical codes instead of
`stable_string_key` outputs. Unknown enum names map into a reserved band
`[65536, 131072)` via `SHA-256(repr(name))[:2] + 65536`, which is collision-free
by construction against canonical codes. `repr` and not `str`, so `None`, `1` and
`"None"` do not collide.

Both values were checked for gain share: `machine` 0.06%, `subsystem` 0.00%. The
re-encoding cannot plausibly account for any measured AUC difference.

## 6. What remains unproven

1. **Cross-machine.** Bit-identical output is demonstrated across processes on
   one host. A different CPU, BLAS build or libm can change floating-point
   summation order, and `hist_std` already shows a 3-ULP formulation difference
   within a single machine. Cross-machine bit-identity is **not** claimed.
2. **Cross-version.** Pinned to the versions in §2.2. A LightGBM or XGBoost
   upgrade changes tree serialisation and will change every digest.
3. **The challenge-set Wilson intervals** assume independent rows; malware-family
   correlation makes the true intervals wider.
4. **`NONDETERMINISTIC_PAYLOAD_KEYS` is a hand-maintained allow-list.** Adding a
   new wall-clock field will silently break digest reproducibility until someone
   notices a second run disagreeing. There is no test that fails on a new
   timestamp-shaped key.

## 7. Reproducing all of it

```powershell
$env:PYTHONPATH='.'
python -m scripts.ml.probe_reproducibility --output experiments\repro-probe.json
python -m pytest tests\unit\test_ml\test_experiment_protocol.py -q   # TestModelDigestIsReproducible
python -m pytest tests\unit\test_ml\test_pe_determinism.py -q
```