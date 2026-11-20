# Win64 Candidate — Performance Baseline

**Document type:** measured baseline, single host, single process.
**Artifact:** `experiments/win64_candidate_v0.3.0.joblib` (2,036,925 B).
**Artifact SHA-256:** `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa`.
**Model:** `win64_candidate` v`0.3.0`, XGBoost `EmberPEModel`, 2,568 features,
decision threshold `0.468`.

**What this is:** a reproducible local measurement of five stages of the Win64 scoring path,
recorded so that a future activation has a number to regress against.
**What this is not:** an API latency figure, a throughput measurement, a capacity plan, or a
service-level objective. See Section 6.

---

## 1. Environment

| Item | Value |
|---|---|
| OS | Windows 11, build 10.0.22631 |
| Architecture | AMD64 |
| CPU | Intel64 Family 6 Model 151 Stepping 5, 12 logical processors |
| RAM | 16,962,629,632 B (≈15.8 GiB) |
| Python | CPython 3.12.0 |
| XGBoost | 3.3.0 |
| NumPy | 2.4.6 |
| thrember | 0.1.0 |
| psutil | 7.2.2 |
| Power / thermal state | not controlled |

The host is a developer workstation. No CPU pinning, no isolated core, no fixed frequency,
no container limits, and no background-load control were applied. Numbers are therefore
*representative of this host at this time*, not portable absolutes.

---

## 2. Method

Tool: `tools/benchmarks/benchmark_win64_candidate.py` (standalone; does not import the API
or start a worker pool).

Run directory: `reports/win64_operational_readiness/run-20261101T205058Z/`
(`benchmark.json` + `benchmark.md`).

| Parameter | Value |
|---|---|
| Stage repetitions (load / parse / extraction / end-to-end) | 5 |
| Inference repetitions per batch size | 200 |
| Warm-up calls per stage | 1 |
| Batch sizes | 1, 8, 32, 128 |

Fixtures — benign Microsoft-signed system binaries, read from disk, never executed:

| Fixture | Size (B) | Subtype | SHA-256 |
|---|---:|---|---|
| `C:\Windows\System32\notepad.exe` | 364,544 | `win64` | `0b4285445fa8bc87…` |
| `C:\Windows\System32\kernel32.dll` | 815,456 | `win64` | recorded in `benchmark.json` |
| `C:\Windows\System32\shell32.dll` | 8,806,864 | `win64` | recorded in `benchmark.json` |

Stages, in the order measured:

1. **Model load** — a fresh `ModelRegistry` plus `load()`: sidecar binding verification,
   `joblib` deserialisation, wrapper reconstruction. Measured on a new registry each
   repetition, so cache warm-up is not hidden.
2. **PE parse and validate** — `validate_pe` plus one byte snapshot
   (`PEExtractionContext.from_file`).
3. **EMBER PE extraction** — `extract_ember_pe_features(bytes)`, the 2,568-column vector only.
4. **Raw inference** — `model.predict(X)` **and** `model.predict_proba(X)` on a batch tiled
   from one real fixture vector. Both are called because the serving path uses both; timing
   one would understate cost.
5. **End-to-end (in-process)** — `PEAnalyzer.extract_features(path)` followed by
   `MLEngine.predict(...)` with an explicitly named model. This includes static features,
   universal features, the PE contract, EMBER extraction, schema checks, inference and the
   explainability path invoked by `MLEngine`.

Percentiles use `numpy.percentile` on the wall-clock samples. P99 is reported only when
`n >= 100`; with fewer samples it is `null` rather than a disguised maximum.

**Integrity:** artifact hash verified against `provenance.artifact_sha256` before measuring,
the served threshold compared to the sidecar, and the artifact hash re-verified after the run.
The tool does not tune the threshold, hyper-parameters or model.

---

## 3. Measured results

All values in milliseconds unless stated. `n/a` = not computed because `n < 100`.

### 3.1 Model load (n = 5)

| median | p90 | p95 | p99 | min | max | stdev |
|---:|---:|---:|---:|---:|---:|---:|
| 37.494 | 38.342 | 38.561 | n/a | 37.316 | 38.781 | ≈0.57 |

Tight distribution. Load is dominated by deserialising a 2.0 MB booster, not by hashing.

### 3.2 PE parse and validate (n = 5)

| Fixture | Size (B) | median | p90 | p95 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| notepad.exe | 364,544 | 0.448 | 0.499 | 0.512 | 0.442 | 0.525 |
| kernel32.dll | 815,456 | 2.837 | 2.876 | 2.886 | 2.779 | 2.896 |
| shell32.dll | 8,806,864 | 18.035 | 19.394 | 19.420 | 15.081 | 19.445 |

Parse cost grows with file size but stays small relative to extraction.

### 3.3 EMBER PE extraction (n = 5)

| Fixture | Size (B) | median | p90 | p95 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| notepad.exe | 364,544 | 133.484 | 134.092 | 134.194 | 132.963 | 134.296 |
| kernel32.dll | 815,456 | 534.564 | 616.405 | 617.780 | 530.253 | 619.155 |
| shell32.dll | 8,806,864 | 3,750.539 | 3,827.609 | 3,830.741 | 3,664.865 | 3,833.872 |

**This is the cost centre.** Extraction at 8.8 MB is ~28× the 364 KB case and ~10× the
815 KB case, so it scales worse than linearly with file size. Any end-to-end latency
discussion that omits extraction is measuring the wrong stage.

The kernel32 distribution has a visible bimodal shape (median 534 ms, p90 616 ms, min 530
ms). That is a real spread, not a percentile artifact, and it was not investigated further.

### 3.4 Raw inference — `predict` + `predict_proba` (n = 200 per batch)

| Batch | median | p90 | p95 | p99 | min | max |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.874 | 1.007 | 1.049 | 1.155 | 0.825 | 1.622 |
| 8 | 7.227 | 7.473 | 7.589 | 7.683 | 6.888 | 7.790 |
| 32 | 3.912 | 4.129 | 4.206 | 4.281 | 3.594 | 4.426 |
| 128 | 11.324 | 12.155 | 12.339 | 12.607 | 9.957 | 12.861 |

**Do not read this as a scaling curve.** Batch 8 is *slower* than batch 32, which is not
physically plausible for a fixed tree model doing more work per row at larger batches. The
most likely explanations are per-call fixed overhead (two separate `predict`/`predict_proba`
invocations, each spawning parallel work) and thread-pool/OpenMP scheduling effects at
small batch sizes on a 12-logical-core shared workstation. Whatever the cause, the anomaly
was **not** explained, and the table must not be used to derive throughput or batching
policy. A dedicated batch-scaling study would be required for that.

What the table does support: a single-row scoring call costs sub-millisecond to ~1.6 ms
wall time on this host, which is negligible against extraction.

### 3.5 End-to-end in-process (n = 5)

| Fixture | Size (B) | median | p90 | p95 | min | max |
|---|---:|---:|---:|---:|---:|---:|
| notepad.exe | 364,544 | 249.937 | 286.799 | 298.673 | 216.454 | 310.547 |
| kernel32.dll | 815,456 | 892.419 | 896.408 | 897.149 | 808.764 | 897.889 |
| shell32.dll | 8,806,864 | 5,743.930 | 5,761.920 | 5,767.268 | 5,713.332 | 5,772.617 |

End-to-end is larger than parse + extraction + inference because it includes the universal
and PE contract layers, schema checks and the explainability work `MLEngine.predict`
performs. The difference is *not* solely "overhead": those are required parts of a
production prediction.

### 3.6 Memory indicators

| Measurement | RSS delta | tracemalloc peak |
|---|---:|---:|
| Model load | +1,097,728 B (≈1.05 MiB) | 14,348,574 B (≈13.68 MiB) |
| EMBER extraction, shell32 (8.8 MB) | −35,803,136 B (released between snapshots) | 149,871,695 B (≈142.9 MiB) |

Interpretation:

- The negative RSS delta is not a memory saving; it means the process returned pages to the
  OS between the two snapshots. RSS deltas across a single call are **unreliable** and are
  reported for transparency, not as a peak.
- `tracemalloc` sees Python allocations only. XGBoost's native buffers and mmapped pages are
  outside its scope, so the true peak is higher than 149.9 MB for the large-file extraction.
- The extraction peak scales with the sample: a 142.9 MB Python-allocation peak for an 8.8 MB
  PE is the relevant planning signal for concurrent analyses, not the load figure.

---

## 4. What the numbers imply for operation

1. **Extraction dominates.** Inference is sub-millisecond to low-single-digit milliseconds;
   extraction is hundreds to thousands. Capacity planning must start at extraction and file
   size limits, not at the model.
2. **Large PE uploads are expensive.** An 8.8 MB PE costs ~5.7 s of in-process analysis on
   this host. Concurrency multiplies that CPU time; the deployment runs one worker and caps
   container CPU (`docker-compose.yml` deploy limits), so this is a queue-depth concern, not
   a per-request-only concern.
3. **Model load is a restart cost, not a request cost.** ~38 ms per fresh registry load; the
   service caches the record, so it is not paid per prediction. It matters for restart time
   and for any design that reloads per request (none does).
4. **The activation gate does not add measurable cost.** It reads a cached capability record
   (`InferenceService._pe_models`), not the sidecar, per request. The gate is cheap; that is
   also why it cannot notice a runtime sidecar change without a restart.
5. **These numbers say nothing about accuracy.** A fast wrong answer is still wrong.

---

## 5. Provisional envelope (not an SLO)

Derived as `2×` the measured p95 on this host. **Every value is
`PROPOSED — OWNER APPROVAL REQUIRED`.** They are alarm starting points for a future
deployment, not commitments, and they must be re-derived on the target hardware.

| Signal | Measured p95 (ms) | Proposed ticket threshold (ms) | Status |
|---|---:|---:|---|
| Model load | 38.561 | 78 | `PROPOSED — OWNER APPROVAL REQUIRED` |
| EMBER extraction, 364 KB | 134.194 | 269 | `PROPOSED — OWNER APPROVAL REQUIRED` |
| EMBER extraction, 815 KB | 617.780 | 1,236 | `PROPOSED — OWNER APPROVAL REQUIRED` |
| EMBER extraction, 8.8 MB | 3,830.741 | 7,662 | `PROPOSED — OWNER APPROVAL REQUIRED` |
| Raw inference, batch 1 | 1.049 | 3 | `PROPOSED — OWNER APPROVAL REQUIRED` |
| End-to-end, 364 KB | 298.673 | 598 | `PROPOSED — OWNER APPROVAL REQUIRED` |
| End-to-end, 815 KB | 897.149 | 1,795 | `PROPOSED — OWNER APPROVAL REQUIRED` |
| End-to-end, 8.8 MB | 5,767.268 | 11,535 | `PROPOSED — OWNER APPROVAL REQUIRED` |

**Not established:**
- an API-level latency SLO (HTTP, worker pool, persistence, reporting are excluded);
- a throughput target (no concurrency was measured);
- a production file-size mix (the fixtures are three system binaries, not a traffic sample);
- a memory ceiling (native allocation is not visible to `tracemalloc`);
- a regression budget versus a previously deployed Win64 model (there is none).

All of the above: **`NOT ESTABLISHED — OWNER APPROVAL REQUIRED`**.

---

## 6. Limitations

- Single host, single process, developer workstation, shared CPU, uncontrolled frequency.
- Five repetitions for the expensive stages. P95 from `n=5` is a coarse order-of-magnitude
  signal; P99 is not reported at all for those stages.
- Batch inference reuses one vector; it measures model compute, not request concurrency and
  not data-dependent branch behaviour across a real distribution.
- End-to-end is in-process. It excludes HTTP upload, request parsing, worker IPC, database
  writes, report generation and response serialisation.
- Fixtures are benign local system binaries. No malware, no downloaded sample, no sandbox.
- `predict` and `predict_proba` are timed together; their individual costs were not
  separated.
- The batch-scaling anomaly (Section 3.4) is unexplained. Treat batch-cost claims as
  unverified.
- No threshold, model or hyper-parameter was changed to produce these numbers.

---

## 7. Reproducing

```powershell
.\.venv\Scripts\python.exe tools\benchmarks\benchmark_win64_candidate.py
```

Useful overrides:

```powershell
.\.venv\Scripts\python.exe tools\benchmarks\benchmark_win64_candidate.py `
  --reps 20 --inference-reps 500 --warmup 3 --batch-sizes 1,8,32,128 `
  --output-dir reports\win64_operational_readiness
```

Each run writes a new `run-<UTC timestamp>` directory and never overwrites a previous run.
For a comparison baseline, run on the target hardware with the same `--reps`,
`--inference-reps`, `--warmup`, `--batch-sizes` and fixtures, and compare medians and p95
per stage. Comparing a laptop median to a server median is not a regression test.
