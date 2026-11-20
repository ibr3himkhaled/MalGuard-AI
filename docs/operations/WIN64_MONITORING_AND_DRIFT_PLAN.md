# Win64 Candidate — Monitoring and Drift Plan (Design)

**Document type:** design contract. **Nothing in this document is implemented.**
**Scope:** what an operator would need to observe if `win64_candidate` v`0.3.0` were
activated, what the current codebase can actually provide, and what would have to be added.
**Method:** static analysis of the repository plus a measured local benchmark. No dynamic
analysis, no sandbox, no production telemetry collection, and no observation of live
traffic was performed.

> **Status of every threshold in this document.**
> The system has no operational baseline for Win64: the candidate has never served traffic.
> Therefore:
>
> - every numeric alert threshold is labelled **`PROPOSED — OWNER APPROVAL REQUIRED`**;
> - every threshold whose value depends on production traffic that does not exist is
>   labelled **`NOT ESTABLISHED — OWNER APPROVAL REQUIRED`**;
> - arithmetic derivations from the recorded benchmark are marked as such and are still
>   proposals, not approved limits.

---

## 1. What exists today (verified)

| Surface | Reality | Consequence |
|---|---|---|
| Application logging | Python `logging` to file (`MALGUARD_LOG_FILE`) and console; level from `MALGUARD_LOG_LEVEL` | The only production-visible signal source. Structured enough to grep, not to aggregate. |
| `InferenceService._log_decision` | Emits one `INFO` line per PE refusal: outcome, subtype, considered models, reasons | The refusal audit trail exists today and already names the candidate. |
| `_scan_pe_models` | Logs every rejected sidecar at `INFO` with path, reason, detail | Sidecar/capability problems are visible without new code. |
| `/api/v1/health/live` | Unauthenticated liveness only | A process probe, not a model probe. |
| `/api/v1/health` | Authenticated; includes a model check, storage, history, database, reports | Coarse. It answers "can the app load a model", not "is Win64 serving the right model". |
| `GET /api/v1/models/{target_analyzer}` | Lists sidecars for an analyzer plus the active name | Useful for point-in-time inspection; not a time series. |
| `GET` provenance / bindings | Recomputes artifact digests and reports binding state | The authoritative integrity check. Manual, expensive, not scheduled. |
| Analyses history (`GET /api/v1/analyses`) | Persisted per-analysis results | A retrospective source of decision counts, queryable after the fact. |
| Feature storage (`malguard/db/features.py`) | Exists, **disabled by default** (`MALGUARD_FEATURE_STORAGE_ENABLED=false`), 90-day retention, 10,000-vector cap, exact schema-match required | Input-drift measurement is *possible* without new code, but only if an owner turns it on and accepts the privacy/retention cost. |
| Metrics backend | **None.** No Prometheus client, no OpenTelemetry, no statsd, no `/metrics` endpoint | No counters, gauges, histograms, or time series exist. Dashboards cannot be built from the current system. |
| Tracing | **None** | No per-request latency or routing span. |
| Alerting | **None** | Nothing pages anyone. |

**This is the central finding of the monitoring analysis:** Win64 activation today would be
*observable by reading logs and by querying the database afterwards*, not by monitoring. A
plan that assumes dashboards would be fiction.

---

## 2. Signal contract

If Win64 activation is to be operated rather than merely performed, the following signals
must exist. Each is classified by whether it is available now, derivable from existing data,
or requires a production change (out of scope for this task).

### 2.1 Required signals

| ID | Signal | Type | Source today | Classification |
|---|---|---|---|---|
| S1 | Win64 prediction count per interval | counter | log lines / analyses history | **derivable** (query), not a metric |
| S2 | Win64 refusal count by reason class | counter | `_log_decision` lines | **derivable** from logs |
| S3 | Served model identity per prediction (`model_name`, `model_version`) | attribute | response + log | **available** in payload |
| S4 | Probability distribution, bucketed | histogram | not recorded as a metric | **requires instrumentation** |
| S5 | Decision label rate (`0`/`1`) | counter | derivable from history | **derivable** |
| S6 | Routing outcome by PE subtype | counter | `_log_decision` | **derivable** |
| S7 | Model load duration / failure | timer | benchmark only | **requires instrumentation** |
| S8 | End-to-end analysis duration by file size band | timer | not recorded as a metric | **requires instrumentation** |
| S9 | Artifact hash drift | gauge/event | provenance endpoint, manual | **requires scheduling** |
| S10 | Sidecar `is_active` state | gauge | file read, manual | **requires instrumentation or polling** |
| S11 | Feature-schema digest per prediction | attribute | present in result (`feature_schema_id`) | **available** but not aggregated |
| S12 | Feature drift statistics | aggregate | only via optional feature storage | **conditional on opt-in** |
| S13 | Calibration / accuracy | rate | requires ground truth | **NOT ESTABLISHED** |

### 2.2 Cardinality rules (mandatory)

Labels must be bounded by construction. Allowed labels and their value domains:

| Label | Domain | Bound |
|---|---|---|
| `model_name` | registry names | small, enumerable |
| `model_version` | released versions | small |
| `target_analyzer` | `win64`, `pe`, `elf`, `universal`, … | fixed |
| `subtype` | `win32`, `win64`, `dotnet`, `unknown` | fixed |
| `routing_outcome` | `PREDICT`, `UNSUPPORTED_SUBTYPE`, `UNSUPPORTED_FORMAT`, `INCONCLUSIVE_SUBTYPE`, `NO_CAPABILITY` | fixed enum |
| `reason_class` | a fixed enum derived from the refusal reasons | must be mapped, never free text |
| `size_band` | `lt_64k`, `64k_1m`, `1m_10m`, `ge_10m` | fixed |
| `probability_bucket` | 20 fixed-width buckets or a fixed set of deciles | fixed |

**Forbidden as labels, without exception:** file name or path, SHA-256, upload ID, analysis
ID, user/principal ID, IP address, tenant, timestamp as a label, individual feature name,
individual feature value, model input bytes, exception message text, or any value produced
by user-supplied input.

**Forbidden as telemetry payload, without exception:** sample bytes or excerpts, strings
extracted from the sample, feature vectors, the probability as a label value (bucket it),
file paths, and secrets/API keys/tokens.

Rationale: a malware-analysis service that emits filenames or hashes as metric labels leaks
the fact that a specific file was analysed, and creates an unbounded label set that will
exhaust any metrics backend.

### 2.3 Privacy and retention constraints

- Feature values are analysis inputs derived from user-uploaded files. They are stored only
  when `MALGUARD_FEATURE_STORAGE_ENABLED=true`, which is **off by default for privacy and
  retention reasons**.
- Enabling it for drift measurement is an owner decision with a retention cost (default 90
  days, 10,000-vector cap). Drift statistics must be computed **inside the trust boundary**
  and emitted as aggregates; feature rows must never be exported to a metrics system.
- Aggregates over fewer than 20 samples must not be emitted: a histogram bucket with one
  sample is a description of one file.

---

## 3. Drift taxonomy

Drift is not one phenomenon. Each type has a different detector, a different failure mode,
and a different response.

| Type | What changes | Detector | Available today |
|---|---|---|---|
| **D1 — Binding drift** | Artifact no longer matches the sidecar digest; artifact swapped | `verify_binding` / `verify_bindings()` | Yes, manual |
| **D2 — Deployment-state drift** | `is_active`, `experimental`, threshold, or subtype declarations changed unexpectedly | sidecar diff against the reviewed hash | Yes, manual |
| **D3 — Extractor drift** | `thrember` version, extractor behaviour, or feature ordering changes | extractor version + `EMBER_PE_SCHEMA` digest + feature-name list equality | Yes, at build time |
| **D4 — Contract drift** | Feature names, order, count, schema id or contract id changes | schema digest comparison | Yes, at build time |
| **D5 — Input-population drift** | Uploaded Win64 PE characteristics move away from the training population | per-feature distribution comparison on stored vectors | Only if feature storage is enabled |
| **D6 — Score drift** | Probability distribution shifts | bucketed histogram comparison | Requires instrumentation |
| **D7 — Decision drift** | Label rate shifts without an input shift | label counts per interval | Derivable from history |
| **D8 — Calibration drift** | The probability no longer means what it meant at validation | requires labelled outcomes | **NOT ESTABLISHED** |
| **D9 — Routing drift** | WIN64 files start being answered by a different model, or non-WIN64 files reach Win64 | routing outcome + served model per subtype | Partially in logs |

### 3.1 D1/D2 detection (integrity)

The authoritative check already exists:

```powershell
python -c "from pathlib import Path;from malguard.ml.registry.model_registry import ModelRegistry;print(ModelRegistry(Path('experiments'),production=False).verify_bindings())"
```

Run it at activation, after every restart, and on the cadence in Section 5. Binding
`false` is a **page-now** condition: the served artifact is not the reviewed artifact.

D2 requires storing the reviewed sidecar hash and diffing, not just `is_active`. The
activation runbook's A1/A2 hashes are the reference.

### 3.2 D3/D4 detection (build-time, not runtime)

Extractor and contract drift are build-time facts, and detecting them at runtime is too
late. The check is a test/build gate:

- `thrember.__version__` equals the pinned version used for training;
- `EMBER_PE_SCHEMA.schema_id == "362aac2dd40866ec"` and version `3.0.0`;
- the sidecar's 2,568 `feature_names` equal the schema's names in order;
- the artifact's `provenance.schema_id == "b3c53a162dfdaeb7"`.

Any difference is a **stop**, because the model would be scored on a vector it was not
trained on.

### 3.3 D5 detection (input drift) — conditional

Only possible with feature storage enabled. Design (not implemented):

1. At activation, compute reference statistics from the training/evaluation feature rows:
   per-feature mean, standard deviation, min/max, and quantile edges. Reference statistics
   are derived from the recorded training data, not from production.
2. On a schedule, read stored vectors for the window, restricted to `win64` analyses.
3. For each feature with non-degenerate variance, compute a population stability index
   against the reference deciles. Aggregate, don't emit per-feature.
4. Emit: `win64.drift.features_above_threshold`, `win64.drift.max_psi`,
   `win64.drift.samples` — all scalar aggregates with a `window` label only.

Threshold: PSI `0.25` = **`PROPOSED — OWNER APPROVAL REQUIRED`** (common industry
convention; not validated for this feature set).

**Limitation, stated plainly:** the training population is EMBER2024-derived; production
uploads are not drawn from the same collection process. Input drift is therefore *expected*
and its magnitude is unknown. A PSI alarm measures "different from training", not "wrong".

### 3.4 D6/D7 detection (score and decision drift)

Requires a bucketed probability histogram and label counters. Design:

- 20 fixed probability buckets `[0.00–0.05) … [0.95–1.00]`;
- one counter per `(model_version, probability_bucket)`;
- label counters `(model_version, label)`;
- compare the current window's bucket proportions to the activation-window reference using
  PSI, or a two-sample proportion test for the label rate.

Thresholds: PSI `0.25`, label-rate shift `±10 percentage points` — both
**`PROPOSED — OWNER APPROVAL REQUIRED`**.

A shift is not automatically an error. Win64 traffic composition changes legitimately. The
alert exists to force a human to look, not to auto-rollback. Automatic rollback on score
drift would make a model unusable during any benign traffic change.

### 3.5 D8 (calibration) — not establishable today

Calibration drift needs labels for production predictions. The system has no ground-truth
feedback loop: no analyst verdict is attached to an analysis result in a form that can be
joined to the model decision. Therefore:

- calibration monitoring status: **`NOT ESTABLISHED — OWNER APPROVAL REQUIRED`**;
- any claim that the model is "monitored for accuracy in production" is unsupported;
- the only accuracy evidence remains the recorded evaluation on the recorded split.

### 3.6 D9 (routing) detection

The decisive invariant: **`win64_candidate` must be invoked only for `subtype == win64`, and
every `win64` PREDICT outcome must name it.** Two counters and a mismatch alert:

- `win64.predictions{served_model!="win64_candidate"}` must be `0`;
- `non_win64.win64_model_invocations` must be `0`.

Any non-zero value is a **page-now** condition, not a trend. It means the isolation property
that the entire routing design exists to guarantee has failed.

---

## 4. Alert matrix

All thresholds are proposals. Severity is about response time, not about certainty.

| ID | Condition | Severity | Threshold | Status |
|---|---|---|---|---|
| W64-01 | `verify_binding` false, or any `verify_bindings()` false | Page | immediate | arithmetic (boolean) |
| W64-02 | Artifact SHA-256 ≠ `8d9e49f0…` | Page | immediate | exact identity |
| W64-03 | Sidecar `is_active` true outside an approved window | Page | immediate | exact state |
| W64-04 | `win64_candidate` invoked for non-`win64` subtype | Page | `> 0` | exact invariant |
| W64-05 | Win64 PREDICT served by a model other than `win64_candidate` | Page | `> 0` | exact invariant |
| W64-06 | Probability non-finite or outside `[0,1]` | Page | `> 0` | exact contract |
| W64-07 | Label ≠ (`probability >= 0.468`) | Page | `> 0` | exact contract |
| W64-08 | `InvalidActivationMetadata` / schema mismatch / integrity error | Page | `> 0` | exact contract |
| W64-09 | Win32, ELF, universal, DOTNET or UNKNOWN behaviour changed | Page | any change | comparison to pre-activation record |
| W64-10 | Win64 refusal rate above activation-window reference | Ticket | `+10 pp` over 24 h | **`PROPOSED — OWNER APPROVAL REQUIRED`** |
| W64-11 | Score-distribution PSI vs activation window | Ticket | `> 0.25` over 7 d | **`PROPOSED — OWNER APPROVAL REQUIRED`** |
| W64-12 | Input-drift PSI (feature storage on) | Ticket | `> 0.25` over 7 d | **`PROPOSED — OWNER APPROVAL REQUIRED`** |
| W64-13 | End-to-end p95 latency above baseline | Ticket | `> 2×` benchmark p95 | **`PROPOSED — OWNER APPROVAL REQUIRED`** |
| W64-14 | Model-load p95 above baseline | Ticket | `> 2×` benchmark p95 | **`PROPOSED — OWNER APPROVAL REQUIRED`** |
| W64-15 | Feature-storage volume approaching cap | Ticket | `> 8,000` vectors | arithmetic (cap 10,000) |
| W64-16 | Calibration error | — | — | **`NOT ESTABLISHED — OWNER APPROVAL REQUIRED`** |

**Why W64-10..14 are proposals and not limits:** the benchmark is a single-host,
single-process measurement with benign fixtures (see
`WIN64_PERFORMANCE_BASELINE.md`). It is not a production latency distribution. Doubling it
is a defensible starting alarm, not a validated SLO.

---

## 5. Operating cadence (proposed)

| Activity | Cadence | Owner | Status |
|---|---|---|---|
| Binding + artifact hash verification | At activation, after every restart, daily for the first 14 days, then weekly | Operator | proposal |
| Sidecar state diff against reviewed hash | Daily | Operator | proposal |
| Routing invariant check (W64-04/05) | Continuous (once instrumented) | Operator | blocked on instrumentation |
| Score-distribution review | Weekly | ML owner | proposal |
| Input-drift review (if storage on) | Weekly | ML owner | proposal |
| Refusal-rate review | Weekly | ML owner | proposal |
| Benchmark re-run | After any environment change, and quarterly | Operations | proposal |
| Threshold / calibration review | — | — | **`NOT ESTABLISHED`** |

**First 14 days are a heightened-observation period.** Cadence is a proposal; the owner
must approve it before activation (activation runbook A18).

---

## 6. Implementation mapping (what a future change would need)

Recorded so the gap is explicit. **None of this is in this change set.**

| Need | Minimal production change | Risk |
|---|---|---|
| Counters/histograms | Add a metrics facade and instrument `predict_pe`, `_score_with`, `_log_decision` | Touches the request path; must not alter decisions |
| `/metrics` endpoint | Add an authenticated route; restrict to internal network | Information disclosure if exposed |
| Persisted sidecar state gauge | Poll `pe_models()` or emit at scan time | `pe_models()` is cached; a gauge would not see runtime edits — which is itself the point to document |
| Routing invariant metrics | Emit `(requested_subtype, served_model)` at `_score_with` | Low risk, high value; the single most important addition |
| Drift pipeline | Enable feature storage, add an offline aggregation job | Privacy and retention decision required |
| Alerting | Choose a backend and route to an on-call channel | Operational ownership |

The **one** addition that would materially change the risk picture is the routing invariant
metric (W64-04/05). It is a counter pair, needs no new infrastructure beyond a metrics sink,
and detects the failure that matters most. It is still out of scope here.

---

## 7. Limitations of this plan

- It is a design. No signal above is collected, no dashboard exists, no alert is wired.
- It contains no dynamic analysis, no sandbox observation, and no claim about behaviour on
  live malware. All statements about the model's behaviour are static or measured on benign
  fixtures.
- It deliberately does not propose per-file observability. Debugging an individual decision
  must use the analysis record and the refusal log line, under the same privacy rules.
- The activation gate's snapshot semantics mean a runtime sidecar change is invisible until
  restart. Any monitoring design that assumes live sidecar state would be wrong; this one
  says so.
- Every numeric threshold requires owner approval. None is a validated operational limit.
