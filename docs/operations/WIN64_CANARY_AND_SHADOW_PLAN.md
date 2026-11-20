# Win64 Candidate — Canary and Shadow Plan (Design)

**Document type:** design plan. **No canary and no shadow execution is enabled.**
**Applies to:** a future activation of `win64_candidate` v`0.3.0`.

> **Headline finding, stated before the design.**
> The current request path **cannot** split traffic between two models for the same PE
> subtype, and **cannot** run a shadow scorer beside the serving model. There is no canary
> percentage, no sampling hook, no shadow invocation, and no second-scorer path in
> `route_pe` / `predict_pe` / `_score_with`. `ModelRegistry.activate()` enforces *one active
> model per overlapping PE subtype* — it does not create a second serving lane.
>
> Therefore this document does **not** promise a request-level canary or production shadow.
> It defines (a) what can be staged today without a production change, and (b) what a
> request-level canary or shadow would require, so the owner can decide whether to fund it.
> Any statement that "a 5% canary is ready" would be false.

---

## 1. Why the current architecture resists traffic splitting

| Mechanism | What it does | Consequence for canary/shadow |
|---|---|---|
| `route_pe(features, pe_models())` | Selects the single model whose capability covers the detected subtype | There is no "second choice" lane and no random tie-break. |
| `ModelRegistry.activate()` | For PE subtypes, sets `is_active` true only on the target and false on every overlapping subtype | Two Win64 models cannot be simultaneously active in one registry. |
| `_is_active_pe_model(label)` | Gate consults the cached capability record for the selected label | Activation is per-model, not per-request. No sampling input exists. |
| `_score_with(decision, features)` | Loads exactly one model and returns its result | No shadow invocation, no dual scoring, no comparison output. |
| `InferenceService.pe_models()` | Snapshot cached for the process lifetime | Traffic proportion cannot be changed without a restart. |
| Deployment | Single long-running service, one worker (`Dockerfile`), model dir read-only | No per-request routing control plane. |

There is also a correctness reason the router is a single decision: `routing.py` explicitly
warns that a shadowed model family could silently take over from the model serving traffic.
Adding a percentage split is therefore not a neutral feature — it changes the property that
"one subtype has one answer".

---

## 2. What can be staged today (no production change)

Three options are available without modifying the request path. They are different in what
they prove.

### Option A — Replica-level canary deployment

**Idea:** run a second, isolated deployment of the whole service whose model directory has
the Win64 candidate active, send only a chosen subset of *clients/paths* to it, and leave the
primary deployment with the candidate inactive.

**What it proves:** the activation procedure, the rollback procedure, monitoring under real
traffic, and end-to-end behaviour (HTTP, worker, persistence, reporting) on the activated
artifact.

**What it does not prove:** a per-file percentage split. Traffic division is by deployment
routing (a proxy, a separate port, a separate tenant), not by the application.

**Preconditions:**
- The canary deployment has its own `experiments` directory mounted (see activation runbook
  Section 3) and its own data directory; it must not share a writable model volume with the
  primary.
- The canary's sidecar hash and activation timestamp are recorded separately from the
  primary's.
- Rollback is per-deployment and does not touch the primary.

Suggested initial share: `5%` of eligible Win64-bearing clients for `48 h` —
**`PROPOSED — OWNER APPROVAL REQUIRED`**. The number is a starting point, not a derived
value; the candidate has no traffic history from which to derive one.

**Entry criteria:** activation runbook A1–A23 pass for the canary deployment; rollback
runbook rehearsed for that deployment; monitoring signals available for the canary
deployment specifically (not shared aggregates with the primary).

**Success criteria (all must hold for the full window):**
- zero W64-01..09 alert conditions (see monitoring plan);
- zero non-Win64 invocations of the candidate;
- zero Win64 predictions served by any model other than the candidate in the canary;
- no change in primary-deployment behaviour;
- latency within the provisional envelope, or an explained and accepted deviation.

**Abort criteria:** any W64-01..09 condition, any unexplained decision, any inability to
attribute a result to the canary deployment rather than the primary.

### Option B — Offline shadow replay against a held-out corpus

**Idea:** score a corpus with the candidate **offline**, outside the service, and compare
with the incumbent/reference outcomes. This is the only form of "shadow" that does not
require production traffic or a production code change.

**What it proves:** the candidate's score distribution and agreement/disagreement with a
reference on known data, at scale, reproducibly.

**What it does not prove:** production traffic behaviour. The corpus is not the production
population; agreement with a reference is not correctness.

**Rules:**
- Runs as a batch job against files on disk, never inside the API process.
- Uses the real `ModelRegistry` + `EmberPEModel` + `PEAnalyzer` path, or the recorded
  feature vectors, so the scoring path is not reimplemented.
- Outputs: counts, confusion against reference labels where they exist, score distribution
  by bucket, and a list of disagreements by index — not file contents.
- Must not write to `models/` or `experiments/`; must not modify the artifact or threshold.
- Must not be described as "production shadow traffic".

### Option C — Staging activation with synthetic and benign traffic

**Idea:** activate in a staging environment that mirrors production topology, drive it with
benign Win64 PEs and synthetic uploads, and exercise the full HTTP → worker → analyzer →
inference → persistence → reporting path.

**What it proves:** the operational procedure and the integration, including the read-only
mount and restart behaviour that the isolated tests cannot cover.

**What it does not prove:** malware behaviour, adversarial inputs, or load at production
scale.

---

## 3. What a request-level canary would require (not implemented)

Recorded so the cost is visible.

| Requirement | Change | Notes |
|---|---|---|
| Traffic decision input | A stable, non-identifying key per request (e.g. hash of analysis id) and a configured percentage | Must not use user identity or file hash as the sampling key |
| Two simultaneously active Win64 lanes | Registry/activation support for a canary lane, or a selector outside `is_active` | Directly conflicts with the current one-active-per-subtype rule; needs an explicit invariant redesign |
| Deterministic assignment | Same file/request always assigned the same lane within the window | Otherwise A/B comparison is noise |
| Result labelling | Served lane recorded on the result and in logs | Without it, an incident cannot be attributed |
| Shadow path | Second scorer invoked without affecting the returned verdict | Doubles inference cost; must be timeout-bounded and failure-isolated |
| Kill switch | Per-lane disable without restart | Today activation changes need a restart; a canary without a runtime kill switch is not operable |
| Metrics | Per-lane counters/histograms | Depends on the monitoring instrumentation gap |

Each row is a production behaviour change. None is in scope for this task, and none should be
introduced as part of an activation change window.

---

## 4. Cross-model isolation requirements

Whatever staging option is used, these invariants must hold. They are the reason the routing
design exists.

| Invariant | Check | Failure response |
|---|---|---|
| Win64 inputs never reach Win32/ELF/universal models | served model is `win64_candidate` for every Win64 PREDICT | page; abort canary |
| Win32 inputs never reach the Win64 model | Win32 uploads answer with `win32_candidate` | page; abort |
| DOTNET never reaches either PE model | `PESubtypeNotValidated`, zero model calls | page |
| UNKNOWN never reaches any PE model | `PESubtypeIndeterminate`, zero model calls | page |
| Non-PE formats never reach a PE model | `UNSUPPORTED_FORMAT` | page |
| Universal/ELF models unchanged | identical decisions to the pre-activation record | page |
| Primary deployment unaffected by canary | primary's decisions and activation state unchanged | abort; isolate deployments |

The isolated tests already assert these invariants in a temporary registry, including the
inactive production path and the active temporary path. The canary adds the deployment-level
version of the same checks.

---

## 5. Promotion and rollback gates

Promotion is **not** automatic, and passing a canary does not activate production by itself.

| Gate | Evidence required | Owner |
|---|---|---|
| G1 — Canary entry | activation A1–A23 for the canary; rollback rehearsal | Operations |
| G2 — Canary survival | full window with zero W64-01..09 conditions; all isolation invariants | Operations + ML |
| G3 — Offline shadow review | score distribution and disagreement analysis reviewed; no unexplained cluster | ML |
| G4 — Owner authorization | explicit, written, for the specific version and environment | Accountable owner |
| G5 — Production activation | activation runbook executed in a change window | On-call |
| G6 — Post-activation observation | first 14 days at heightened cadence | Operations |

If G2 or G3 fails, the canary is rolled back and the candidate returns to inactive. A failed
canary is a successful safety outcome, not a reason to widen the window.

**Windows and percentages are all provisional:**
- canary share `5%`, duration `48 h` — **`PROPOSED — OWNER APPROVAL REQUIRED`**;
- shadow corpus size and composition — **`NOT ESTABLISHED — OWNER APPROVAL REQUIRED`**;
- post-activation heightened observation `14 days` — **`PROPOSED — OWNER APPROVAL REQUIRED`**.

---

## 6. What this plan explicitly does not claim

- It does not claim a canary is implemented, configurable, or tested.
- It does not claim production shadow execution exists or is enabled.
- It does not claim the candidate has been exposed to malware, live traffic, or adversarial
  inputs.
- It does not claim any percentage or duration is validated. All are proposals.
- It does not authorise activation. Authorisation is a separate, written owner decision.
