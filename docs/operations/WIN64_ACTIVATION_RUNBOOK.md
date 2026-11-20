# Win64 Candidate — Activation Runbook (Operational)

**Document type:** operational procedure, prepared for a future owner decision.
**Applies to:** `win64_candidate` v`0.3.0` (artifact `experiments/win64_candidate_v0.3.0.joblib`).
**Audience:** the named owner, the on-call operator on duty, and the reviewer who signs
the change record.

> **Current state — read this first.**
> The candidate is **not activated** and this document does **not** activate it.
> As of the preparation of this runbook:
>
> | Field | Value |
> |---|---|
> | `is_active` | `false` |
> | `experimental` | `true` |
> | `experimental_candidate` | `true` |
> | Artifact SHA-256 | `8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa` |
> | Sidecar SHA-256 | `66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f` |
>
> These hashes are the identity of the thing being discussed. If either differs from
> the recorded value, **stop**: the candidate under discussion is not the candidate that
> was reviewed, and no procedure below applies.

---

## 1. The four decisions that are often confused

Activation is a deployment action. Whether it may happen is four separate decisions,
each with a different owner and a different kind of evidence. A runbook that collapses
them produces the failure mode this document exists to prevent: a technically valid
model going live because a test passed.

| Decision | Question | Owner | Status at time of writing |
|---|---|---|---|
| **Technical readiness** | Does the artifact load, bind to its schema, and score a real Win64 PE through the real routing path? | ML owner | Supported by isolated active-deployment-path tests (Section 4.2) and the recorded evaluation. Not a production claim. |
| **Operational readiness** | Is there a runbook, a rollback procedure, a monitoring contract, a benchmark and an acceptance checklist? | Operations owner | Prepared in this change set. **Owner acceptance of these documents has not been recorded.** |
| **Ownership authorization** | Has the accountable owner explicitly accepted the residual risk and authorised this specific version to serve Win64 traffic? | Accountable owner | **No authorization exists.** The sidecar's activation block records `eligible: false`, `is_active: false`, `auto_activate: false`. |
| **Deployment** | Has the change actually been made, in the target environment, in a change window, with the evidence recorded? | On-call operator | **Not done.** The candidate is inactive in production. |

**Rule:** passing Sections 4 and 5 proves technical readiness only. It cannot manufacture
Section 3. A green checklist with no signed authorization is a reason to stop, not a reason
to proceed.

---

## 2. What the candidate is, mechanically

Verified from the sidecar and the code, not from prose:

| Property | Value | Where it comes from |
|---|---|---|
| Name / version | `win64_candidate` / `0.3.0` | sidecar |
| Model type | `xgboost` (`EmberPEModel` wrapper) | sidecar, `malguard/ml/ember_pe_model.py` |
| `target_analyzer` | `win64` | sidecar |
| `supported_pe_subtypes` | `["win64"]` | sidecar |
| Feature contract | 2,568 ordered `ember_pe_*` names | `EMBER_PE_SCHEMA` (`362aac2dd40866ec`, version `3.0.0`) |
| Feature-set digest | `b3c53a162dfdaeb7` | sidecar `provenance.schema_id` |
| Decision threshold | `0.468`, validation argmax MCC | sidecar `threshold`; the loaded model exposes the same value |
| Extractor | `thrember` 0.1.0, pinned | environment, benchmark record |

The analyzer produces 2,964 features for a PE (static + universal + PE contract +
EMBER). The model consumes only its 2,568 contracted names; the extra keys are
tolerated by `check_feature_schema` and never reach the model.

**Routing is two decisions, not one.** `route_pe` selects by *measured capability* and
may name the candidate as the model that should answer a Win64 upload. `predict_pe`
then refuses unless the selected candidate is *explicitly active*
(`InferenceService._is_active_pe_model` → `is_active` read from the sidecar via
`_scan_pe_models`). Routing selecting a model is not permission to run it; that is the
whole point of the gate.

### 2.1 There are three Win64 candidates, not one

`experiments/` contains three sidecars that declare `supported_pe_subtypes: ["win64"]`.
They are not equivalent, and only one of them is the subject of this runbook.

| Version | Features | Contract | `target_analyzer` | Threshold | Provenance binding | Can it serve? |
|---|---:|---|---|---:|---|---|
| `0.1.0` | 373 | PE contract `4e90a866324b0758` | `pe` | unset → model default `0.5` | artifact `88a90dfe…` | **Yes.** An isolated probe activated it and it returned a prediction with schema `112d6d7bb041e796` (benign `notepad.exe` scored `0.959`). |
| `0.2.0` | 373 | not recorded | `pe` | `0.39` | **none** — no `provenance.artifact_sha256` | **No.** Activation succeeds, then loading raises `ModelIntegrityError`. |
| `0.3.0` | 2,568 | EMBER contract `362aac2dd40866ec` | `win64` | `0.468` | `8d9e49f0…` | **Yes** — this is the reviewed candidate. |

Consequences that are easy to get wrong:

1. **Passing the wrong analyzer string is a silent no-op.**
   `ModelRegistry.activate(name, version, target_analyzer)` only rewrites sidecars whose own
   `target_analyzer` equals that argument. `v0.3.0` declares `win64`, so
   `activate("win64_candidate", "0.3.0", "pe")` returns **`True` and changes nothing**.
   The API would answer `{"status": "activated"}`. The correct argument is `win64`.
   A `True` return is not evidence of activation; re-read the state.

2. **Activating an older version is possible and would change the contract.**
   An isolated probe showed `v0.1.0` serving with its 373-feature contract when activated.
   That is a different model, a different schema, a different operating point, and a
   different evaluation history, under the same name.

3. **`deactivate_all("win64")` does not cover the legacy candidates.**
   `v0.1.0` and `v0.2.0` declare `target_analyzer: "pe"`, so a rollback scoped to `win64`
   leaves them untouched if either was ever activated. Conversely, running
   `deactivate_all("pe")` against the **production** `models/` directory would deactivate the
   active Win32 candidate. The backup-restore path in the rollback runbook is preferred for
   this reason, and any analyzer-scoped deactivation must be run against the experiments
   registry with the scope stated explicitly.

The selection order is activation-first, so an **activated** `v0.3.0` outranks inactive
older versions. That makes the intended state reachable; it does not make the wrong
activation harmless. The change record must name the version, not "the Win64 model".

---

## 3. Deployment topology — what the current environment can and cannot do

This section records the reachability mechanism after the lifecycle remediation. It
distinguishes what the code now supports from what this workspace can actually verify.

1. **The candidate lives in `experiments/`, and discovery now looks there explicitly.**
   `resolve_experimental_root()` uses `MALGUARD_EXPERIMENTAL_MODEL_DIR` when set and
   otherwise falls back to `<model_dir>/../experiments`. The deployment compose sets
   `MALGUARD_EXPERIMENTAL_MODEL_DIR: /srv/experiments` and mounts
   `${MALGUARD_EXPERIMENTAL_HOST_DIR:-./experiments}:/srv/experiments:ro`. Discovery is
   read-only and constructs the experimental registry with `create=False`, so a missing
   mount is a precise "no candidate" result rather than an empty directory invented on the
   container's writable layer.

2. **Both model directories are mounted read-only in the container.**
   `docker-compose.yml` mounts `${MALGUARD_MODEL_HOST_DIR:-./models}:/srv/models:ro` and
   the experiments mount above. The read-only invariant is deliberate: the service must not
   rewrite the artifact it is scored against. The new lifecycle API writes sidecars, so on
   the default compose it will fail at the mount boundary. It does not bypass a read-only
   mount, and this runbook does not weaken that mount. Runtime activation requires a
   reviewed writable mount; host-side activation remains the deployment path for the
   default compose.

3. **Exact candidate inspection is available before any change.**
   `GET /api/v1/models/candidates/{name}/{version}` is admin-only. It resolves the
   configured experimental root, hashes the artifact and sidecar, verifies the binding and
   reports `identity_matches` / `mismatches` for the requested identity (name, version,
   analyzer, artifact digest, feature count, feature-set digest, contract schema id and
   declared subtypes). It never copies, stages or activates anything.

4. **Activation is exact and cannot silently pick another version.**
   `POST /api/v1/models/activate-exact` (admin) requires a full identity and uses the
   production registry, not the experimental root. Activating a candidate that lives only
   in `experiments/` therefore requires a separate reviewed staging/copy step into the
   writable production directory first. The legacy `POST /api/v1/models/activate` now
   returns a 4xx on an identity mismatch instead of a false success.

5. **Staging is separate from activation, and is registry-level only.**
   `ModelRegistry.stage_exact()` copies one verified candidate into an isolated destination,
   forces the staged sidecar to `is_active=false`, preserves the experimental flags and
   refuses the production directory. There is deliberately no production staging endpoint:
   copying a candidate into `models/` remains a reviewed deployment action, not an API
   toggle.

6. **The routing snapshot can be refreshed in-process.**
   `InferenceService.refresh()` clears `_pe_models` and the registry loaded-record cache;
   `POST /api/v1/models/refresh` (admin) invokes it and reports
   `"scope": "api_process"`. A restart is still the simplest way to cover every process.
   Analysis/parse workers hold no model, but a deployment with more than one API process
   must refresh or restart each API process; one request does not fan out.

7. **Broad deactivation is now ambiguity-safe.**
   `deactivate_all("pe")` refuses when PE-scoped models span more than one declared subtype
   or omit a declaration. Use `deactivate_subtype("win64")` (covers modern `win64`-scoped
   and legacy `pe`-scoped models that declare Win64) or `deactivate_exact`. The older
   `deactivate_all("win64")` remains analyzer-scoped and does **not** reach legacy
   `pe`-targeted `v0.1.0` / `v0.2.0`.

**Operational conclusion:** discovery of the reviewed candidate is now a supported,
read-only operation, but activation in the default compose remains a *reviewed release
artifact change plus a restart/refresh*, not an unrestricted runtime API toggle. Container
runtime reachability itself is **NOT VERIFIED** in this workspace; see the remediation
report.

---

## 4. Pre-activation checks

All checks are read-only. Run them in the target environment, in this order, and attach
the raw output to the change record. A single failure stops the procedure.

Commands assume the repository root. In a container, run the Python checks with the
application image and the real `MALGUARD_MODEL_DIR` / `MALGUARD_MODEL_HOST_DIR`.

### 4.1 Identity and binding

| # | Check | Command | Pass criterion |
|---|---|---|---|
| A1 | Artifact hash | `python -c "import hashlib,pathlib;print(hashlib.sha256(pathlib.Path('experiments/win64_candidate_v0.3.0.joblib').read_bytes()).hexdigest())"` | equals `8d9e49f0…5ddafa` |
| A2 | Sidecar hash | `python -c "import hashlib,pathlib;print(hashlib.sha256(pathlib.Path('experiments/win64_candidate_v0.3.0.json').read_bytes()).hexdigest())"` | equals `66585be0…a2630f` |
| A3 | Artifact ↔ sidecar binding | `python -c "from pathlib import Path;from malguard.ml.provenance import verify_binding;print(verify_binding(Path('experiments/win64_candidate_v0.3.0.json'),Path('experiments/win64_candidate_v0.3.0.joblib')))"` | `(True, ...)` |
| A4 | Registry-wide bindings | `python -c "from pathlib import Path;from malguard.ml.registry.model_registry import ModelRegistry;r=ModelRegistry(Path('experiments'),production=False);print(r.verify_bindings())"` | every value `True` |

A1/A2 are the protected identity. A3/A4 prove the artifact on disk is the artifact the
sidecar declares — a sidecar can be internally consistent and still describe a different
file.

### 4.2 Contract and capability

| # | Check | Pass criterion |
|---|---|---|
| A5 | `len(sidecar["feature_names"]) == 2568` and every name appears in `EMBER_PE_SCHEMA.feature_names` in the same order | exact set and order |
| A6 | `provenance.schema_id == "b3c53a162dfdaeb7"`, contract id `362aac2dd40866ec`, `n_features == 2568` | exact |
| A7 | Loaded model threshold equals sidecar threshold `0.468` | exact equality |
| A8 | `target_analyzer == "win64"`, `supported_pe_subtypes == ["win64"]` | exact |
| A9 | Discovery over the experimental directory matches the recorded baseline | the same accepted and rejected sets as the baseline; `win64_candidate v0.3.0` is in the accepted set and does **not** appear in `rejected` |
| A10 | Discovery reports `sidecar["is_active"] is False` **before** the change for **every** `win64_candidate` version | all false |

A9 is not redundant with A3: discovery applies shape, contract and capability rules that
a binding check does not. Note that `experiments/` is **not** a single-model directory: at
the baseline it held three accepted Win64 candidates (`v0.1.0`, `v0.2.0`, `v0.3.0`, the
first two on a 373-feature PE contract), three Win32 candidates, a DOTNET candidate, two ELF
candidates, and ten rejected sidecars (shape, missing artifact, or invalid capability
declaration). "One model" is the wrong expectation for that directory; "the same set as
baseline, with the intended version accepted" is the right one.

### 4.3 Behaviour before the change (negative controls)

| # | Check | Pass criterion |
|---|---|---|
| A11 | Production `InferenceService().predict_pe(real Win64 features)` raises `ExperimentalCandidateInactive` | raised, and no model load |
| A12 | A spy on `win64_candidate.predict` / `predict_proba` records **zero** calls during A11 | `0` and `0` |
| A13 | Win32 input still routes to `win32_candidate` | model name equals `win32_candidate` |
| A14 | DOTNET and UNKNOWN subtypes still refuse before any model | `PESubtypeNotValidated` / `PESubtypeIndeterminate`, zero model calls |
| A15 | Isolated active-deployment-path test passes in a temporary registry | `pytest tests/integration/test_win64_active_prediction_isolated.py` exits 0 |

A12 requires the spy to be proven first (`prove_it_detects_a_real_call`). A zero from an
instrument that has never counted a real call is not evidence.

### 4.4 Operational prerequisites

| # | Check | Pass criterion |
|---|---|---|
| A16 | Rollback simulation passed in a temporary registry | `pytest tests/integration/test_win64_rollback_simulation_isolated.py` exits 0 |
| A17 | The target deployment exposes `model_dir.parent/experiments` and the process can **read** it | directory exists and is readable inside the target process |
| A18 | Monitoring and drift plan accepted by the owner, including which signals are actually available | recorded approval reference, not "document exists" |
| A19 | Benchmark re-run in the target environment recorded (median/P95 per stage) and accepted against the provisional envelope | record attached; deviations explained |
| A20 | Change window, on-call engineer, and rollback owner named; sidecar backup taken and hashed | record present; backup hash recorded |
| A21 | No `win64_candidate` version anywhere in the reachable registries declares `is_active: true` | all false before the change |
| A22 | Legacy Win64 candidates are identified and confirmed inactive | `v0.1.0` and `v0.2.0` present, `is_active: false`, **not** the version being activated |
| A23 | After activation, routing ranks the intended version first | candidate ordering names the activated version ahead of every other Win64 candidate |

A21/A22 are collision checks. `experiments/` contains **three** `win64_candidate` versions,
and `v0.1.0`/`v0.2.0` declare `supported_pe_subtypes: ["win64"]` on a **373-feature** PE
contract with different thresholds (`v0.2.0`: `0.39`; `v0.1.0`: unset). They are genuine
routing candidates. Activating the wrong one would deploy a different feature contract and a
different operating point under the same model name.

The selection order makes this recoverable but not automatic: activation is the first
clause of `compare_candidates`, so an **activated** v0.3.0 outranks inactive older versions.
If an older version were activated instead, it would win. That is why A22 exists and why the
change record must name the version, not just "the Win64 model".

A23 was checked in a temporary registry containing all three versions: with `v0.3.0` active
and the other two inactive, `predict_pe` served `win64_candidate` `0.3.0` with schema
`b3c53a162dfdaeb7`. With `v0.1.0` active, the same call served `v0.1.0`. The routing order is
not a safety net.

---

## 5. Activation procedure (future use only)

**Do not execute this section without a signed authorization record from Section 3.**
The steps are ordered; do not reorder them, and do not combine the restart with another
change.

### Step 0 — Announce and freeze
- Open the change record; paste the A1–A23 outputs.
- Announce the window to the on-call channel; state the expected duration and the abort
  criteria from Section 7.
- Confirm no model-directory change is in flight.

### Step 1 — Back up the sidecar
Copy the sidecar to a location outside the model directory and record its hash:

```powershell
Copy-Item experiments\win64_candidate_v0.3.0.json `
  "C:\path\to\change-record\win64_candidate_v0.3.0.json.bak"
python -c "import hashlib,pathlib;print(hashlib.sha256(pathlib.Path(r'C:\path\to\change-record\win64_candidate_v0.3.0.json.bak').read_bytes()).hexdigest())"
```

The backup hash must equal A2. If it does not, the copy is not a faithful rollback source;
stop.

### Step 2 — Flip exactly one effective field, on exactly one file

The sidecar contains **two** fields named `is_active`, and only one of them is a control:

- **top-level `"is_active"`** — this is the one the gate reads. `parse_is_active()`
  validates it as a JSON boolean, `_scan_pe_models` copies it into the routing
  capability, and `_is_active_pe_model` consults that copy. Missing means `false`.
- **`"activation": {"is_active": ...}`** — documentation of the same decision. Nothing in
  the routing or activation gate reads it. Changing it alone has **no effect**; leaving it
  stale misleads the next reviewer.

Required edit:

```json
{
  "is_active": true,
  "experimental": true,
  "experimental_candidate": true,
  "activation": {
    "eligible": true,
    "is_active": true,
    "auto_activate": false,
    "reason": "<authorization reference — see below>"
  }
}
```

Rules:

- **If a script performs the change instead of a manual edit**, prefer the exact API:

  ```python
  from malguard.ml.registry.model_registry import ModelIdentity, ModelRegistry

  registry = ModelRegistry(experiments, production=False)
  result = registry.activate_exact(ModelIdentity(
      name="win64_candidate",
      version="0.3.0",
      target_analyzer="win64",                 # must be win64; pe is a mismatch
      artifact_sha256="8d9e49f0…5ddafa",       # the approved digest
      schema_id="b3c53a162dfdaeb7",
      contract_schema_id="362aac2dd40866ec",
      feature_count=2568,
      supported_pe_subtypes=("win64",),
  ))
  assert result.ok and result.active is True
  ```

  `activate_exact` raises a typed error on an identity, binding or persistence
  mismatch, and verifies the written sidecar before returning. The legacy
  `activate("win64_candidate", "0.3.0", "win64")` remains available and returns
  `True` only after the same verification; `activate(..., "pe")` now returns
  `False` and writes nothing. Do not trust a Boolean from an older client that
  suppresses the error — read the sidecar back.
- The lifecycle API changes **only** the top-level `is_active` field. It preserves
  `experimental`, `experimental_candidate`, `activation`, provenance and every other
  field byte-for-byte in value (the file is re-serialised). If the change record
  requires the nested `activation` documentation block to reflect this activation,
  update it in the same reviewed edit and record that the API did not do it.
- **The change applies to `experiments/win64_candidate_v0.3.0.json` only.** Do not touch
  `win64_candidate_v0.1.0.json` or `v0.2.0.json`.

- `experimental` and `experimental_candidate` stay `true`. The candidate remains
  experimental; activation is a deployment decision, not a promotion.
- `activation.auto_activate` stays `false`. Activation is this change window, never a
  standing instruction to re-activate on the next boot.
- `activation.eligible` may be set to `true` **only** if the authorization record
  establishes eligibility. If the owner authorised activation without ruling on
  eligibility, leave it `false` and say so — do not upgrade an evidence claim to make the
  JSON look consistent.
- Replace the `activation.reason` boilerplate with the authorization reference (who
  approved, when, which change record). Do not leave the "this run did not activate it"
  sentence in place after activating it.
- Do not touch `threshold`, `threshold_source`, `feature_names`, `schema_id`,
  `contract_schema_id`, `provenance`, `supported_pe_subtypes`, or any other field. Do not
  reformat the file.

> If the sidecar is deployed read-only, edit the host copy that the read-only mount
> exposes, then restart the service so the new content is visible. Editing the file
> inside a running container's read-only bind mount is not possible by design.

### Step 3 — Verify the written file before restarting
- Recompute the sidecar hash. It **will** differ from A2 — that is expected, because the
  file changed. Record the new hash as `activated_sidecar_sha256`.
- Re-check A3, A5–A8, A9. Binding must still be `True`; the feature contract and threshold
  must be unchanged. A changed artifact hash is an abort, not a difference to explain.
- Confirm the **top-level** `is_active` is the JSON boolean `true`, not the string `"true"`,
  **for `v0.3.0` only**, and that `v0.1.0` and `v0.2.0` are still `false`. The parser accepts
  only real booleans; a string fails closed with `InvalidActivationMetadata`, which in the
  routing path is a hard rejection, not a silent skip.

### Step 4 — Restart or refresh the service, one instance at a time
`InferenceService` caches its routing snapshot, so making the change visible to routing is
part of the change, not a formality. Choose one:

- **Restart (preferred, covers every process):**

  ```powershell
  docker compose up -d --no-deps malguard
  ```

- **In-process refresh (single API process only):**

  ```powershell
  Invoke-RestMethod -Method Post -Uri https://<host>/api/v1/models/refresh `
    -Headers @{ "X-CSRF-Token" = "<token>" } -WebSession $session
  ```

  The response reports `"scope": "api_process"`. A refresh request reaches exactly one API
  process; a deployment with several API workers must refresh each one, or restart them
  all. Analysis/parse workers hold no model and need no refresh.

Confirm `/api/v1/health/live` returns 200 and record the restart/refresh timestamp and,
for a refresh, which process answered. Do not combine the refresh with another change.

### Step 5 — Post-activation verification
Run all of Section 6. If any check fails, go directly to the rollback runbook; do not
attempt to fix forward inside the change window.

### Step 6 — Close the record
Record: activated sidecar hash, restart/refresh timestamp and process scope, Section 6
outputs, the first observed Win64 prediction (model name, version, decision, probability,
schema id), and the monitoring start time. The record is not closed until a Win64 upload
has been scored end-to-end through the HTTP path and the response names
`win64_candidate` v`0.3.0` — not merely reports that a model is active. If the deployment
refreshed rather than restarted, the first scored upload is the evidence that the process
which served it saw the change; repeat the check per API process.

---

## 6. Post-activation verification

| # | Check | Pass criterion |
|---|---|---|
| V1 | Service health | `/api/v1/health/live` 200; detailed `/api/v1/health` model check reports no error |
| V2 | Registry sees the active model | `GET /api/v1/models/win64` → `active == "win64_candidate"` |
| V3 | Provenance and bindings | `GET /api/v1/models/provenance/verify` → `bindings["win64_candidate_v0.3.0.json"] == true` |
| V4 | End-to-end Win64 upload | benign Win64 PE upload → response names `win64_candidate` `0.3.0`, finite probability in `[0,1]`, `schema_id == 362aac2dd40866ec` |
| V5 | Decision consistency | returned label equals `probability >= 0.468` |
| V6 | Win32 unaffected | Win32 upload → `win32_candidate`, not the Win64 model |
| V7 | ELF/universal unaffected | ELF upload → configured ELF model; universal model unchanged |
| V8 | DOTNET/UNKNOWN unaffected | still refused before any model |
| V9 | No cross-model invocation | spy or log evidence shows no Win64 call for non-Win64 inputs |
| V10 | Refusal/withholding still honest | no fabricated verdict for unsupported inputs; static findings retained |
| V11 | Artifact unchanged | artifact hash still `8d9e49f0…`; only the sidecar hash changed |

V4's first observation is also the monitoring baseline event. Capture the probability and
the routing decision reason string from the log, without capturing the sample bytes.

---

## 7. Stop conditions (mandatory abort)

Abort the change and roll back if **any** of the following is true. "Investigate first" is
not an option inside the window; the default is rollback, then investigate.

**Before the change**
1. Artifact hash ≠ `8d9e49f0…` or sidecar hash ≠ `66585be0…` at A1/A2.
2. `verify_binding` false, or any `verify_bindings()` value false.
3. Discovery accepts zero models, or rejects the candidate for any reason.
4. Feature names, order, schema id, contract id or feature count differ from Section 2.
5. Loaded threshold ≠ `0.468`.
6. Any pre-change negative control (A11–A14) fails.
7. Isolated active-prediction or rollback-simulation test fails.
8. The target deployment cannot read `model_dir.parent/experiments`, or the operator
   cannot show the process seeing the candidate in the routing candidate list.
9. Another `win64`-declaring sidecar is already active, **or an older `win64_candidate`
   version (`v0.1.0`, `v0.2.0`) is the one selected for activation instead of `v0.3.0`.**
10. No signed authorization, no named rollback owner, or no sidecar backup.

**During or after the change**
11. Service fails to become healthy within the change window.
12. A Win64 upload returns a model other than `win64_candidate`, or a non-Win64 upload
   reaches `win64_candidate`.
13. Probability is non-finite, outside `[0,1]`, or the label disagrees with the `0.468`
   threshold.
14. Any schema mismatch, `InvalidActivationMetadata`, or integrity error appears in logs.
15. Win32, ELF, universal, DOTNET or UNKNOWN behaviour changes in any way.
16. Error rate, refusal rate or latency leaves the envelope recorded in
   `WIN64_PERFORMANCE_BASELINE.md` and the monitoring plan's provisional thresholds.
17. The artifact hash changes at any point (this is corruption or an unauthorised swap).
18. The operator cannot explain an observed decision from the record.
19. The activation helper returned `True` but a re-read shows `v0.3.0` still inactive, or an
    older `win64_candidate` became active. This is the silent-no-op / wrong-version case from
    Section 2.1; treat it as a failed change, not a successful one with a display lag.

Stop conditions 1–5 and 11–17 are objective. Condition 18 is deliberately subjective: if
the operator cannot narrate why the system did what it did, the deployment is not
operable, regardless of what the dashboards say.

---

## 8. What activation does not authorize

- It does not promote the candidate out of `experiments/`.
- It does not change `experimental` or `experimental_candidate`, which stay `true`.
- It does not enable `auto_activate`; a restart must not silently re-activate after a
  rollback.
- It does not authorise a threshold change, retraining, or a different artifact.
- It does not extend coverage to DOTNET, UNKNOWN, or malformed PE. Those refusals are
  unchanged.
- It does not make the recorded metrics production measurements. They remain
  training-time evaluations on the recorded split.
- It does not approve request-level canary or production shadow execution. Neither is
  supported by the current request path; see `WIN64_CANARY_AND_SHADOW_PLAN.md`.

---

## 9. Related documents

- `WIN64_ROLLBACK_RUNBOOK.md` — the procedure this one depends on.
- `WIN64_MONITORING_AND_DRIFT_PLAN.md` — signals, alert thresholds, privacy limits.
- `WIN64_CANARY_AND_SHADOW_PLAN.md` — what can and cannot be staged today.
- `WIN64_PERFORMANCE_BASELINE.md` — measured stage costs and provisional envelope.
- `WIN64_OPERATIONAL_ACCEPTANCE_CHECKLIST.md` — the evidence table behind every claim
  above.
- `docs/reports/WIN64_OPERATIONAL_READINESS_IMPLEMENTATION.md` — classification of every
  claim in this change set.
- `docs/reports/WIN64_PRODUCTION_ACTIVATION_READINESS_REVIEW.md` and
  `docs/reports/WIN64_READINESS_FINDINGS_RECONCILIATION.md` — prior reviews; unchanged.
