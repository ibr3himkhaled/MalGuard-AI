# Win64 Candidate — Rollback Runbook (Operational)

**Document type:** operational procedure.
**Applies to:** a future deployment of `win64_candidate` v`0.3.0` that has been explicitly
activated by the accountable owner.
**Companion:** `WIN64_ACTIVATION_RUNBOOK.md`.

> **Current state.** The candidate is **inactive**; nothing has been rolled back or needs
> rolling back. This procedure exists so that a future activation has a defined exit.

**The rollback goal is not "make the JSON say false".** It is: *stop the candidate from
scoring, prove that it stopped, and leave the system in the pre-activation state without
destroying the evidence of what happened.*

---

## 1. Rollback triggers

Roll back on any of the activation runbook's stop conditions, and independently on:

| Trigger | Why it is a rollback, not a debate |
|---|---|
| A Win64 probability is non-finite or outside `[0,1]` | The serving contract is broken. |
| The label disagrees with the declared `0.468` threshold | The served decision is not the validated decision. |
| A non-Win64 input reaches `win64_candidate` | Cross-subtype isolation has failed. |
| Win32 / ELF / universal / DOTNET / UNKNOWN behaviour changes | The change was not isolated; the blast radius is unknown. |
| Artifact hash differs from `8d9e49f0…` | Corruption or unauthorised substitution. |
| `verify_binding` or `verify_bindings()` returns `false` | The served artifact is not the reviewed artifact. |
| `InvalidActivationMetadata`, schema mismatch, or integrity error in logs | Fail-closed paths are firing; the deployment is not in the state the operator believes. |
| Latency or error rate leaves the recorded envelope | The baseline is not the baseline. |
| The operator cannot explain an observed decision | Operability has failed even if metrics are green. |

**Authority.** The on-call operator rolls back first and reports afterwards. Rollback does
not require a second approval. Re-activation does.

---

## 2. Why rollback needs a restart

`InferenceService.pe_models()` builds a routing snapshot once per service instance and
caches it (`_pe_models`). The activation gate reads `is_active` **from that cached
capability record**, not from disk on every request. Therefore:

- `POST /api/v1/models/activate` / `POST /api/v1/models/activate-exact` write the sidecar
  and clear `ModelRegistry._cache`, but they do **not** clear `InferenceService._pe_models`
  by themselves.
- `POST /api/v1/models/refresh` now calls `InferenceService.refresh()` and clears the
  snapshot in the calling API process; a multi-process deployment still requires a refresh
  or restart of every API process.
- A sidecar flip from `true` back to `false`, without a process restart or an in-process
  refresh, leaves the running service still believing the candidate is active. It will keep
  scoring.

**A rollback that does not restart or refresh the API process has not happened.** The
restart is step 3, and step 4 exists to prove it.

---

## 3. Fast containment (first 60 seconds)

If the candidate is producing wrong or unsafe output, do not begin with file editing. Remove
the candidate from the reachable registry so no new request can select it, then fix state.

**Option F1 — stop the service (preferred for a single instance):**

```powershell
docker compose stop malguard
```

This halts all analysis, not only Win64. It is the bluntest and most reliable containment
and is appropriate when correctness is in doubt. Record the stop time.

**Option F2 — make the candidate unreachable (multi-instance deployments):**
Remove the experimental mount, or move the candidate's sidecar/artifact out of the
`experiments` directory that the instance can read, then restart that instance. Discovery
will no longer see the model; Win64 uploads will refuse with *no eligible model* rather than
score. Moving is a filesystem action on the host — do not delete, and record the new path.

Either option ends with **zero Win64 predictions**. Confirm from logs; do not infer from
the absence of errors.

---

## 4. Standard rollback procedure

Use when the service is running and the state, not the whole process, is wrong.

### Step 1 — Announce
State: rollback started, timestamp, trigger, who is executing. Do not speculate about cause
in the announcement; the record will carry the evidence.

### Step 2 — Restore the sidecar to the reviewed inactive state
Preferred: restore the backup taken in activation Step 1 and verify its hash equals
`66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f`.

```powershell
Copy-Item "C:\path\to\change-record\win64_candidate_v0.3.0.json.bak" `
  experiments\win64_candidate_v0.3.0.json -Force
python -c "import hashlib,pathlib;print(hashlib.sha256(pathlib.Path('experiments/win64_candidate_v0.3.0.json').read_bytes()).hexdigest())"
```

Restoring the byte-exact backup restores the whole pre-activation state, including the
`activation` documentation block. If no backup exists, flip **both** `is_active` fields to
`false` and set `activation.reason` to the rollback reference; do not attempt to reconstruct
the original reason text from memory.

**Do not use a broad analyzer-scoped deactivation as a substitute for restoring the file.**
The lifecycle API now fails closed on the ambiguous case, but the scopes are still not
interchangeable:

- `deactivate_all("win64")` only rewrites sidecars whose `target_analyzer` is `win64`.
  `win64_candidate_v0.1.0` and `v0.2.0` declare `target_analyzer: "pe"`, so if either was
  ever activated, a `win64`-scoped deactivation leaves it serving.
- `deactivate_all("pe")` against a registry whose PE models span Win32 and Win64 (or omit a
  subtype declaration) now raises `ModelDeactivationAmbiguousError` and changes nothing.
  That is a refusal, not a rollback.
- Use `deactivate_subtype("win64")` to cover modern `win64`-scoped and legacy `pe`-scoped
  models that *declare* Win64, or `deactivate_exact` for one named version. Both verify the
  persisted state before reporting success and leave Win32, ELF and universal sidecars
  untouched. They are admin-only API endpoints and are also callable on a registry.
- Against the **production** `models/` directory, never use a broad PE sweep: the active
  Win32 candidate is a PE model too.

If a manual deactivation is unavoidable, do it per file and re-read each sidecar. The
backup restore is preferred because it is exact and has one target. A sidecar operation is
atomic per file, but a multi-model rollback is not a database transaction: if a later file
fails, re-run the rollback from the backup and record exactly which files changed.

**Never restore the artifact.** The artifact must still be `8d9e49f0…`. A rollback restores
deployment state, not binaries. If the artifact hash is wrong, treat it as an incident:
contain first, then investigate; do not overwrite it with a copy from elsewhere without an
owner decision.

### Step 3 — Restart or refresh the service
Preferred for a deployment:

```powershell
docker compose up -d --no-deps malguard
```

For a single API process that you do not want to restart, call the admin refresh endpoint:

```powershell
Invoke-RestMethod -Method Post -Uri https://<host>/api/v1/models/refresh `
  -Headers @{ "X-CSRF-Token" = "<token>" } -WebSession $session
```

The response reports `"scope": "api_process"`. Repeat the call in every API process;
analysis/parse workers hold no model. Wait for `/api/v1/health/live` to return 200. Record
the restart/refresh timestamp. The refresh or restart is what makes the rollback effective
(Section 2).

### Step 4 — Verify the rollback actually took effect
Run every check. A rollback report is not "I edited the file"; it is the output of these
checks.

| # | Check | Pass criterion |
|---|---|---|
| R1 | Sidecar hash | equals `66585be0…a2630f` (or the documented rollback hash if no backup existed) |
| R2 | Top-level `is_active` | JSON boolean `false` |
| R3 | Artifact hash | still `8d9e49f0…5ddafa` — unchanged |
| R4 | Binding | `verify_binding` → `True` |
| R5 | Discovery | model still accepted; `sidecar["is_active"] is False` |
| R6 | Active lookup | `get_active_name("win64")` → `None` |
| R7 | Gate | Win64 upload raises `ExperimentalCandidateInactive`; no model load |
| R8 | Spy | `win64_candidate.predict` and `.predict_proba` counts are `0` |
| R9 | Static analysis | the same upload still produces static findings; ML is withheld, not the whole analysis |
| R10 | Win32 | still `win32_candidate` |
| R11 | ELF / universal | unchanged from pre-activation |
| R12 | DOTNET / UNKNOWN | still refused before any model |
| R13 | Logs | no new integrity, schema, or activation-metadata errors after the restart |
| R14 | All Win64 versions | `v0.1.0`, `v0.2.0`, `v0.3.0` all report `is_active: false`; the routing candidate list contains no active Win64 model |
| R15 | API result truthfulness | the deactivation response has `"ok": true`, `"verified": true`, `"active": false`; a 4xx/5xx means do **not** report rollback complete |
| R16 | Exact/subtype scope | `deactivate_subtype("win64")` changed only models that declare Win64; Win32, ELF and universal sidecar hashes are unchanged |
| R17 | Refresh scope | each API process reports `"refresh": "ok"` / `"refresh_scope": "api_process"`, or was restarted |
| R18 | Legacy ambiguity refusal | a broad `deactivate_all("pe")` over mixed subtypes returned 409 and changed nothing (expected refusal, not a rollback path) |

R7–R9 are the substantive checks. R1–R6 can all pass while a cached snapshot still serves
the model; only a post-restart refusal proves the rollback.

### Step 5 — Freeze and preserve evidence
- Keep the activated sidecar (and its hash), the rollback sidecar, the change record, the
  logs covering the window, and the benchmark/monitoring records.
- Do not delete the candidate, the artifact, or prior reports.
- Do not reformat or "clean up" the restored sidecar; byte equality with the reviewed state
  is the point.
- Open an incident record referencing the trigger and the exact stop condition.

### Step 6 — Report
Report: trigger, time to contain, time to effective rollback (restart), checks R1–R13,
number of Win64 predictions served during the activation window (from logs), and whether
any prediction was served after the trigger but before containment. That last number is the
one that matters and it must not be estimated.

---

## 5. Rollback simulation evidence

A simulation exists at `tests/integration/test_win64_rollback_simulation_isolated.py`. It
does not rehearse the container procedure. It proves the **state transitions** the procedure
depends on, using a temporary registry and byte-identical copies of the real candidate:

1. copied artifact hash equals the protected hash; binding verifies; model discovered;
   `is_active` false; `get_active_name("win64")` is `None`;
2. `ModelRegistry.activate()` on the temporary registry;
3. active lookup, binding and discovery all report the activated state; capability reads
   `is_active=True`, `is_experimental=True`;
4. `ModelRegistry.deactivate_all("win64")`;
5. active lookup returns `None`; the temporary sidecar is **equal to the original** inactive
   mapping; discovery reports `is_active` false; the artifact still loads with its binding;
6. production artifact and sidecar bytes are compared before and after and are unchanged.

Two additional cases check that activating an unknown version changes nothing, and that
deactivation is scoped to the target analyzer (an unrelated `universal` sidecar stays
active).

**What the simulation proves:** the registry's activation/deactivation state machine is
idempotent and restores the reviewed state; the real artifact remains bound; nothing writes
to production model directories.

**What it does not prove:** the container restart, the read-only mount behaviour, the cached
`InferenceService` snapshot invalidation, log contents, or operator execution under time
pressure. Those are the parts that fail in real rollbacks, and they are covered only by the
procedure above.

Every test writes exclusively under pytest's `tmp_path`. No test writes to
`D:\MalGuard\models` or `D:\MalGuard\experiments`, and no test weakens a production gate.

---

## 6. Failure modes and what to do

| Failure mode | Symptom | Action |
|---|---|---|
| Sidecar edited, service not restarted | R1–R6 pass, R7 fails: the model still scores | Restart. This is the most likely operator error. |
| Restored the artifact instead of the sidecar | Artifact hash changes | Stop; incident. Restore the reviewed artifact only with owner approval and re-verify A1–A4. |
| Rollback on the wrong instance | Another replica still scores | Enumerate replicas; roll back each; verify by uploading a Win64 PE to each endpoint. |
| Sidecar left with `is_active: "false"` (string) | Model disappears from routing with `InvalidActivationMetadata` instead of failing predict | Fail-closed, but fix the type. A string is invalid, not an inactive model. |
| Backup hash does not match | Restored file is not the reviewed file | Do not proceed; locate the correct backup or reconstruct with owner sign-off and record the deviation. |
| `experiments` mount missing after restart | Candidate vanishes from routing; Win64 refuses | This is safe but not the pre-activation state under the deployment as reviewed; document which state the instance is in. |
| Monitoring was never started | No window evidence | Roll back if correctness is in doubt; "we cannot tell" is a stop condition, not a reason to wait. |
| Legacy `win64_candidate` still serving after rollback | R14 fails; a `v0.1.0`/`v0.2.0` prediction appears | Those declare `target_analyzer: "pe"`, so a `win64`-scoped deactivation missed them. Deactivate per file or restore that file's backup. |
| A deactivation command hit the production models directory | Win32 stops being served | Restore the Win32 sidecar from its recorded hash; the protected hash list is the reference. |
| Activation helper returned `True` but nothing changed | v0.3.0 still inactive; no Win64 prediction | Wrong analyzer argument (`pe` instead of `win64`). Re-apply with `win64`, then re-read. |

---

## 7. Re-activation after a rollback

Re-activation is a **new** activation change, not a retry. It requires:

- a fresh authorization record covering the fix or the accepted residual risk;
- the full pre-activation checklist from the activation runbook, including A16 (rollback
  rehearsal) and A18 (monitoring acceptance);
- a new backup, because the previous backup now represents a state that was rolled back;
- a written explanation of what changed since the rollback.

Re-applying the previous change without these is how a rollback becomes a loop.
