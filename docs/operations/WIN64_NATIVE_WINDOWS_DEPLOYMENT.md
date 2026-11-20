# Win64 — Native Windows Deployment Procedure

**Scope:** how to run MalGuard with the Win64 candidate *discoverable* on a native Windows
host, and how to prove the deployment behaves correctly. This document does **not** authorize
activation of the Win64 candidate, and it does not describe a container deployment.

**Validation target:** native Windows execution (Windows 11 Pro 10.0.22631, build 22631,
64-bit, CPython 3.12.0, repository virtual environment `.venv`).

> Docker was not installed, invoked, or tested. Native Windows execution was the selected
> validation target. Container-runtime reachability is classified
> `NOT TESTED — DOCKER EXCLUDED BY USER REQUIREMENT`.

**Baseline:** branch `main`, HEAD `df384b33bd5f9a435d470c6fb6cab9f9598905ac`.

---

## 1. What "discoverable" means here

The Win64 v0.3.0 candidate lives in the **experimental** tree and is **not** part of the
production routing path. Discovery means:

* the application resolves the experimental root;
* it finds exactly `win64_candidate` v`0.3.0` there;
* it verifies the artifact digest, the sidecar digest, the feature-set digest, the contract
  schema id, the feature count and the declared subtype;
* it reports the candidate as **inactive**, `experimental: true`, `experimental_candidate: true`.

Discovery never activates anything and never writes to the experimental tree.

---

## 2. Required environment variables

All settings use the `MALGUARD_` prefix and are read from the process environment first,
then from `.env` (`config/settings.py`, `SettingsConfigDict(env_prefix="MALGUARD_",
env_file=".env")`).

| Variable | Native Windows value | Meaning |
|---|---|---|
| `MALGUARD_MODEL_DIR` | `D:\MalGuard\models` (repo default `./models`) | Production model root. The deployment root is its **parent**. |
| `MALGUARD_EXPERIMENTAL_MODEL_DIR` | `D:\MalGuard\experiments` (repo default: empty → `<model_dir>/../experiments`) | Experimental candidate root. Must resolve **inside** the deployment root. |
| `MALGUARD_DATA_DIR` | a temporary directory for validation runs | Moves the database, user store, session store and token store. |
| `MALGUARD_UPLOAD_DIR` / `MALGUARD_REPORT_DIR` / `MALGUARD_DATASET_DIR` / `MALGUARD_QUARANTINE_DIR` | temporary directories for validation runs | Keeps a disposable run out of the repository tree. |
| `MALGUARD_SECRET_KEY` | ≥32 random characters (`python -m malguard.security.generate_secret`) | Session/CSRF binding. Without it a random per-process key is generated and sessions die on restart. |
| `MALGUARD_HOST` / `MALGUARD_PORT` | `127.0.0.1` / `8765` (validation) | Bind address. |
| `MALGUARD_ENV` | `development` for validation | `production` refuses to start without a real secret. |
| `MALGUARD_DEBUG` | `false` | `run.py` enables the Uvicorn reloader when debug is on; the reloader forks a second process and would blur the "one process" refresh semantics. |

Do **not** edit the user's `.env`, global Windows environment variables, or user-level Python
configuration to run a validation. Set the variables on the process you launch, as in
Section 5.

---

## 3. Native model directory layout

```
D:\MalGuard\                      <- deployment root (parent of MALGUARD_MODEL_DIR)
├── models\                       <- production models (read by the inference service)
│   ├── win32_candidate_v0.3.0.{joblib,json}     is_active: true
│   ├── ember_elf_candidate_v0.2.0.{joblib,json} is_active: true
│   └── xgboost_v1.0.{joblib,json}               is_active: true
└── experiments\                  <- experimental candidates (discovery + validation only)
    ├── win64_candidate_v0.3.0.{joblib,json}     is_active: false  <-- the reviewed candidate
    ├── win64_candidate_v0.1.0.{joblib,json}     is_active: false  (legacy, `pe` analyzer)
    └── win64_candidate_v0.2.0.{joblib,json}     is_active: false  (legacy, `pe` analyzer)
```

Rules that follow from this layout:

* the experimental root is a **sibling** of the production root, never a subdirectory of it;
* the application never promotes an experimental candidate into `models/` on its own — staging
  is an explicit registry operation with a separate destination;
* the reviewed Win64 candidate is *not* tracked by Git in this repository state (it appears as
  untracked work); preserve it exactly as it is.

---

## 4. Windows path rules for the experimental root

`resolve_experimental_root()` in `malguard/ml/registry/model_registry.py` enforces the
following. All of these were exercised on the native Windows host.

| Rule | Behaviour |
|---|---|
| Explicit configuration wins | `MALGUARD_EXPERIMENTAL_MODEL_DIR` is used when set and non-empty. |
| Fallback | Empty configuration → `<deployment_root>\experiments`. |
| Relative paths | Resolved against the **process working directory** (not the model directory), then contained. |
| Absolute paths | Accepted when they resolve inside the deployment root. |
| Spaces and Unicode | Preserved verbatim — `D:\MalGuard\my experiments\эксперименты` is valid. |
| Missing directory | Returned as a resolved path and **not created**; discovery then reports "no candidate". |
| `..` traversal | Rejected with `ValueError` when the resolved target escapes the deployment root. |
| Absolute path outside the root | Rejected with `ValueError`. |
| Symlink escape | Rejected — the check runs on the resolved target, not the spelling. |
| Junction escape | Rejected — a directory junction pointing outside the deployment root is refused (verified with `mklink /J`). |

**Deployment root** = the resolved parent of `MALGUARD_MODEL_DIR`. The experimental root must
be the deployment root itself or a descendant of it.

Two consequences worth stating plainly:

* the native default (`models\` and `experiments\` side by side) is inside the deployment root
  and is accepted;
* pointing `MALGUARD_EXPERIMENTAL_MODEL_DIR` at a drive that is *not* under the model
  directory's parent is refused. That is deliberate: it prevents a stray environment
  variable from turning the service into a scanner of arbitrary filesystem locations.

---

## 5. Native startup procedure

Two entry points exist. Both are plain native Python; neither needs a container.

### 5.1 Development entry point (used for this validation)

```powershell
cd D:\MalGuard

$env:MALGUARD_ENV           = "development"
$env:MALGUARD_DEBUG         = "false"
$env:MALGUARD_HOST          = "127.0.0.1"
$env:MALGUARD_PORT          = "8765"
$env:MALGUARD_SECRET_KEY    = "native-windows-validation-secret-key-0123456789"
$env:MALGUARD_MODEL_DIR     = "D:\MalGuard\models"
$env:MALGUARD_EXPERIMENTAL_MODEL_DIR = "D:\MalGuard\experiments"
$env:MALGUARD_DATA_DIR      = "C:\Users\Ibrahim\AppData\Local\Temp\opencode\win64audit\native_run3\data"
$env:MALGUARD_UPLOAD_DIR    = "C:\Users\Ibrahim\AppData\Local\Temp\opencode\win64audit\native_run3\uploads"
$env:MALGUARD_REPORT_DIR    = "C:\Users\Ibrahim\AppData\Local\Temp\opencode\win64audit\native_run3\reports"
$env:MALGUARD_DATASET_DIR   = "C:\Users\Ibrahim\AppData\Local\Temp\opencode\win64audit\native_run3\datasets"
$env:MALGUARD_QUARANTINE_DIR= "C:\Users\Ibrahim\AppData\Local\Temp\opencode\win64audit\native_run3\quarantine"

.\.venv\Scripts\python.exe run.py
```

`run.py` re-executes itself inside `.venv` when needed and then calls
`uvicorn.run("malguard.api.server:app", ...)`.

### 5.2 Production-shaped entry point

`python -m malguard.api.server_entry` forces `MALGUARD_MIGRATE_ON_STARTUP` off, prints the
resolved database target before serving, and runs a single Uvicorn worker. It is the
repository's intended long-running entry point and works identically on Windows; it is
written for a container image but is plain Python and has no container-only dependency.

### 5.3 Administrator account

Model-management endpoints are administrator-only. Create the account with the repository's
own CLI (the password is read from stdin, never from the command line):

```powershell
"my-password" | .\.venv\Scripts\python.exe -m malguard.security.create_admin --username native_admin --role admin
```

With `MALGUARD_DATA_DIR` pointing at a temporary directory, the user store is the temporary
one, so the production user store is untouched.

### 5.4 Working directory

Both entry points are run **from the repository root**. The relative default
`MALGUARD_MODEL_DIR=./models` is resolved against the process working directory, and a
relative `MALGUARD_EXPERIMENTAL_MODEL_DIR` is resolved the same way. Running from another
directory silently changes which model tree is served.

---

## 6. Discovery and candidate inspection

### 6.1 Read-only inspection over HTTP (admin session required)

```powershell
# 1. CSRF bootstrap
$csrf = (Invoke-RestMethod http://127.0.0.1:8765/api/v1/auth/csrf).csrf_token

# 2. login
Invoke-RestMethod -Method Post http://127.0.0.1:8765/api/v1/auth/login `
  -Headers @{ "X-CSRF-Token" = $csrf } `
  -Body (@{ username = "native_admin"; password = "..." } | ConvertTo-Json) `
  -SessionVariable session

# 3. exact candidate inspection
Invoke-RestMethod "http://127.0.0.1:8765/api/v1/models/candidates/win64_candidate/0.3.0?target_analyzer=win64&artifact_sha256=8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa&schema_id=b3c53a162dfdaeb7&contract_schema_id=362aac2dd40866ec&feature_count=2568" `
  -WebSession $session
```

Observed native response (2026-11-02, `D:\MalGuard\experiments`):

```json
{
  "identity": {
    "name": "win64_candidate",
    "version": "0.3.0",
    "target_analyzer": "win64",
    "artifact_sha256": "8d9e49f03a5e3c8c457b92f8d4455c186a75271a06d6e6f2db5be892615ddafa",
    "sidecar_sha256": "66585be05a73548bd6d32d064d0b38d2feb3f1699e8e29ec2a637a2df6a2630f",
    "schema_id": "b3c53a162dfdaeb7",
    "contract_schema_id": "362aac2dd40866ec",
    "feature_count": 2568,
    "supported_pe_subtypes": ["win64"]
  },
  "identity_matches": true,
  "is_active": false,
  "experimental": true,
  "experimental_candidate": true,
  "registry_kind": "experimental",
  "registry_root": "D:\\MalGuard\\experiments"
}
```

An unknown version returns **404**; the service does not substitute the reviewed candidate
for a version that does not exist.

### 6.2 What inspection never does

* it never writes to the experimental tree;
* it never activates anything;
* it never stages anything into `models\`.

---

## 7. Lifecycle operations (temporary registries only)

| Endpoint | Purpose | Auth |
|---|---|---|
| `GET /api/v1/models/candidates/{name}/{version}` | Read-only exact inspection | admin |
| `POST /api/v1/models/activate-exact` | Activate one exact identity | admin |
| `POST /api/v1/models/deactivate-exact` | Deactivate one exact identity | admin |
| `POST /api/v1/models/deactivate-subtype` | Roll back the `win64` subtype | admin |
| `POST /api/v1/models/refresh` | Re-read lifecycle state **in this process** | admin |

Every one of these is denied by default: unauthenticated requests get `401`, an authenticated
non-admin gets `403`, and the request is refused *before* any registry call. Verified natively
over HTTP (`401` for activate / inspect / refresh without a session) and in-process
(`403` for an analyst session).

**Never point these endpoints at the repository's real `models\` tree.** The lifecycle
mutations are exact-identity operations: a wrong analyzer, a wrong version, a wrong artifact
digest, a wrong feature-set digest or a wrong feature count is refused with `409` and changes
nothing. A rollback for Win64 is `POST /api/v1/models/deactivate-subtype {"subtype": "win64"}`,
which deactivates every model that *declares* the Win64 subtype (modern and legacy `pe`-scoped
candidates alike) and leaves Win32, ELF and universal models byte-identical.

There is no broad `deactivate-all` HTTP route, so an ambiguous `pe`-scope deactivation cannot
be produced over HTTP. The registry-level `deactivate_all("pe")` still fails closed with
`ModelDeactivationAmbiguousError` and writes nothing.

---

## 8. Refresh and restart

Refresh is **process-local**. `InferenceService.refresh()` clears the cached routing snapshot
and registry caches of the calling process; `POST /api/v1/models/refresh` calls it and reports:

```json
{
  "status": "refreshed",
  "scope": "api_process",
  "multi_process": "Each API process must be refreshed or restarted; parse workers hold no models."
}
```

A single refresh call does **not** update any other API process. See
`WIN64_MULTI_PROCESS_REFRESH.md` for the supported synchronization policy.

A restart is always safe: a fresh process reads the persisted state from disk and never
activates anything by itself. Verified natively — a new process started after a temporary
activation reported the persisted activation, and a new process started after the rollback
reported the persisted inactive state, with no refresh call and no sidecar write.

---

## 9. Read-only source expectations

The experimental tree is a **source**. The application reads it and never writes to it.

| Mechanism | What it does on Windows | What it is not |
|---|---|---|
| Application-level read-only | Every lifecycle write targets a separate destination; `inspect_exact` and `stage_exact` never modify the source. | It is not an operating-system control. |
| Windows read-only file attribute | Blocks writes to that file and blocks file creation inside a read-only directory. Verified: `PermissionError` on a write to a read-only sidecar, bytes unchanged. | It is not an ACL and not a container read-only mount. A user can clear the attribute. |
| Windows ACL (`icacls`) | Can deny writes to a directory for a specific identity. | Not exercised by this validation; no repository ACL was changed. |
| Container read-only mount | A kernel/filesystem-level guarantee for the whole mount. | **Not applicable** to native Windows; Docker was not installed, invoked, or tested. |

Deployment requirement: grant the service identity **read + execute** on the experimental tree
and **write** only on the production model tree and the data directory.

---

## 10. Failure handling

| Symptom | Meaning | Action |
|---|---|---|
| `404` on candidate inspection | No sidecar for that exact name+version in the experimental root. | Check `MALGUARD_EXPERIMENTAL_MODEL_DIR`; confirm the file name. |
| `409` on activation | Identity mismatch (analyzer, version, artifact digest, schema, feature count). | Re-read the inspection response; it lists every mismatch. |
| `409` on subtype deactivation | Ambiguous or malformed member sidecar. | Nothing was written; fix the malformed sidecar first. |
| `500` with `persisted: true` | The state was written but the in-process refresh failed. | Restart the process; the persisted state is authoritative. |
| `401` / `403` | Authentication / authorization failure. | Sign in as an administrator; the policy table is deny-by-default. |
| `403` `csrf_failed` | Missing or stale CSRF header on an unsafe request. | Re-read `/api/v1/auth/csrf` and echo the session's CSRF cookie. |
| Startup log: candidate not found, no fallback | The experimental root is missing or empty. | Expected behaviour: the service does **not** create the directory and does **not** fall back to another Win64 version. |

---

## 11. Cross-model safety

* Win32 (`win32_candidate` v0.3.0, `pe`, `["win32"]`) stays active and reachable.
* ELF (`ember_elf_candidate` v0.2.0, `elf`) stays active and reachable.
* Universal XGBoost (`xgboost_v1.0`, `universal`) stays active and reachable.
* The inactive Win64 candidate is never invoked for a verdict: the route selects it, the
  invocation is refused with `ExperimentalCandidateInactive`, and the analysis completes from
  static indicators only.

---

## 12. Remaining operational blockers

Native Windows validation does **not** close these:

* **Monitoring and alerting** — no metrics client, no `/metrics` endpoint, no tracing, no
  alerting exists in the repository.
* **Drift detection** — no drift job exists; the plan in
  `WIN64_MONITORING_AND_DRIFT_PLAN.md` is design only.
* **Target-hardware performance** — no baseline has been measured on the deployment target.
* **Owner authorization** — no acceptance record exists.
* **Real deployment rollback rehearsal** — every activation/rollback in this validation used
  temporary copies; the production tree has never been switched.
* **Container runtime reachability** — `NOT TESTED — DOCKER EXCLUDED BY USER REQUIREMENT`.
  It is not a blocker for the native Windows workflow, because the native workflow does not
  depend on containers.

See `docs/reports/WIN64_NATIVE_WINDOWS_DEPLOYMENT_VALIDATION.md` for the evidence.
