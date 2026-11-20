# Win64 — Multi-Process Refresh Procedure

**Scope:** how several MalGuard API processes on one native Windows host stay consistent with
the persisted model lifecycle state.

**Supported policy:** **Policy A — Explicit per-process refresh.** Every running API process
must receive and complete its own authorized refresh operation. Policy B (coordinated restart)
is the fallback when a process cannot be reached for a refresh.

**Explicitly not supported:** one refresh call updating every API process. No distributed
refresh mechanism exists in this repository, and none was introduced by the native Windows
validation.

---

## 1. The behaviour that makes this necessary

`InferenceService` keeps a snapshot of the PE routing tables and of the registry state it
built when the process started. `InferenceService.refresh()` clears that snapshot and the
registry caches in the calling process; `AnalysisExecutor.refresh_models()` delegates to it;
`POST /api/v1/models/refresh` (admin) calls it and reports `"scope": "api_process"`.

Nothing in the repository propagates a refresh to another process. A second API process keeps
serving the snapshot it built at startup until **it** refreshes or is restarted.

`POST /api/v1/models/refresh` says this in its own response body:

```json
{
  "status": "refreshed",
  "scope": "api_process",
  "multi_process": "Each API process must be refreshed or restarted; parse workers hold no models."
}
```

Parse workers are not a factor: they hold no models. The synchronization boundary is between
**API processes**, not between the API and its workers.

---

## 2. Native evidence

`tests/integration/test_win64_multi_process_refresh_windows.py` starts **two independent
native Python processes** on Windows. Each process has its own `InferenceService`, its own
`ModelRegistry` and its own cached snapshot, and both read the same temporary model directory.
Coordination uses a stdin/stdout JSON line protocol — no network, no broker, no external
dependency, and no `fork`-only assumption.

| # | Step | Observed |
|---|---|---|
| 1 | Process A starts | Win64 candidate **inactive** |
| 2 | Process B starts | Win64 candidate **inactive** |
| 3 | Both snapshots compared | Two distinct PIDs, two independent caches |
| 4 | Temporary registry activation (in the shared temp tree) | Persisted `is_active: true` |
| 5 | Status queried in A and B | Both still report **inactive** — both snapshots are stale |
| 6 | Process A refreshes | A reports **active** |
| 7 | Status queried in B | B still reports **inactive** — B did *not* auto-refresh |
| 8 | Process B refreshes | B reports **active** |
| 9 | Rollback in the shared temp registry | Persisted `is_active: false` |
| 10 | Status queried in A and B | Both still report **active** — the rollback is not yet visible |
| 11 | A refreshes, then B refreshes | Both report **inactive** |
| 12 | Win32 checked in both processes after every step | Win32 stayed active throughout |

A second test covers the restart path: a **brand new process** started after the temporary
activation observed the persisted activation; a **brand new process** started after the
rollback observed the persisted inactive state — with no refresh call and no sidecar write.
A fresh process always initializes from disk.

---

## 3. Policy A — Explicit per-process refresh (recommended)

Use this when the API processes are individually reachable (they are: each listens on its own
port).

1. Make the lifecycle change through the admin API of **one** process, or directly on the
   persisted sidecars with the registry API.
2. Call `POST /api/v1/models/refresh` on **every** API process, one call per process, each
   with an administrator session (and a valid CSRF header).
3. Verify each response is `200` with `"scope": "api_process"`.
4. Verify on each process that the new state is visible before serving traffic again.

Example (PowerShell, one call per port):

```powershell
foreach ($port in 8765, 8766) {
    $csrf = (Invoke-RestMethod "http://127.0.0.1:$port/api/v1/auth/csrf").csrf_token
    Invoke-RestMethod -Method Post "http://127.0.0.1:$port/api/v1/auth/login" `
        -Headers @{ "X-CSRF-Token" = $csrf } `
        -Body (@{ username = "native_admin"; password = "..." } | ConvertTo-Json) `
        -SessionVariable session
    $sessionCsrf = $session.Cookies.GetCookies("http://127.0.0.1:$port")["malguard_csrf"].Value
    Invoke-RestMethod -Method Post "http://127.0.0.1:$port/api/v1/models/refresh" `
        -Headers @{ "X-CSRF-Token" = $sessionCsrf } -WebSession $session
}
```

**Acceptance rule for the operator:** the change is only complete when *every* process has
answered `200` and has been re-verified. A single `200` proves one process refreshed.

---

## 4. Policy B — Coordinated restart (fallback)

Use this when a process cannot be refreshed in place (a stuck process, a process whose
credentials cannot be presented, a deploy-time change).

1. Stop **all** API processes.
2. Confirm every process has exited. On Windows, check the listening ports, not only the
   launcher: `Get-NetTCPConnection -State Listen -LocalPort 8765,8766`.
3. Start them again. Each new process builds its snapshot from the persisted state on disk.
4. Verify on each process that the expected state is visible (candidate inspection and
   `GET /api/v1/models`).

A restart is always safe with respect to activation: **a fresh process never activates
anything by itself.** The Win64 candidate remained inactive across every restart in this
validation.

Restarting is slower than refreshing and it drops in-flight work while the processes are down
(the application drains for up to 30 s on shutdown). Prefer Policy A for routine lifecycle
changes and use Policy B for deploys.

---

## 5. What this procedure does not do

* It does not provide atomicity across processes. Between step 1 and step 2 of Policy A, the
  processes disagree by design.
* It does not provide a consistency guarantee for requests *in flight* while the refresh
  happens. A request that already selected a model completes against the old snapshot.
* It does not change the persisted state. The persisted state is the source of truth; the
  refresh only makes a process read it again.
* It does not detect drift. If the sidecars on disk were changed by something other than the
  lifecycle API, the same procedure applies — refresh each process — but there is no
  alerting that tells you a change happened (see `WIN64_MONITORING_AND_DRIFT_PLAN.md`).

---

## 6. Rollback

Rollback follows exactly the same synchronization rule as activation, in the opposite
direction:

1. Deactivate the Win64 subtype (`POST /api/v1/models/deactivate-subtype {"subtype": "win64"}`)
   on one process, or through the registry API.
2. Refresh (or restart) **every** process.
3. Verify on each process that the Win64 candidate reads inactive and that Win32, ELF and
   universal models are unchanged.

The rollback is durable in the persisted sidecar before the refreshes begin, so a process that
is restarted later reads the rolled-back state and is consistent with the refreshed ones.

---

## 7. Operational checklist

- [ ] The number of API processes is known and recorded.
- [ ] The lifecycle change is executed against an isolated/temporary tree, or against a
      reviewed production step.
- [ ] `POST /api/v1/models/refresh` was called **once per process** and every call returned
      `200` with `"scope": "api_process"`.
- [ ] The new state was verified on every process.
- [ ] Win32, ELF and universal models were verified unchanged on every process.
- [ ] (Policy B) every process was confirmed stopped before the restart, and confirmed
      serving afterwards.
- [ ] The Win64 candidate's persisted state was re-read from disk after the procedure.
