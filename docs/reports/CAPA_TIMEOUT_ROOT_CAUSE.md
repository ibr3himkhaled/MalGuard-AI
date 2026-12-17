# CAPA Timeout Root Cause

Date: 2026-12-17
Reference case: `LocalSend-1.19.0-windows-x86-64.exe`
(SHA-256 `0df76352124634c8d998867b813cb5ae96613f4a3b6e52d8d3e497dba63c01e0`).

## 1. Exact timeout path

1. `malguard/execution/worker.py` `_enrichment` creates `CapaRunner()` with
   the default timeout (`60.0`s) and calls `runner.run(path, "pe", sha256)`
   inside the supervised worker process.
2. `CapaRunner._execute_capa` starts:

   ```text
   <capa.exe> --json --quiet [-r <rules_dir>] <absolute sample path>
   ```

   with stdin `DEVNULL`, bounded stdout/stderr pipes, restricted environment,
   and a temporary working directory.
3. `_capture_process_output` drains both pipes while retaining at most
   `max_output_bytes` (10 MiB), waits for `proc.wait(timeout=60.0)`, and on
   timeout kills the CAPA process tree via `psutil`, then waits for the
   process and drain threads.
4. The timeout branch returns `CapaStatus.TIMEOUT`, error
   `capa timed out after 60.0s`, empty matches, and diagnostics. Before this
   change the diagnostics held `exit_code`, `timed_out`, and `timeout_seconds`;
   now they also retain bounded, host-path-redacted `stdout_excerpt` and
   `stderr_excerpt`.
5. The worker returns the CAPA payload; `SecurityIntelligenceService`
   `_run_capa_from_worker` maps `timeout` to `EngineStatus.TIMEOUT` and keeps
   matches empty. `_run_attack` receives the timeout verdict and records
   `skipped_dependency_failed` with
   `ATT&CK mapping has no capability input: capa timeout (capa timed out after 60.0s)`.
   Coverage remains partial (2 of 4 configured engines completed).

## 2. CAPA invocation and measured environment

- CAPA: `capa.exe` v10.0.0, 36,733,204 bytes (bundled operational verification
  binary).
- Rules: `capa-rules-master` directory, 1,059 YAML files, 847,351 bytes.
- Ruleset fingerprint computed by `CapaRunner._ruleset_fingerprint`:
  `sha256:00aa689b703ef4e4a9b27b5cac3f992a384d563118bb1c764f1771ac9a8661e0`
  (computed in 435 ms once per process, cached afterwards).
- Debug run reported 1,056 rules loaded; CAPA loaded its persistent rule cache
  (`%LOCALAPPDATA%\flare\capa\cache`) in ~1.9-2.5s from process start.
- Invocation for the reference measurement:
  `capa.exe --json --quiet -r <rules_dir> <LocalSend...exe>`.

Cold-cache rule parsing was not isolated; timings reflect the warm local
CAPA rule cache. Minimal-process overhead and rule loading were measured
separately in the debug timestamp run below.

## 3. Root cause supported by measurements

### 3.1 Controlled benchmark

Each row used the same CAPA v10.0.0 binary and rules directory; peak RSS is
the CAPA process tree sampled every 250 ms.

| Case | File / size | Runtime | Exit / timeout | Peak RSS | Stdout | Result |
|------|-------------|---------|----------------|----------|--------|--------|
| Small synthetic PE | `minimal_pe.exe`, 1,024 B | 7.64 s | 0 / no | 810.1 MB | 1,031 B | completed, 0 rules matched |
| Synthetic minimal PE + 10 MiB high-entropy overlay | 10,486,784 B | 11.68 s | 0 / no | 839.5 MB | 1,061 B | completed, 0 rules matched |
| Medium real PE | `C:\Windows\System32\notepad.exe`, 364,544 B | 54.10 s | 0 / no | 905.1 MB | 769,244 B | completed, 39 rules matched |
| Large compressed installer | `Intel-Driver-and-Support-Assistant-Installer.exe`, 8,724,776 B | 60.21 s | 15 / yes | 945.8 MB | 0 B | timeout at 60 s |
| LocalSend PE stub only (overlay removed) | 947,712 B | 75.2 s | 15 / yes | 1,020.6 MB | 0 B | timeout at 75 s test bound |
| **LocalSend exact reference** | 19,907,936 B | 60.01 s | 15 / yes | ~1,013.8 MB | 0 B | timeout at 60 s |
| LocalSend exact reference, extended diagnostic bound | 19,907,936 B | 120.09 s | 15 / yes | ~1,134.4 MB | 0 B | still timeout |
| LocalSend exact reference, extended diagnostic bound | 19,907,936 B | 240.46 s | 15 / yes | ~1,013.8 MB | 0 B | still timeout |

The synthetic 10 MiB high-entropy overlay shows that overlay size alone is not
the cause: it completes in 11.68 s, only ~4 s more than the 1,024-byte PE.
LocalSend's PE stub without any overlay still does not complete in 75 s.
The exact LocalSend installer also did not complete after 240 s, so the
60-second timeout is a genuine CAPA tool limitation for this binary, not a
MalGuard output-capture or overlay-copy bottleneck.

### 3.2 CAPA debug timeline for the exact LocalSend file

A debug run (`--json -d`) timestamped CAPA's own stderr lines:

| Time from start | CAPA event |
|-----------------|------------|
| 0.79 s | using rules path |
| 1.81 s | reading rules from directory |
| 1.89 s | loading rule set from cache |
| 2.01 s | successfully loaded 1,056 rules |
| 7.90 s | analyzed file and extracted 240,140 file features |
| 35.48 s | warning: `This sample appears to be an installer... capa cannot handle installers well... (internal) installer file limitation` |
| 35.53 s | debug: `format: pe`, `backend: vivisect` |
| 45 s / 120 s / 240 s | no completion output; process remains in analysis until killed |

The file-limitation check itself extracts 240,140 file features and evaluates
the 1,056-rule set before the warning (~27.5 s between feature extraction and
warning). In CAPA v10.0.0 `main.py`, the file-limitation short-circuit is
skipped when `--json` is passed (`if not (args.verbose or args.vverbose or
args.json)`), which CapaRunner needs for structured results. CAPA therefore
continues into full vivisect function analysis of the Delphi PE32 SetupLdr
image (719,360-byte `.text` section, 11 sections) after already spending
~35 s in the limitation check. The `--backend pefile` alternative is not a
viable optimization: it exited with code 1 after 36.7 s with
`NotImplementedError: PefileFeatureExtract can only be used to extract file
features`.

This is consistent with CAPA's own warning: it deliberately cannot analyze
installers well. MalGuard must not hide that limitation, skip PE analysis just
because an overlay is large, analyze only a prefix and call it complete, or
raise a global timeout merely to make this sample pass.

## 4. Changes made

`malguard/security_intelligence/capa/runner.py`:

- timeout diagnostics now include bounded, sanitized
  `stdout_excerpt` and `stderr_excerpt` alongside the existing
  `exit_code`, `timed_out`, and `timeout_seconds`.
- The stable error string remains `capa timed out after {timeout}s`.
- Default timeout remains 60.0 s; process-tree termination and output bounds
  are unchanged.
- No analysis scope was reduced, no rules were disabled, no backend was
  silently changed, and no result is converted to `completed_no_findings`.

## 5. Before/after reference behavior

| Field | Before | After |
|-------|--------|-------|
| CAPA status | timeout | timeout |
| CAPA runtime | ~60.02 s | 60.01 s (60,013.53 ms) |
| Exit code | 15 | 15 |
| Diagnostics | `exit_code`, `timed_out`, `timeout_seconds` | same plus bounded `stderr_excerpt` containing CAPA's installer-limitation warning |
| CAPA matches | 0 | 0 |
| Process tree after timeout | no leftover CAPA process | no leftover CAPA process |
| ATT&CK | `skipped_dependency_failed` | `skipped_dependency_failed` |
| Coverage | partial, 2/4 | partial, 2/4 |

The exact reference CAPA run after the change:

```json
{
  "status": "timeout",
  "error": "capa timed out after 60.0s",
  "runtime_ms": 60013.53,
  "matches": 0,
  "diagnostics": {
    "exit_code": 15,
    "timed_out": true,
    "timeout_seconds": 60.0,
    "stdout_excerpt": "",
    "stderr_excerpt": "... This sample appears to be an installer. ... capa cannot handle installers well. ... (internal) installer file limitation ..."
  }
}
```

## 6. Regression tests added

- `tests/unit/test_security_intelligence/test_capa_diagnostics.py`
  - timeout keeps `timed_out`/`timeout_seconds`/`exit_code`;
  - timeout stderr is captured, bounded to 2,000 chars, and host-path redacted;
  - timeout is distinct from `completed_no_findings`; fallback process kill is
    exercised.
- `tests/unit/test_security_intelligence/test_capa_runner.py`
  - missing CAPA binary -> `external_service_unavailable`;
  - malformed JSON -> explicit error with exit code and stdout excerpt;
  - large installer path is passed whole (not truncated) and default timeout
    remains 60 s.
- `tests/unit/test_security_intelligence/test_worker_enrichment_pipeline_regression.py`
  - worker CAPA timeout payload stays `timeout`, preserves runtime and
    diagnostics, and produces no evidence.
- Existing timeout/process-tree, output-bound, non-zero-exit, ATT&CK dependency
  failure, worker timeout, and coverage tests remain in place.

## 7. Remaining limitations

- CAPA v10.0.0 did not complete LocalSend at 60 s, 120 s, or 240 s on this
  Windows host. There is no evidence that simply increasing the timeout would
  make the analysis complete reliably within the worker's bounded execution
  budget.
- CAPA emits its JSON document only at the end of a successful run, so a
  timeout cannot produce partial capability matches; the result remains an
  explicit timeout and ATT&CK remains skipped.
- Peak CAPA memory is ~0.8-1.1 GiB on these samples, within the worker's
  2,048 MiB default limit, but a real resource consideration for concurrent
  workers.
- A future CAPA release that fixes installer handling or supports bounded
  file-only installer analysis would be the appropriate place for a real
  performance improvement. MalGuard now retains enough diagnostics to identify
  that limitation without masking it.
