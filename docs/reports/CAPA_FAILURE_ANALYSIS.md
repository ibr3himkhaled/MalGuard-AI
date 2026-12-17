# CAPA Failure Analysis

Date: 2026-12-16
Reference analysis: `e3728b89-f042-4364-aae7-ad2382b6bffd` (PE, 8,724,776 bytes)

## 1. What the reference run recorded

| Field | Value |
|-------|-------|
| CAPA status | `error` |
| CAPA error | `capa exited with code 1` |
| ATT&CK status | `skipped_dependency_failed` |
| MISP status | `not_configured` |
| Engines completed | 2 of 5 total (4 configured) |
| Overall evidence completeness | `partial` |
| `analysis_complete` | `false` |

The visible message named the exit code and nothing else. stdout/stderr, the
installed capa version, the exact invocation and the temp/work paths were
discarded by the error branch, so the operator could not tell a missing rules
directory from an unsupported runtime or a permissions problem.

## 2. Environment findings (this workspace)

- No `capa` binary on `PATH`; `CAPA_PATH` and `MALGUARD_CAPA_PATH` are unset.
- No bundled `experiments/**/capa-v10.0.0` files.
- No retained log with the reference run's capa stderr or exit detail, and the
  original uploaded sample plus its working directory are gone.
- Consequence: the reference failure **cannot be reproduced locally**. The
  analysis below is a code-path diagnosis plus synthetic subprocess tests. It
  must not be presented as a reproduced root cause.

## 3. Invocation and failure paths (code review)

`malguard/security_intelligence/capa/runner.py`

- Invocation: argument array only (never `shell=True`):
  `<capa_binary> --json --quiet [-r <rules_dir>] <file>`, run with
  `cwd=<work_dir>`, `stdin=DEVNULL`, captured pipes, a restricted environment
  allowlist (`PATH`, `SYSTEMROOT`, `SYSTEMDRIVE`, `WINDIR`, `TEMP`, `TMP`,
  `HOME`, `USERPROFILE`, `USERNAME`, `LOCALAPPDATA`, `PROGRAMDATA`).
- Capture is bounded: output limits stop runaway output; on timeout the process
  tree is killed (psutil, falling back to the direct child).
- Installed version is read only from successful JSON metadata (`meta.version`).
  A failing binary therefore reports no version — a real limitation of the old
  record, not a fabricated value.
- A nonzero exit previously collapsed to `capa exited with code N` with generic
  limitations. That is why the reference row explains nothing.

Plausible causes consistent with exit code 1 (all still unconfirmed):

1. rules directory missing/unreadable or rules failed to load;
2. unsupported/hostile input for the installed capa build;
3. missing runtime dependency or permission error in the restricted temp dir;
4. wrapper failure in whatever binary was configured as `capa_binary`.

None of these is asserted as the cause.

## 4. What changed

`CapaResult` carries a new `diagnostics: dict` field and `to_dict()` serialises
it. The stable `error` strings are unchanged (existing tests and operators rely
on `capa exited with code N`), and diagnostics are added beside them:

- nonzero exit: `exit_code`, bounded `stderr_excerpt`, bounded `stdout_excerpt`;
- JSON parse failure: `exit_code`, bounded stdout/stderr excerpts;
- timeout: `exit_code`, `timed_out`, `timeout_seconds`;
- output limit: `exit_code`, `output_exceeded`;
- binary missing: `binary_available=false`, `capa_binary` (basename only),
  `invocation` (basenames);
- success: `exit_code`, `capa_version`, bounded `stderr_excerpt`.

Sanitisation: `malguard.common.redaction.redact_host_paths` removes host paths,
and every excerpt is truncated to 2,000 characters. No env dump, no full command
line with absolute host paths, no unbounded output.

`malguard/security_intelligence/pipeline.py`

- `EngineVerdict` carries `diagnostics` and serialises it, for both the direct
  and worker-reported CAPA paths. The engine's error remains visible; the
  diagnostics are additive.

## 5. ATT&CK and MISP

- ATT&CK is mapped from CAPA rule metadata only. When CAPA fails it is recorded
  as `skipped_dependency_failed` and is never marked completed. This is correct
  and is pinned by the integration tests.
- MISP `not_configured` is a configuration state, not an execution failure, and
  does not count as an engine error.
- Coverage arithmetic is unchanged: an errored CAPA keeps engine execution
  `partial`, overall completeness `partial`, and `analysis_complete=false`,
  even when PE parsing, extraction and ML succeed. A dedicated test pins that a
  supported PE with an unavailable CAPA and dependency-skipped ATT&CK produces
  `engines_completed=3/5`, `engine_execution=partial`, `analysis_complete=false`.

## 6. Remaining unknowns

- The reference exit code 1 cause is still unknown; re-running the reference
  analysis with a configured capa binary and rules is the only way to confirm.
- If the installation genuinely lacks a capa binary, the correct operator
  action is provisioning, not code changes; diagnostics now say
  `binary_available=false` instead of silently naming only an exit code.
