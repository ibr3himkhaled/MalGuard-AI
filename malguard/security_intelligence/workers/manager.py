"""Secure analysis workers for MalGuard Security Intelligence Layer.

Runs a Python analysis function in a separate, resource-limited worker
process. Workers never control application routing or modify production model
artifacts.

Isolation mechanisms (Windows-first, Linux fallback):

* Windows Job Objects: process/job memory caps, wall-clock timeout enforced by
  the parent, active-process cap, and kill-on-close process-tree termination.
* Linux (fallback): resource limits (setrlimit), dedicated temp directory,
  controlled environment variables.

Honest limits:

* This is process-level resource isolation, not a sandbox. It does not block
  network access, arbitrary file reads, or Windows API calls. Network
  isolation would require an AppContainer, a restricted token, or firewall
  rules and is **not implemented**.
* Input files are marked read-only but a worker process still runs with the
  privileges of the MalGuard service account.
* ``disable_child_processes`` is advisory on POSIX (no enforcement) and maps
  to an active-process cap on Windows, not a hard prohibition.

The module is a standalone helper. It is not wired into the request path; the
production analyzers remain in-process.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class WorkerIsolationLevel(str, Enum):
    """Level of OS-level isolation available."""

    NONE = "none"                       # no isolation (fallback only)
    PROCESS = "process"                 # separate process only
    JOB_OBJECT = "job_object"           # Windows Job Object resource limits
    NAMESPACE = "namespace"             # reserved; not implemented


class WorkerStatus(str, Enum):
    """Worker job status."""

    COMPLETED = "completed"
    TIMEOUT = "timeout"
    MEMORY_EXCEEDED = "memory_exceeded"
    ERROR = "error"
    CRASHED = "crashed"


@dataclass
class WorkerConfig:
    """Configuration for a secure worker job."""

    max_cpu_seconds: float = 30.0
    max_memory_mb: int = 512
    max_wall_clock_seconds: float = 60.0
    max_output_bytes: int = 10 * 1024 * 1024
    max_temp_files_mb: int = 100
    disable_child_processes: bool = True
    disable_network: bool = True
    read_only_input: bool = True
    work_dir: str | None = None
    env_vars: dict[str, str] = field(default_factory=dict)


@dataclass
class WorkerResult:
    """Result from a secure worker execution."""

    job_id: str
    status: WorkerStatus
    output: dict[str, Any] | None = None
    error: str | None = None
    error_kind: str | None = None
    runtime_ms: float | None = None
    memory_peak_mb: float | None = None
    isolation_level: WorkerIsolationLevel = WorkerIsolationLevel.PROCESS
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "status": self.status.value,
            "output": self.output,
            "error": self.error,
            "error_kind": self.error_kind,
            "runtime_ms": self.runtime_ms,
            "memory_peak_mb": self.memory_peak_mb,
            "isolation_level": self.isolation_level.value,
            "limitations": self.limitations,
        }


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint),
        ("lpReserved", ctypes.c_wchar_p),
        ("lpDesktop", ctypes.c_wchar_p),
        ("lpTitle", ctypes.c_wchar_p),
        ("dwX", ctypes.c_uint),
        ("dwY", ctypes.c_uint),
        ("dwXSize", ctypes.c_uint),
        ("dwYSize", ctypes.c_uint),
        ("dwXCountChars", ctypes.c_uint),
        ("dwYCountChars", ctypes.c_uint),
        ("dwFillAttribute", ctypes.c_uint),
        ("dwFlags", ctypes.c_uint),
        ("wShowWindow", ctypes.c_ushort),
        ("cbReserved2", ctypes.c_ushort),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", ctypes.c_void_p),
        ("hStdOutput", ctypes.c_void_p),
        ("hStdError", ctypes.c_void_p),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.c_void_p),
        ("hThread", ctypes.c_void_p),
        ("dwProcessId", ctypes.c_uint),
        ("dwThreadId", ctypes.c_uint),
]

class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", ctypes.c_uint),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint),
        ("SchedulingClass", ctypes.c_uint),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


# Job Object information classes and limit flags (winnt.h).
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_PROCESS_TIME = 0x00000002
_JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
_JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
_JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000


class SecureWorker:
    """Runs one analysis job in an isolated, resource-limited worker process.

    The worker executes a Python module/function in a subprocess with
    resource limits. On Windows, a Job Object enforces CPU, memory, and
    process-tree limits. On Linux, setrlimit is used as a fallback.
    """

    def __init__(self, config: WorkerConfig | None = None):
        self.config = config or WorkerConfig()
        self._is_windows = sys.platform.startswith("win")
        self._job_object_available = self._check_job_object_available()
        self._isolation_level = (
            WorkerIsolationLevel.JOB_OBJECT
            if self._is_windows and self._job_object_available
            else WorkerIsolationLevel.PROCESS
        )

    def _check_job_object_available(self) -> bool:
        """Check if Windows Job Objects are available."""
        if not self._is_windows:
            return False
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            # Check if CreateJobObjectW is available
            return hasattr(kernel32, "CreateJobObjectW")
        except Exception:
            return False

    def run(
        self,
        job_id: str,
        module_name: str,
        function_name: str,
        args: dict[str, Any],
        input_file: str | None = None,
        input_file_sha256: str | None = None,
    ) -> WorkerResult:
        """Run one analysis job in an isolated worker.

        Args:
            job_id: Unique job identifier.
            module_name: Python module to import in the worker.
            function_name: Function to call in the module.
            args: Arguments to pass to the function (JSON-serializable).
            input_file: Path to the input file (read-only).
            input_file_sha256: SHA-256 of the input file.

        Returns:
            WorkerResult with the output or error information.
        """
        import time

        start = time.time()
        temp_dir: Path | None = None

        try:
            # Create unique temp directory for this job.
            temp_dir = Path(
                tempfile.mkdtemp(
                    prefix=f"malguard_worker_{job_id}_",
                    dir=self.config.work_dir,
                )
            )

            # Build the worker script.
            worker_script = self._build_worker_script(
                module_name, function_name, args, temp_dir
            )
            script_path = temp_dir / "worker.py"
            script_path.write_text(worker_script, encoding="utf-8")

            # Prepare environment - strip secrets and pass job arguments.
            env = self._build_environment()
            env["MALGUARD_WORKER_ARGS"] = json.dumps(args)

            # Prepare input file (read-only).
            input_arg = ""
            if input_file:
                input_arg = str(input_file)
                if self.config.read_only_input:
                    # Make input read-only.
                    try:
                        os.chmod(input_file, 0o444)
                    except OSError:
                        pass

            # Build command array (never shell=True).
            cmd = [
                sys.executable,
                str(script_path),
                job_id,
                input_file_sha256 or "",
                input_arg,
            ]

            # Execute with resource limits.
            result = self._execute_with_limits(cmd, temp_dir, env, start)

            return result

        except Exception as exc:  # noqa: BLE001
            return WorkerResult(
                job_id=job_id,
                status=WorkerStatus.ERROR,
                error=f"{type(exc).__name__}: {exc}",
                error_kind="worker_setup_error",
                runtime_ms=(time.time() - start) * 1000,
                isolation_level=self._isolation_level,
                limitations=["worker setup failed"],
            )
        finally:
            # Cleanup temp directory.
            if temp_dir and temp_dir.exists():
                shutil.rmtree(temp_dir, ignore_errors=True)

    def _build_worker_script(
        self,
        module_name: str,
        function_name: str,
        args: dict[str, Any],
        temp_dir: Path,
    ) -> str:
        """Build the worker script that runs in the subprocess.

        The script imports the module, calls the function, and writes the
        result to a JSON file in the temp directory.
        """
        return f'''import sys
import json
import os
import traceback

job_id = sys.argv[1]
file_sha256 = sys.argv[2]
input_file = sys.argv[3] if len(sys.argv) > 3 else ""

output_path = os.path.join(r"{temp_dir}", "result.json")
result = {{
    "job_id": job_id,
    "file_sha256": file_sha256,
    "input_file": input_file,
}}

try:
    # Add the MalGuard repo to the path.
    sys.path.insert(0, r"{Path(__file__).resolve().parents[3]}")

    from {module_name} import {function_name}

    # Parse args from environment variable.
    args_json = os.environ.get("MALGUARD_WORKER_ARGS", "{{}}")
    args = json.loads(args_json)

    output = {function_name}(**args)
    result["output"] = output
    result["status"] = "completed"
except Exception as e:
    result["status"] = "error"
    result["error"] = {{
        "type": type(e).__name__,
        "message": str(e),
        "traceback": traceback.format_exc(),
    }}

with open(output_path, "w") as f:
    json.dump(result, f)
'''

    def _build_environment(self) -> dict[str, str]:
        """Build controlled environment variables for the worker.

        Strips API keys and secrets. Only the variables CPython needs plus
        explicitly configured vars are kept.
        """
        env = {}
        for key in (
            "PATH",
            "PYTHONPATH",
            "SYSTEMROOT",
            "SYSTEMDRIVE",
            "WINDIR",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "LOCALAPPDATA",
            "PROGRAMDATA",
        ):
            value = os.environ.get(key)
            if value:
                env[key] = value
        env["PYTHONIOENCODING"] = "utf-8"

        # Add explicitly configured vars (no secrets).
        for key, value in self.config.env_vars.items():
            # Skip known secret keys.
            if any(
                secret in key.lower()
                for secret in ("api_key", "secret", "password", "token")
            ):
                continue
            env[key] = value

        return env

    def _execute_with_limits(
        self,
        cmd: list[str],
        work_dir: Path,
        env: dict[str, str],
        start: float,
    ) -> WorkerResult:
        """Execute the worker process with resource limits.

        On Windows, uses a Job Object for CPU, memory, and process-tree
        limits. On Linux, uses subprocess with preexec_fn for resource
        limits.
        """
        if self._is_windows and self._job_object_available:
            return self._execute_windows_job(cmd, work_dir, env, start)
        else:
            return self._execute_posix(cmd, work_dir, env, start)

    def _execute_windows_job(
        self,
        cmd: list[str],
        work_dir: Path,
        env: dict[str, str],
        start: float,
    ) -> WorkerResult:
        """Execute using a Windows Job Object for resource limits.

        The worker is created suspended, assigned to the job, then resumed so
        that no work happens before the limits apply. The job enforces:

        * per-process user-mode CPU time,
        * process and job memory caps,
        * an active-process cap (advisory child-process limit),
        * kill-on-close, which terminates the whole process tree when the
          parent closes the job handle.

        It does **not** restrict network or filesystem access.
        """
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        job_id = cmd[2] if len(cmd) > 2 else "unknown"

        kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        kernel32.SetInformationJobObject.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint,
        ]
        kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel32.CreateProcessW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(_STARTUPINFOW),
            ctypes.POINTER(_PROCESS_INFORMATION),
        ]
        kernel32.CreateProcessW.restype = ctypes.c_int
        kernel32.ResumeThread.argtypes = [ctypes.c_void_p]
        kernel32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        kernel32.TerminateProcess.restype = ctypes.c_int
        kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        kernel32.WaitForSingleObject.restype = ctypes.c_uint
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        kernel32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

        h_job = kernel32.CreateJobObjectW(None, None)
        if not h_job:
            return WorkerResult(
                job_id=job_id,
                status=WorkerStatus.ERROR,
                error="failed to create Windows Job Object",
                error_kind="isolation_error",
                runtime_ms=(time.time() - start) * 1000,
                isolation_level=self._isolation_level,
                limitations=["Job Object creation failed"],
            )

        try:
            limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            flags = (
                _JOB_OBJECT_LIMIT_PROCESS_TIME
                | _JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | _JOB_OBJECT_LIMIT_JOB_MEMORY
                | _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            )
            if self.config.disable_child_processes:
                flags |= _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                limits.BasicLimitInformation.ActiveProcessLimit = 8
            limits.BasicLimitInformation.LimitFlags = flags
            limits.BasicLimitInformation.PerProcessUserTimeLimit = int(
                self.config.max_cpu_seconds * 10_000_000
            )
            mem_limit = self.config.max_memory_mb * 1024 * 1024
            limits.ProcessMemoryLimit = mem_limit
            limits.JobMemoryLimit = mem_limit
            limits_set = bool(
                kernel32.SetInformationJobObject(
                    h_job,
                    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    ctypes.byref(limits),
                    ctypes.sizeof(limits),
                )
            )
            if not limits_set:
                return WorkerResult(
                    job_id=job_id,
                    status=WorkerStatus.ERROR,
                    error=(
                        "Windows Job Object resource limits could not be applied; "
                        "worker was not started"
                    ),
                    error_kind="isolation_error",
                    runtime_ms=(time.time() - start) * 1000,
                    isolation_level=self._isolation_level,
                    limitations=["Job Object limits could not be applied"],
                )
            limitations: list[str] = [
                "process-level resource limits only; network and filesystem are not isolated"
            ]

            startup_info = _STARTUPINFOW()
            startup_info.cb = ctypes.sizeof(startup_info)
            process_info = _PROCESS_INFORMATION()

            cmd_line = subprocess.list2cmdline(cmd)
            cmd_buffer = ctypes.create_unicode_buffer(cmd_line)
            env_block = "\0".join(
                f"{k}={v}" for k, v in sorted(env.items())
            ) + "\0\0"
            env_buffer = ctypes.create_unicode_buffer(env_block)

            success = kernel32.CreateProcessW(
                None,
                cmd_buffer,
                None,
                None,
                False,
                0x00000004 | 0x00000400,  # CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT
                ctypes.cast(env_buffer, ctypes.c_void_p),
                str(work_dir),
                ctypes.byref(startup_info),
                ctypes.byref(process_info),
            )

            if not success:
                last_error = ctypes.GetLastError()  # type: ignore[attr-defined]
                return WorkerResult(
                    job_id=job_id,
                    status=WorkerStatus.ERROR,
                    error=f"failed to create worker process (error {last_error})",
                    error_kind="process_error",
                    runtime_ms=(time.time() - start) * 1000,
                    isolation_level=self._isolation_level,
                    limitations=limitations + ["process creation failed"],
                )

            try:
                if not kernel32.AssignProcessToJobObject(h_job, process_info.hProcess):
                    # The child is still suspended. Terminate it directly and
                    # never resume execution outside the configured Job Object.
                    kernel32.TerminateProcess(process_info.hProcess, 1)
                    kernel32.WaitForSingleObject(process_info.hProcess, 5000)
                    return WorkerResult(
                        job_id=job_id,
                        status=WorkerStatus.ERROR,
                        error=(
                            "worker could not be assigned to the Windows Job Object; "
                            "suspended process was terminated"
                        ),
                        error_kind="isolation_error",
                        runtime_ms=(time.time() - start) * 1000,
                        isolation_level=self._isolation_level,
                        limitations=limitations + [
                            "Job Object assignment failed; worker was not resumed"
                        ],
                    )

                resume_result = kernel32.ResumeThread(process_info.hThread)
                if resume_result == 0xFFFFFFFF:
                    kernel32.TerminateJobObject(h_job, 1)
                    kernel32.WaitForSingleObject(process_info.hProcess, 5000)
                    return WorkerResult(
                        job_id=job_id,
                        status=WorkerStatus.ERROR,
                        error="worker thread could not be resumed after Job Object assignment",
                        error_kind="isolation_error",
                        runtime_ms=(time.time() - start) * 1000,
                        isolation_level=self._isolation_level,
                        limitations=limitations + [
                            "ResumeThread failed; Job Object was terminated"
                        ],
                    )

                wait_result = kernel32.WaitForSingleObject(
                    process_info.hProcess,
                    int(self.config.max_wall_clock_seconds * 1000),
                )
                runtime_ms = (time.time() - start) * 1000

                if wait_result == 0x00000102:  # WAIT_TIMEOUT
                    kernel32.TerminateJobObject(h_job, 1)
                    kernel32.WaitForSingleObject(process_info.hProcess, 5000)
                    return WorkerResult(
                        job_id=job_id,
                        status=WorkerStatus.TIMEOUT,
                        error=f"worker timed out after {self.config.max_wall_clock_seconds}s",
                        error_kind="timeout",
                        runtime_ms=round(runtime_ms, 2),
                        isolation_level=self._isolation_level,
                        limitations=limitations + ["worker execution timed out"],
                    )

                if wait_result == 0xFFFFFFFF:  # WAIT_FAILED
                    return WorkerResult(
                        job_id=job_id,
                        status=WorkerStatus.ERROR,
                        error="WaitForSingleObject failed",
                        error_kind="process_error",
                        runtime_ms=round(runtime_ms, 2),
                        isolation_level=self._isolation_level,
                        limitations=limitations,
                    )

                exit_code = ctypes.c_ulong()
                kernel32.GetExitCodeProcess(
                    process_info.hProcess, ctypes.byref(exit_code)
                )

                # Peak memory, when the job object reports it.
                memory_peak_mb = None
                peak = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
                if kernel32.QueryInformationJobObject(
                    h_job,
                    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    ctypes.byref(peak),
                    ctypes.sizeof(peak),
                    None,
                ):
                    memory_peak_mb = round(
                        peak.PeakJobMemoryUsed / (1024 * 1024), 2
                    )

                output = None
                error = None
                status = WorkerStatus.COMPLETED

                result_path = work_dir / "result.json"
                if result_path.is_file():
                    try:
                        data = json.loads(result_path.read_text(encoding="utf-8"))
                        output = data.get("output")
                        error = data.get("error")
                        if data.get("status") == "error":
                            status = WorkerStatus.ERROR
                    except (OSError, ValueError) as exc:
                        status = WorkerStatus.ERROR
                        error = f"invalid worker output: {type(exc).__name__}: {exc}"

                if status != WorkerStatus.ERROR and exit_code.value != 0:
                    status = WorkerStatus.ERROR
                    error = f"worker exited with code {exit_code.value}"

                return WorkerResult(
                    job_id=job_id,
                    status=status,
                    output=output,
                    error=error,
                    error_kind=None if status == WorkerStatus.COMPLETED else "worker_error",
                    runtime_ms=round(runtime_ms, 2),
                    memory_peak_mb=memory_peak_mb,
                    isolation_level=self._isolation_level,
                    limitations=limitations,
                )
            finally:
                kernel32.CloseHandle(process_info.hThread)
                kernel32.CloseHandle(process_info.hProcess)
        finally:
            kernel32.CloseHandle(h_job)

    def _execute_posix(
        self,
        cmd: list[str],
        work_dir: Path,
        env: dict[str, str],
        start: float,
    ) -> WorkerResult:
        """Execute on Linux with resource limits (fallback)."""

        def set_limits():
            import resource

            # CPU time limit.
            resource.setrlimit(
                resource.RLIMIT_CPU,
                (int(self.config.max_cpu_seconds), int(self.config.max_cpu_seconds)),
            )
            # Memory limit.
            mem_bytes = self.config.max_memory_mb * 1024 * 1024
            resource.setrlimit(
                resource.RLIMIT_AS,
                (mem_bytes, mem_bytes),
            )
            # File size limit.
            resource.setrlimit(
                resource.RLIMIT_FSIZE,
                (self.config.max_output_bytes, self.config.max_output_bytes),
            )

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.config.max_wall_clock_seconds,
                cwd=str(work_dir),
                env=env,
                preexec_fn=set_limits,
            )
        except subprocess.TimeoutExpired:
            return WorkerResult(
                job_id=cmd[2] if len(cmd) > 2 else "unknown",
                status=WorkerStatus.TIMEOUT,
                error=f"worker timed out after {self.config.max_wall_clock_seconds}s",
                error_kind="timeout",
                runtime_ms=(time.time() - start) * 1000,
                isolation_level=self._isolation_level,
                limitations=["worker execution timed out"],
            )

        runtime_ms = (time.time() - start) * 1000

        output = None
        error = None
        status = WorkerStatus.COMPLETED

        if proc.returncode != 0:
            status = WorkerStatus.ERROR
            error = proc.stderr[:500] if proc.stderr else f"exit code {proc.returncode}"
        else:
            # Try to read output file from work dir.
            for f in work_dir.iterdir():
                if f.suffix == ".json" and "result" in f.name.lower():
                    try:
                        data = json.loads(f.read_text(encoding="utf-8"))
                        output = data.get("output")
                        error = data.get("error")
                        if data.get("status") == "error":
                            status = WorkerStatus.ERROR
                        break
                    except Exception:
                        pass

        return WorkerResult(
            job_id=cmd[2] if len(cmd) > 2 else "unknown",
            status=status,
            output=output,
            error=error,
            error_kind=None if status == WorkerStatus.COMPLETED else "worker_error",
            runtime_ms=round(runtime_ms, 2),
            isolation_level=self._isolation_level,
        )


__all__ = [
    "WorkerIsolationLevel",
    "WorkerStatus",
    "WorkerConfig",
    "WorkerResult",
    "SecureWorker",
]
