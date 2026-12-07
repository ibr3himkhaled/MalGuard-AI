"""Supervised, bounded pool of analysis worker processes.

Design constraints (milestone M4):

* CPU-heavy, untrusted parsing runs in **separate OS processes**, never on the
  FastAPI event loop.
* The number of workers and the number of queued jobs are both bounded, so a
  burst of uploads is refused instead of being buffered without limit.
* Every run has a wall-clock deadline; an unresponsive worker is terminated
  **together with the process tree it spawned** and replaced, not merely
  cancelled.
* Workers are plain ``python -m malguard.execution.worker`` subprocesses, so
  Windows needs no ``fork`` and no ``multiprocessing`` ``__main__``
  re-execution (which would relaunch the server).
* Killing one worker can only ever affect that worker: no worker shares memory
  or threads with the API process or with its peers.

Process isolation alone is not an OS sandbox. Linux production additionally
requires Bubblewrap user, mount, PID and network namespaces; it fails closed
when the host cannot create them. The namespace is not a VM boundary and still
shares the host kernel.
"""

from __future__ import annotations

import os
import queue as stdlib_queue
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import IO, Any, Callable, Mapping

from config.settings import settings
from malguard.common.utils.logger import get_logger
from malguard.core.exceptions import WorkerUnavailable
from malguard.execution.contracts import (
    WORKER_STATE_OK,
    WORKER_STATE_PROTOCOL_ERROR,
    WORKER_STATE_UNAVAILABLE,
    AnalysisJob,
    WorkerOutcome,
    interpret_result_frame,
    read_frame,
    write_frame,
)

logger = get_logger("execution.pool")

REPO_ROOT = Path(__file__).resolve().parents[2]

#: How often the supervisor re-checks a worker that has not spoken yet.
POLL_INTERVAL = 0.25
#: Grace given to ``terminate()`` before ``kill()`` is used.
TERMINATE_GRACE_SECONDS = 3.0
#: How long a dead process may keep delivering already-buffered frames.
EXIT_GRACE_SECONDS = 0.5
#: How long a freshly spawned worker may take to import its stack.
STARTUP_TIMEOUT_SECONDS = 60.0
REAPER_INTERVAL_SECONDS = 5.0


# Environment variables intentionally allowed into the untrusted parser
# process. Do not copy os.environ wholesale: the API may hold database URLs,
# signing keys, SMTP credentials or third-party API tokens.
_WORKER_BASE_ENV_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "TMPDIR",
        "TMP",
        "TEMP",
        "LANG",
        "LC_ALL",
        "TZ",
        "SYSTEMROOT",
        "WINDIR",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "PROGRAMDATA",
        "PATHEXT",
        "COMSPEC",
        "OMP_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "MKL_NUM_THREADS",
        "NUMEXPR_NUM_THREADS",
        "MALGUARD_WORKER_CWD",
    }
)

# Only settings used to parse files or locate read-only analysis assets cross
# the process boundary. DATABASE_URL, DATA_DIR, CORS, session settings and
# integration credentials are intentionally absent.
_WORKER_SETTING_ENV = {
    "env": "MALGUARD_ENV",
    "debug": "MALGUARD_DEBUG",
    "log_level": "MALGUARD_LOG_LEVEL",
    "upload_dir": "MALGUARD_UPLOAD_DIR",
    "model_dir": "MALGUARD_MODEL_DIR",
    "experimental_model_dir": "MALGUARD_EXPERIMENTAL_MODEL_DIR",
    "dataset_dir": "MALGUARD_DATASET_DIR",
    "max_upload_size_mb": "MALGUARD_MAX_UPLOAD_SIZE_MB",
    "max_archive_depth": "MALGUARD_MAX_ARCHIVE_DEPTH",
    "max_decompression_ratio": "MALGUARD_MAX_DECOMPRESSION_RATIO",
    "max_zip_central_directory_bytes": "MALGUARD_MAX_ZIP_CENTRAL_DIRECTORY_BYTES",
    "max_worker_memory_mb": "MALGUARD_MAX_WORKER_MEMORY_MB",
    "require_worker_seccomp": "MALGUARD_REQUIRE_WORKER_SECCOMP",
    "worker_os_sandbox_enabled": "MALGUARD_WORKER_OS_SANDBOX_ENABLED",
    "max_archive_entries": "MALGUARD_MAX_ARCHIVE_ENTRIES",
    "max_total_extracted_mb": "MALGUARD_MAX_TOTAL_EXTRACTED_MB",
    "archive_time_budget_seconds": "MALGUARD_ARCHIVE_TIME_BUDGET_SECONDS",
}


def build_worker_environment(
    parent_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a minimal environment for the untrusted analysis worker.

    The worker receives only required OS runtime variables and effective,
    non-secret parser settings. It never inherits API credentials or the API's
    signing key. A fresh worker-only key satisfies production Settings
    validation without granting the child the ability to forge API sessions
    or decrypt API-managed integration secrets.
    """
    source = os.environ if parent_env is None else parent_env
    result = {
        key: str(source[key])
        for key in _WORKER_BASE_ENV_KEYS
        if key in source and source[key] is not None
    }
    if not result.get("PATH"):
        result["PATH"] = os.defpath

    for setting_name, env_name in _WORKER_SETTING_ENV.items():
        value = getattr(settings, setting_name)
        result[env_name] = str(value).lower() if isinstance(value, bool) else str(value)

    result["MALGUARD_SECRET_KEY"] = secrets.token_urlsafe(48)
    result["MALGUARD_WORKER_PROCESS"] = "1"
    result["PYTHONUNBUFFERED"] = "1"
    result["PYTHONIOENCODING"] = "utf-8"
    return result


def _tree(pid: int) -> list[Any]:
    """``pid`` plus every descendant process.

    On Windows ``venv\\Scripts\\python.exe`` is a launcher that re-execs the
    base interpreter as a *child* and waits on it, so the process we spawned
    is neither the one doing the analysis nor the one holding its memory.
    Supervision therefore has to look at the whole tree, never just the handle
    :class:`subprocess.Popen` handed us.
    """
    try:
        import psutil

        parent = psutil.Process(pid)
        return [*parent.children(recursive=True), parent]
    except Exception:  # pragma: no cover - psutil optional / process gone
        return []


def _signal_tree(pid: int, action: str) -> bool:
    """Run ``terminate``/``kill`` on a whole process tree; ``False`` if we had
    no psutil handle and the caller must fall back to ``Popen``."""
    handles = _tree(pid)
    if not handles:
        return False
    for handle in handles:
        try:
            getattr(handle, action)()
        except Exception:  # pragma: no cover - already gone
            pass
    return True


def _rss_bytes(pid: int) -> int:
    """Resident bytes of a worker **and its children**.

    Raises RuntimeError if psutil is not available, since memory limiting
    is a required safety feature and cannot be silently disabled.
    """
    try:
        import psutil
    except ImportError as exc:
        raise RuntimeError(
            "psutil is required for worker memory supervision but is not installed. "
            "Install psutil>=5.9 or ensure it is in the environment."
        ) from exc

    try:
        process = psutil.Process(pid)
    except Exception:  # noqa: BLE001 - process may have exited mid-check
        # A vanished process has no resident memory to measure; its exit is
        # handled by the liveness check in ``_supervise``. Never turn a race
        # in the supervisor itself into an unhandled analysis error.
        return 0
    total = int(process.memory_info().rss)
    for child in process.children(recursive=True):
        try:
            total += int(child.memory_info().rss)
        except Exception:  # pragma: no cover - vanished mid-read
            pass
    return total


#: Frame type the pump emits when the stream itself could not be decoded.
_PROTOCOL_VIOLATION_FRAME = "__protocol_violation__"


def _pump(stream: Any, inbox: stdlib_queue.Queue) -> None:
    """Forward frames from a worker's stdout pipe until end of stream."""
    sentinel = None
    try:
        while True:
            frame = read_frame(stream)
            if frame is None:
                break
            inbox.put(frame)
    except Exception as exc:  # noqa: BLE001 - a broken pipe is a worker death
        logger.debug("worker frame pump stopped: %s", exc)
        # A stream that cannot be decoded is a protocol violation. Passing it
        # on as a plain EOF would report it as an unexplained crash.
        inbox.put(
            {
                "type": _PROTOCOL_VIOLATION_FRAME,
                "error": f"{type(exc).__name__}: {exc}",
            }
        )
    finally:
        inbox.put(sentinel)


def _drain_stderr(proc: subprocess.Popen[bytes], pid: int) -> None:
    try:
        # stderr is None on the class even with PIPE set; the guard is in the
        # `except` below because a worker with no stderr pipe is not a failure
        # worth reporting -- the output simply goes nowhere.
        stream = proc.stderr
        if stream is None:  # pragma: no cover
            return
        for raw in iter(stream.readline, b""):
            line = raw.decode("utf-8", "replace").rstrip()
            if line:
                logger.debug("worker[%s] %s", pid, line)
    except Exception:  # pragma: no cover
        pass


class _Worker:
    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc
        #: The framed-write channel, resolved once here. ``Popen.stdin`` is
        #: Optional on the class even when PIPE was requested, so every call
        #: site that reached through ``worker.proc.stdin`` had to narrow it
        #: again. Holding the narrowed stream means the type checker and the
        #: reader both see "this has a stdin or the worker was never built".
        if proc.stdin is None:  # pragma: no cover - guarded by the assert in _spawn
            raise ValueError("worker process has no stdin pipe")
        # IO[bytes], not BinaryIO: typeshed types Popen's streams as IO[Any]
        # even under Popen[bytes]. write_frame only needs the write methods, and
        # those are on IO, so this is the honest widening rather than a cast.
        self.stdin: IO[bytes] = proc.stdin
        self.pid = proc.pid
        self.spawned_at = time.monotonic()
        self.last_used = self.spawned_at
        self.busy = False
        self.analysis_id: str | None = None
        self.deadline: float | None = None
        self.dead_since: float | None = None
        self.inbox: stdlib_queue.Queue = stdlib_queue.Queue()


def _sandbox_command(
    command: list[str], env: dict[str, str], cwd: Path
) -> tuple[list[str], dict[str, str], Path]:
    """Wrap a worker in an unprivileged, read-only Bubblewrap namespace.

    The API data volume is hidden; only the current upload and optional
    retention sample directories are exposed, read-only. The worker receives
    no API credentials or database connection variables.
    """
    if not settings.worker_os_sandbox_enabled:
        return command, env, cwd
    if not sys.platform.startswith("linux"):
        raise WorkerUnavailable("the configured worker OS sandbox requires Linux")

    binary = shutil.which(settings.worker_sandbox_binary)
    if not binary:
        raise WorkerUnavailable(
            f"worker sandbox binary {settings.worker_sandbox_binary!r} is unavailable"
        )

    sensitive_words = (
        "secret",
        "password",
        "token",
        "api_key",
        "private_key",
        "database_url",
    )
    sandbox_env = {
        key: value
        for key, value in env.items()
        if not any(word in key.lower() for word in sensitive_words)
    }

    upload_source = str(settings.upload_path.expanduser().resolve())
    retention_source = str(settings.retention_path.expanduser().resolve())
    upload_target = "/tmp/malguard-uploads"
    retention_target = "/tmp/malguard-retention"

    args = [
        binary,
        "--die-with-parent",
        "--new-session",
        "--unshare-user",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-pid",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
        # Hide any Docker secrets or runtime credentials mounted under /run.
        "--tmpfs", "/run",
        "--dir", upload_target,
        "--ro-bind", upload_source, upload_target,
    ]

    env_file = REPO_ROOT / ".env"
    if env_file.is_file():
        # Settings loads an absolute .env path. Hide it so a worker import
        # cannot recover production DSNs or the secrets-encryption key.
        args.extend(["--ro-bind", "/dev/null", str(env_file)])

    if Path(retention_source).is_dir():
        args.extend([
            "--dir", retention_target,
            "--ro-bind", retention_source, retention_target,
        ])
        sandbox_env["MALGUARD_RETENTION_DIR"] = retention_target
    else:
        sandbox_env["MALGUARD_RETENTION_DIR"] = "/tmp/no-retention"
        args.extend(["--dir", "/tmp/no-retention"])

    args.extend([
        # Hide credentials, databases, sessions, API tokens, reports and all
        # other mutable records after the read-only sample bind.
        "--tmpfs", "/srv/data",
        "--dir", "/tmp/malguard-worker-data",
        # Data/model/dataset volumes are never writable from an analysis worker.
        "--ro-bind-try", "/srv/datasets", "/srv/datasets",
        "--ro-bind-try", "/srv/models", "/srv/models",
        "--ro-bind-try", "/srv/experiments", "/srv/experiments",
        "--setenv", "HOME", "/tmp",
        "--setenv", "MALGUARD_DATA_DIR", "/tmp/malguard-worker-data",
        "--setenv", "MALGUARD_UPLOAD_DIR", upload_target,
        "--setenv", "MALGUARD_LOG_FILE", "/tmp/malguard-worker.log",
        # Keep the sandbox flag true: Settings validates it in production.
        # The worker role does not create another WorkerPool, so there is no
        # recursive Bubblewrap launch.
        "--setenv", "MALGUARD_SECRET_KEY", secrets.token_urlsafe(48),
        "--setenv", "MALGUARD_WORKER_OS_SANDBOX_ENABLED", "true",
        "--setenv", "MALGUARD_WORKER_UPLOAD_SOURCE", upload_source,
        "--setenv", "MALGUARD_WORKER_UPLOAD_TARGET", upload_target,
        "--setenv", "MALGUARD_WORKER_RETENTION_SOURCE", retention_source,
        "--setenv", "MALGUARD_WORKER_RETENTION_TARGET", retention_target,
        "--setenv", "PYTHONUNBUFFERED", "1",
        "--setenv", "PYTHONPATH", env.get("PYTHONPATH", str(REPO_ROOT)),
        "--setenv", "PATH", f"{sys.prefix}/bin:/usr/bin:/bin",
        "--chdir", str(cwd),
        "--cap-drop", "ALL",
        "--",
        *command,
    ])
    return args, sandbox_env, cwd


def _validate_sandbox_storage_paths() -> None:
    """Ensure the worker's private application state is hidden by the sandbox.

    Bubblewrap masks /srv/data. If the API stores its database or credential
    stores elsewhere, the worker's read-only root bind would still expose them.
    """
    sandbox_data_root = Path("/srv/data").resolve()

    def require_private_path_under_root(setting_name: str, raw_path: Path) -> None:
        path = raw_path.expanduser()
        if not path.is_absolute():
            path = REPO_ROOT / path
        try:
            path.resolve().relative_to(sandbox_data_root)
        except ValueError as exc:
            raise RuntimeError(
                f"worker sandbox requires {setting_name} to resolve under /srv/data"
            ) from exc

    require_private_path_under_root("MalGuard data storage", settings.data_path)
    require_private_path_under_root("MALGUARD_UPLOAD_DIR", settings.upload_path)
    require_private_path_under_root("MALGUARD_QUARANTINE_DIR", settings.quarantine_path)
    require_private_path_under_root("MALGUARD_RETENTION_DIR", settings.retention_path)
    require_private_path_under_root("MALGUARD_REPORT_DIR", settings.report_path)
    require_private_path_under_root("MALGUARD_LOG_FILE", Path(settings.log_file))

    from config.database import resolve_database

    database = resolve_database(settings=settings)
    if database.path is not None:
        try:
            database.path.resolve().relative_to(sandbox_data_root)
        except ValueError as exc:
            raise RuntimeError(
                "worker sandbox requires the SQLite database file under /srv/data; "
                "set MALGUARD_DATABASE_URL to a file inside that directory or "
                "leave it unset to use MALGUARD_DATA_DIR"
            ) from exc


def _verify_sandbox_available() -> None:
    """Fail closed before accepting work if the configured sandbox is unusable."""
    if settings.env == "production" and sys.platform.startswith("linux"):
        if not settings.worker_os_sandbox_enabled:
            raise RuntimeError(
                "Linux production requires MALGUARD_WORKER_OS_SANDBOX_ENABLED=true"
            )
    if not settings.worker_os_sandbox_enabled:
        return
    if not sys.platform.startswith("linux"):
        raise RuntimeError("the worker OS sandbox is available only on Linux")

    _validate_sandbox_storage_paths()

    binary = shutil.which(settings.worker_sandbox_binary)
    if not binary:
        raise RuntimeError(
            f"required worker sandbox binary {settings.worker_sandbox_binary!r} not found"
        )
    probe = [
        binary,
        "--unshare-user",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-pid",
        # Bind the full runtime root so the dynamic loader and shared libraries
        # remain available to the Python preflight inside the namespace.
        "--ro-bind", "/", "/",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--",
        sys.executable,
        "-c",
        "pass",
    ]
    try:
        completed = subprocess.run(
            probe,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"worker OS sandbox preflight failed: {exc}") from exc
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", "replace")[-1000:]
        raise RuntimeError(f"worker OS sandbox is unavailable: {detail}")


class WorkerPool:
    def __init__(
        self,
        *,
        max_workers: int | None = None,
        timeout_seconds: float | None = None,
        memory_limit_bytes: int | None = None,
        startup_timeout_seconds: float = STARTUP_TIMEOUT_SECONDS,
        command: list[str] | None = None,
    ) -> None:
        self._max_workers_override = max_workers
        self._timeout_override = timeout_seconds
        self._memory_override = memory_limit_bytes
        self._startup_timeout = startup_timeout_seconds
        #: Override the worker argv. Only tests use this, to run a worker that
        #: hangs or crashes on demand instead of trying to build such a file.
        self.command = command

        self._cond = threading.Condition()
        self._workers: list[_Worker] = []
        self._running = False
        self._jobs_started = 0
        self._jobs_completed = 0
        self._jobs_failed = 0
        self._terminations = 0
        self._spawn_count = 0
        #: A spawn in progress owns a capacity slot without holding the pool
        #: condition, so a slow worker startup cannot block other callers.
        self._spawning = False
        self._reaper: threading.Thread | None = None

    # ------------------------------------------------------------------ config

    @property
    def max_workers(self) -> int:
        return max(1, self._max_workers_override or settings.max_concurrent_analyses)

    @property
    def timeout_seconds(self) -> float:
        if self._timeout_override is not None:
            return float(self._timeout_override)
        return float(settings.analysis_timeout_seconds)

    @property
    def memory_limit_bytes(self) -> int:
        if self._memory_override is not None:
            return int(self._memory_override)
        return int(settings.max_worker_memory_bytes)

    @property
    def worker_command(self) -> list[str]:
        if getattr(sys, "frozen", False):
            # Frozen builds have no `-m`; the packaged backend executable
            # re-enters its worker role through this flag instead.
            return [sys.executable, "--malguard-worker"]
        return [sys.executable, "-u", "-m", "malguard.execution.worker"]

    # ------------------------------------------------------------- lifecycle

    def start(self) -> None:
        with self._cond:
            if self._running:
                return
        # Preflight before marking the pool running or creating its reaper.
        # A production deployment must never fall back to unsandboxed parsing.
        _verify_sandbox_available()
        with self._cond:
            if self._running:
                return
            self._running = True
            if self._reaper is None or not self._reaper.is_alive():
                self._reaper = threading.Thread(
                    target=self._reap_loop, name="malguard-worker-reaper", daemon=True
                )
                self._reaper.start()
        logger.info(
            "analysis worker pool armed (max_workers=%d, timeout=%.0fs, memory<=%dMB)",
            self.max_workers,
            self.timeout_seconds,
            self.memory_limit_bytes // (1024 * 1024),
        )

    def shutdown(self, timeout: float = 10.0) -> None:
        with self._cond:
            self._running = False
            workers = list(self._workers)
            self._workers.clear()
            self._cond.notify_all()

        for worker in workers:
            try:
                write_frame(worker.stdin, {"op": "shutdown"})
            except Exception:  # pragma: no cover - pipe already gone
                pass

        deadline = time.monotonic() + timeout
        for worker in workers:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                worker.proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                self._force_stop(worker)

        logger.info("analysis worker pool stopped (%d worker(s) reclaimed)", len(workers))

    def _reap_loop(self) -> None:
        while True:
            time.sleep(REAPER_INTERVAL_SECONDS)
            with self._cond:
                if not self._running:
                    return
                idle_timeout = settings.worker_idle_timeout_seconds
                if not self._workers or any(w.busy for w in self._workers):
                    continue
                now = time.monotonic()
                if now - max(w.last_used for w in self._workers) < idle_timeout:
                    continue
                victims = list(self._workers)
                self._workers.clear()
                self._cond.notify_all()
            for worker in victims:
                logger.debug("reaping idle worker pid=%s", worker.pid)
                self._force_stop(worker)

    # --------------------------------------------------------------- spawning

    def _spawn(self) -> _Worker:
        env = build_worker_environment()
        if getattr(sys, "frozen", False):
            # Frozen: the executable's directory is the bundle root; there is
            # no source tree to prepend to PYTHONPATH.
            repo_root = Path(sys.executable).resolve().parent
            cwd = Path(os.environ.get("MALGUARD_WORKER_CWD", repo_root))
        else:
            repo_root = REPO_ROOT
            src_root = str(REPO_ROOT / "src")
            # Never inherit an arbitrary PYTHONPATH from the API environment.
            # The worker imports only this checkout and its installed packages.
            env["PYTHONPATH"] = os.pathsep.join([str(repo_root), src_root])
            cwd = REPO_ROOT
        command, env, cwd = _sandbox_command(
            self.command or self.worker_command, env, cwd
        )
        # Popen[bytes] rather than bare Popen: the unparameterised form defaults
        # its streams to Any-ish types that will not match write_frame's
        # BinaryIO, and stdin is Optional on the class even though PIPE was just
        # passed. The assertion documents the second point -- if this ever fires,
        # the stream plumbing changed and the framed writes below are no longer
        # guaranteed to have a destination.
        proc: subprocess.Popen[bytes] = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd),
            env=env,
        )
        assert proc.stdin is not None  # noqa: S101 - PIPE was requested above
        worker = _Worker(proc)
        threading.Thread(
            target=_pump, args=(proc.stdout, worker.inbox), daemon=True,
            name=f"malguard-worker-read-{proc.pid}",
        ).start()
        threading.Thread(
            target=_drain_stderr, args=(proc, proc.pid), daemon=True,
            name=f"malguard-worker-log-{proc.pid}",
        ).start()

        try:
            frame = worker.inbox.get(timeout=self._startup_timeout)
        except stdlib_queue.Empty as exc:
            self._force_stop(worker)
            raise WorkerUnavailable("worker did not report ready in time") from exc

        if frame is None or frame.get("type") != "ready":
            self._force_stop(worker)
            detail = frame.get("error") if isinstance(frame, dict) else "end of stream"
            raise WorkerUnavailable(f"worker failed to start: {detail}")

        with self._cond:
            self._spawn_count += 1
        logger.debug("spawned analysis worker pid=%s", proc.pid)
        return worker

    def _acquire(self, timeout: float) -> _Worker:
        with self._cond:
            if not self._running:
                raise WorkerUnavailable("the analysis pool is not running")
            limit = self.max_workers
            wait_until = time.monotonic() + timeout
            while True:
                if not self._running:
                    raise WorkerUnavailable("the analysis pool is not running")
                for worker in self._workers:
                    if not worker.busy:
                        worker.busy = True
                        worker.dead_since = None
                        self._jobs_started += 1
                        return worker
                if len(self._workers) < limit and not self._spawning:
                    self._spawning = True
                    # Spawn outside the condition: Popen + the ready handshake
                    # can take a second, and holding the lock that whole time
                    # stalls every other analysis and the idle reaper.
                    self._cond.release()
                    try:
                        worker = self._spawn()
                    finally:
                        self._cond.acquire()
                        self._spawning = False
                        self._cond.notify_all()
                    worker.busy = True
                    worker.dead_since = None
                    self._jobs_started += 1
                    self._workers.append(worker)
                    return worker
                remaining = wait_until - time.monotonic()
                if remaining <= 0:
                    raise WorkerUnavailable(
                        f"no worker became free within {timeout:.0f}s "
                        f"({len(self._workers)}/{limit} busy)"
                    )
                self._cond.wait(timeout=min(remaining, POLL_INTERVAL))

    def _release(self, worker: _Worker) -> None:
        with self._cond:
            if worker.proc.poll() is None:
                worker.busy = False
                worker.analysis_id = None
                worker.deadline = None
                worker.dead_since = None
                worker.last_used = time.monotonic()
                self._jobs_completed += 1
            elif worker in self._workers:
                self._workers.remove(worker)
                self._jobs_completed += 1
            self._cond.notify_all()

    # ----------------------------------------------------------- supervision

    def _force_stop(self, worker: _Worker) -> None:
        proc = worker.proc
        try:
            if proc.poll() is None:
                if not _signal_tree(proc.pid, "terminate"):
                    proc.terminate()
                try:
                    proc.wait(timeout=TERMINATE_GRACE_SECONDS)
                except subprocess.TimeoutExpired:
                    if not _signal_tree(proc.pid, "kill"):
                        proc.kill()
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:  # pragma: no cover
                        logger.error("worker pid=%s refused to die", worker.pid)
        except Exception as exc:  # pragma: no cover
            logger.warning("stopping worker pid=%s failed: %s", worker.pid, exc)
        finally:
            for name in ("stdin", "stdout", "stderr"):
                handle = getattr(proc, name, None)
                if handle is not None:
                    try:
                        handle.close()
                    except Exception:  # pragma: no cover
                        pass

    def _kill(self, worker: _Worker, reason: str) -> None:
        logger.warning(
            "terminating analysis worker pid=%s (%s)", worker.pid, reason
        )
        with self._cond:
            self._terminations += 1
            if worker in self._workers:
                self._workers.remove(worker)
            self._cond.notify_all()
        self._force_stop(worker)

    def _failure(
        self,
        worker: _Worker,
        kind: str,
        message: str,
        started: float,
        stages: list[str] | None = None,
    ) -> WorkerOutcome:
        self._kill(worker, message)
        with self._cond:
            self._jobs_failed += 1
        return WorkerOutcome(
            ok=False,
            state=kind,
            error=message,
            error_kind=kind,
            elapsed_seconds=time.monotonic() - started,
            worker_pid=worker.pid,
            # Evidence observed before the failure stays with the failure:
            # a timeout after a completed extraction still reports that the
            # extraction stage ran, instead of discarding the timeline.
            stages=list(stages) if stages else [],
        )

    def _supervise(
        self, worker: _Worker, started: float, stages: list[str] | None = None
    ) -> WorkerOutcome | None:
        """Check one worker's deadline, RSS and liveness.

        Called both while the worker is silent and as frames arrive: a worker
        that streams stages forever must not evade the wall-clock and memory
        caps. Returns a failure if it must be terminated; ``None`` means the
        job may continue.
        """
        now = time.monotonic()
        timeout = self.timeout_seconds
        if worker.deadline is not None and now > worker.deadline:
            return self._failure(
                worker,
                "timeout",
                f"Analysis timed out after {timeout:.0f}s and the worker was terminated",
                started,
                stages,
            )

        limit = self.memory_limit_bytes
        try:
            rss = _rss_bytes(worker.pid)
        except RuntimeError as exc:
            logger.error("Memory supervision unavailable: %s", exc)
            return self._failure(
                worker,
                "memory_supervision_unavailable",
                f"Worker memory supervision failed: {exc}",
                started,
                stages,
            )
        if rss > limit:
            return self._failure(
                worker,
                "memory",
                f"Analysis worker exceeded the {limit // (1024 * 1024)} MB memory "
                f"limit ({rss // (1024 * 1024)} MB) and was terminated",
                started,
                stages,
            )

        if worker.proc.poll() is not None:
            if worker.dead_since is None:
                worker.dead_since = now
            elif now - worker.dead_since > EXIT_GRACE_SECONDS:
                return self._failure(
                    worker,
                    "crash",
                    "Analysis worker exited before reporting a result "
                    f"(exit code {worker.proc.returncode})",
                    started,
                    stages,
                )
        else:
            worker.dead_since = None
        return None

    # --------------------------------------------------------------- jobs

    def _frame_identity_failure(
        self,
        frame: dict[str, Any],
        worker: _Worker,
        job: AnalysisJob,
        started: float,
        stages: list[str] | None = None,
    ) -> WorkerOutcome | None:
        """Validate one worker frame's identity echo (M15 WS-B).

        Every job-bound frame the worker emits now echoes the ``analysis_id``
        of the job it was dispatched with. Three cases, each with its own
        honest handling:

        * the echo **matches** the dispatched job -- the frame belongs to
          this execution; proceed;
        * the echo is **absent** -- a legacy frame shape from a worker
          produced before M15. Accepted as before: refusing it would break
          the frame protocol for no integrity gain, since only a corrupted
          stream can produce a mismatch and absence carries no contradiction;
        * the echo **disagrees** -- the frame claims to belong to a
          *different* execution. A frame stream that carries another
          execution's payload can no longer be trusted for anything else in
          it, so the worker is terminated (the same discipline as a crash)
          and the outcome is classified ``identity_mismatch``: the failure
          is about identity, in a way ``crash`` and ``timeout`` are not.

        The contradiction itself is reported by ids in the operator log
        only; the returned outcome's error text names the *kind* of
        contradiction without echoing the other execution's identifier, so
        the failing record does not carry a foreign identity value.
        """
        echo = frame.get("analysis_id")
        if echo is None:
            return None  # legacy frame shape; accepted (see docstring)
        if echo == job.analysis_id:
            return None
        detail = (
            f"worker frame bound to analysis '{echo}' while executing "
            f"'{job.analysis_id}'; the worker was terminated because a "
            "frame stream carrying another execution's payload cannot be "
            "trusted for the rest of this job"
        )
        logger.warning(
            "identity mismatch on analysis %s (worker pid=%s): %s",
            job.analysis_id,
            worker.pid,
            detail,
        )
        return self._failure(
            worker,
            "identity_mismatch",
            "Worker reported a frame for a different analysis; terminated",
            started,
            stages,
        )

    def _protocol_failure(
        self,
        worker: _Worker,
        message: str,
        started: float,
        stages: list[str] | None = None,
    ) -> WorkerOutcome:
        """Terminate a worker whose frame stream cannot be trusted.

        The stream is a single ordered protocol. Once a frame is unreadable,
        carries an unknown type, or contradicts its own explicit state, every
        later frame is suspect too, so the worker is stopped and the run ends
        in ``protocol_error`` rather than being guessed at.
        """
        logger.warning(
            "worker protocol violation on analysis %s (pid=%s): %s",
            worker.analysis_id,
            worker.pid,
            message,
        )
        return self._failure(
            worker,
            WORKER_STATE_PROTOCOL_ERROR,
            f"Worker protocol violation: {message}",
            started,
            stages,
        )

    def run_job(
        self,
        job: AnalysisJob,
        on_stage: Callable[[str], None] | None = None,
        *,
        op: str = "run",
        enrich: bool = False,
    ) -> WorkerOutcome:
        """Run one job in a worker process. Blocking; call from a thread.

        ``op`` and ``enrich`` extend the framed dispatch without changing the
        worker's result schema. Worker-produced enrichment is attached to the
        returned :class:`WorkerOutcome` as ``enrichment`` when present.
        """
        started = time.monotonic()
        yara_snapshot: dict[str, Any] | None = None
        if enrich and op == "run":
            try:
                from malguard.security_intelligence.yara.worker import (
                    build_yara_ruleset_snapshot,
                )

                yara_snapshot = build_yara_ruleset_snapshot()
            except Exception as exc:  # noqa: BLE001 - report the YARA engine failure explicitly
                yara_snapshot = {
                    "status": "error",
                    "error": f"active YARA ruleset snapshot unavailable ({type(exc).__name__})",
                    "rules": [],
                }
        try:
            worker = self._acquire(timeout=self.timeout_seconds)
        except WorkerUnavailable as exc:
            with self._cond:
                self._jobs_failed += 1
            return WorkerOutcome(
                ok=False,
                state=WORKER_STATE_UNAVAILABLE,
                error=str(exc),
                error_kind="unavailable",
                elapsed_seconds=time.monotonic() - started,
            )

        worker.analysis_id = job.analysis_id
        worker.deadline = time.monotonic() + self.timeout_seconds
        stages: list[str] = []

        dispatch: dict[str, Any] = {"op": op, "job": job.to_payload()}
        if enrich:
            dispatch["enrich"] = True
            dispatch["yara_snapshot"] = yara_snapshot
        try:
            write_frame(worker.stdin, dispatch)
        except Exception as exc:
            return self._failure(
                worker,
                "crash",
                f"Could not dispatch the job to the analysis worker: {exc}",
                started,
                stages,
            )

        while True:
            try:
                frame = worker.inbox.get(timeout=POLL_INTERVAL)
            except stdlib_queue.Empty:
                failure = self._supervise(worker, started, stages)
                if failure is not None:
                    return failure
                continue

            if frame is None:
                return self._failure(
                    worker,
                    "crash",
                    "Analysis worker closed its output before reporting a result",
                    started,
                    stages,
                )

            worker.dead_since = None
            # A chatty worker is not an exempt worker: re-check the caps as
            # frames arrive instead of only in the gap between them.
            failure = self._supervise(worker, started, stages)
            if failure is not None:
                return failure

            kind = frame.get("type")
            if kind == "stage":
                mismatch = self._frame_identity_failure(
                    frame, worker, job, started, stages
                )
                if mismatch is not None:
                    return mismatch
                stage = frame.get("stage")
                if isinstance(stage, str):
                    stages.append(stage)
                    if on_stage is not None:
                        try:
                            on_stage(stage)
                        except Exception:  # pragma: no cover - callback is best effort
                            logger.exception("stage callback failed for %s", job.analysis_id)
                continue

            if kind == _PROTOCOL_VIOLATION_FRAME:
                detail = frame.get("error")
                return self._protocol_failure(
                    worker,
                    f"unreadable result stream: {detail}" if detail else "unreadable result stream",
                    started,
                    stages,
                )

            if kind == "result":
                mismatch = self._frame_identity_failure(
                    frame, worker, job, started, stages
                )
                if mismatch is not None:
                    return mismatch
                try:
                    state, worker_kind = interpret_result_frame(frame)
                except ValueError as exc:
                    return self._protocol_failure(worker, str(exc), started, stages)
                error = frame.get("error")
                structural = frame.get("structural")
                extraction = frame.get("extraction")
                worker_traceback = frame.get("traceback")
                if state != WORKER_STATE_OK and worker_traceback:
                    # Internal diagnostic only: a worker's own traceback is
                    # never surfaced to users; it lands in the operator log at
                    # debug level and in no API surface.
                    logger.debug(
                        "worker traceback for %s:\n%s", job.analysis_id, worker_traceback
                    )
                self._release(worker)
                outcome = WorkerOutcome(
                    ok=state == WORKER_STATE_OK,
                    state=state,
                    features=(
                        dict(frame.get("features") or {})
                        if state == WORKER_STATE_OK
                        else {}
                    ),
                    stages=stages,
                    error=None if state == WORKER_STATE_OK else (str(error) or "analysis failed"),
                    # The worker's own classification (M11 WS-D) is honest
                    # and finer-grained than a generic "analysis"; fall
                    # back only when it is absent or unusable.
                    error_kind=worker_kind,
                    elapsed_seconds=time.monotonic() - started,
                    worker_pid=worker.pid,
                    structural=structural if isinstance(structural, dict) else None,
                    extraction=extraction if isinstance(extraction, dict) else None,
                    authenticode=(
                        frame.get("authenticode")
                        if isinstance(frame.get("authenticode"), dict)
                        else None
                    ),
                    pe_indicators=(
                        frame.get("pe_indicators")
                        if isinstance(frame.get("pe_indicators"), dict)
                        else None
                    ),
                    enrichment=(
                        frame.get("enrichment")
                        if isinstance(frame.get("enrichment"), dict)
                        else None
                    ),
                )
                return outcome

            return self._protocol_failure(
                worker,
                f"unknown frame type {kind!r}",
                started,
                stages,
            )

    # ------------------------------------------------------------------ stats

    def stats(self) -> dict[str, Any]:
        with self._cond:
            workers = list(self._workers)
        return {
            "running": self._running,
            "max_workers": self.max_workers,
            "workers": len(workers),
            "busy": sum(1 for w in workers if w.busy),
            "worker_pids": [w.pid for w in workers],
            "jobs_started": self._jobs_started,
            "jobs_completed": self._jobs_completed,
            "jobs_failed": self._jobs_failed,
            "terminations": self._terminations,
            "spawns": self._spawn_count,
            "timeout_seconds": self.timeout_seconds,
            "memory_limit_mb": self.memory_limit_bytes // (1024 * 1024),
        }


analysis_pool = WorkerPool()
