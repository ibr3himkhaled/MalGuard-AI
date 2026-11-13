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
"""

from __future__ import annotations

import os
import queue as stdlib_queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import IO, Any, Callable

from config.settings import settings
from malguard.common.utils.logger import get_logger
from malguard.core.exceptions import WorkerUnavailable
from malguard.execution.contracts import (
    AnalysisJob,
    WorkerOutcome,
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


def _rss_bytes(pid: int) -> int | None:
    """Resident bytes of a worker **and its children**, or ``None``."""
    try:
        import psutil

        process = psutil.Process(pid)
        total = int(process.memory_info().rss)
        for child in process.children(recursive=True):
            try:
                total += int(child.memory_info().rss)
            except Exception:  # pragma: no cover - vanished mid-read
                pass
        return total
    except Exception:  # pragma: no cover - psutil optional / process gone
        return None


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
        return [sys.executable, "-u", "-m", "malguard.execution.worker"]

    # ------------------------------------------------------------- lifecycle

    def start(self) -> None:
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
        env = os.environ.copy()
        existing = env.get("PYTHONPATH")
        repo_root = str(REPO_ROOT)
        src_root = str(REPO_ROOT / "src")
        new_path = os.pathsep.join([repo_root, src_root] + ([existing] if existing else []))
        env["PYTHONPATH"] = new_path
        env["PYTHONUNBUFFERED"] = "1"

        # Popen[bytes] rather than bare Popen: the unparameterised form defaults
        # its streams to Any-ish types that will not match write_frame's
        # BinaryIO, and stdin is Optional on the class even though PIPE was just
        # passed. The assertion documents the second point -- if this ever fires,
        # the stream plumbing changed and the framed writes below are no longer
        # guaranteed to have a destination.
        proc: subprocess.Popen[bytes] = subprocess.Popen(
            self.command or self.worker_command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(REPO_ROOT),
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
                if len(self._workers) < limit:
                    try:
                        worker = self._spawn()
                    except WorkerUnavailable:
                        raise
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
        """Called only while the worker is silent. Returns a failure if it must
        be terminated; ``None`` means keep waiting."""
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
        rss = _rss_bytes(worker.pid)
        if rss is not None and rss > limit:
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

    def run_job(
        self,
        job: AnalysisJob,
        on_stage: Callable[[str], None] | None = None,
    ) -> WorkerOutcome:
        """Run one job in a worker process. Blocking; call from a thread."""
        started = time.monotonic()
        try:
            worker = self._acquire(timeout=self.timeout_seconds)
        except WorkerUnavailable as exc:
            with self._cond:
                self._jobs_failed += 1
            return WorkerOutcome(
                ok=False,
                error=str(exc),
                error_kind="unavailable",
                elapsed_seconds=time.monotonic() - started,
            )

        worker.analysis_id = job.analysis_id
        worker.deadline = time.monotonic() + self.timeout_seconds
        stages: list[str] = []

        try:
            write_frame(
                worker.stdin,
                {"op": "run", "job": job.to_payload()},
            )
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

            worker.dead_since = None
            if frame is None:
                return self._failure(
                    worker,
                    "crash",
                    "Analysis worker closed its output before reporting a result",
                    started,
                    stages,
                )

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

            if kind == "result":
                mismatch = self._frame_identity_failure(
                    frame, worker, job, started, stages
                )
                if mismatch is not None:
                    return mismatch
                ok = bool(frame.get("ok"))
                error = frame.get("error")
                structural = frame.get("structural")
                extraction = frame.get("extraction")
                worker_kind = frame.get("error_kind")
                worker_traceback = frame.get("traceback")
                if not ok and worker_traceback:
                    # Internal diagnostic only: a worker's own traceback is
                    # never surfaced to users; it lands in the operator log at
                    # debug level and in no API surface.
                    logger.debug(
                        "worker traceback for %s:\n%s", job.analysis_id, worker_traceback
                    )
                self._release(worker)
                return WorkerOutcome(
                    ok=ok,
                    features=dict(frame.get("features") or {}),
                    stages=stages,
                    error=None if ok else (str(error) or "analysis failed"),
                    # The worker's own classification (M11 WS-D) is honest
                    # and finer-grained than a generic "analysis"; fall
                    # back only when it is absent or unusable.
                    error_kind=(
                        worker_kind
                        if isinstance(worker_kind, str) and worker_kind
                        else ("analysis" if not ok else None)
                    ),
                    elapsed_seconds=time.monotonic() - started,
                    worker_pid=worker.pid,
                    structural=structural if isinstance(structural, dict) else None,
                    extraction=extraction if isinstance(extraction, dict) else None,
                )

            logger.debug("ignoring unknown frame type %r from worker", kind)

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
