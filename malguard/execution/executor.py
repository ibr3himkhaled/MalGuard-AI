"""Bounded, asynchronous orchestration of analysis jobs.

The API process keeps everything that is cheap and central -- status
transitions, ML inference through the single
:class:`malguard.ml.inference.InferenceService`, risk scoring and history
persistence -- while the expensive, untrusted parsing is delegated to a
supervised worker process (see :mod:`malguard.execution.pool`).

Only this module submits work to the pool, so there is exactly one place where
the bounded queue is enforced and exactly one place where an analysis can
leave ``queued``.

The blocking pipeline runs on a dedicated relay thread pool rather than on the
event loop or on ``asyncio``'s default executor. That matters for two reasons:
the event loop stays responsive (defect C6), and history writes, upload cleanup
and capacity release still happen if the event loop goes away while a job is
in flight -- a leaked reservation would otherwise wedge the queue.
"""

from __future__ import annotations

import asyncio
import queue
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config.settings import settings
from malguard.api.analysis_store import analysis_store
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult
from malguard.common.utils.logger import get_logger
from malguard.core.events import event_bus
from malguard.core.exceptions import QueueAtCapacity
from malguard.core.task_queue import task_queue
from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.pool import WorkerPool, analysis_pool
from malguard.ml.inference import InferenceService, UnsupportedFileType
from malguard.ml.pe_subtypes import detect_pe_subtype
from malguard.ml.schema import FeatureSchemaMismatch
from malguard.risk.engine import risk_engine
from malguard.risk.explainer import risk_explainer

logger = get_logger("execution.executor")

#: Hard upper bound on relay threads. Real analysis concurrency is governed by
#: :meth:`AnalysisExecutor.reserve`, which is capped by
#: ``settings.max_concurrent_analyses + settings.max_queued_analyses``.
MAX_RELAY_THREADS = 64

#: How often the event loop picks up stage events emitted by a worker.
STAGE_DRAIN_INTERVAL = 0.02


def cleanup_upload(path: Path) -> None:
    """Best-effort removal of an uploaded file. Never raises."""
    try:
        if path.exists():
            path.unlink()
        logger.debug("Cleaned up %s", path)
    except Exception:
        logger.warning("Failed to delete %s", path)


@dataclass(frozen=True)
class JobContext:
    safe_name: str
    file_hash: str
    size: int
    started_at: datetime


class AnalysisExecutor:
    def __init__(self, pool: WorkerPool | None = None) -> None:
        self._pool = pool or analysis_pool
        self._lock = threading.Lock()
        self._in_flight = 0
        self._relay = ThreadPoolExecutor(
            max_workers=MAX_RELAY_THREADS, thread_name_prefix="malguard-relay"
        )
        self.inference_service = InferenceService()

    # ------------------------------------------------------------- capacity

    @property
    def capacity(self) -> int:
        workers = max(1, settings.max_concurrent_analyses)
        queued = max(0, settings.max_queued_analyses)
        return workers + queued

    @property
    def in_flight(self) -> int:
        with self._lock:
            return self._in_flight

    def reserve(self) -> None:
        """Claim a slot. Raises :class:`QueueAtCapacity` when the queue is full."""
        with self._lock:
            if self._in_flight >= self.capacity:
                raise QueueAtCapacity(self._in_flight, self.capacity)
            self._in_flight += 1

    def release(self) -> None:
        with self._lock:
            if self._in_flight > 0:
                self._in_flight -= 1

    async def wait_idle(self, timeout: float = 30.0) -> bool:
        """Wait, bounded, for every reserved job to reach a terminal state.

        Called during application shutdown, and *before* the database engine is
        disposed. The ordering matters: a job that is mid-write when the engine
        is disposed is a job whose result may be lost or written through a pool
        that is being torn down, and on Windows it also leaves the database file
        locked, which stops the file from being removed or replaced.

        Bounded rather than unbounded on purpose -- a wedged sample must not be
        able to stop the process from exiting. Returns whether the executor
        actually went idle, so the caller can disclose it rather than assume it.
        """
        deadline = time.monotonic() + timeout
        while self.in_flight > 0:
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(0.05)
        return True

    # -------------------------------------------------------------- dispatch

    def launch(self, job: AnalysisJob, context: JobContext) -> asyncio.Task:
        """Schedule ``job``. ``reserve()`` must already have been called."""
        return asyncio.get_running_loop().create_task(
            self._run(job, context), name=f"analysis:{job.analysis_id}"
        )

    async def _run(self, job: AnalysisJob, context: JobContext) -> None:
        """Publish the lifecycle start, then relay the blocking pipeline.

        Stage events are drained from a thread-safe queue so that no coroutine
        is ever created off the event loop.
        """
        topic = f"analysis:{job.analysis_id}"
        stages: queue.SimpleQueue[dict[str, Any]] = queue.SimpleQueue()

        try:
            await task_queue.start_task(job.analysis_id)
            analysis_store.set_status(job.analysis_id, AnalysisStatus.PROCESSING.value)
            await event_bus.publish(
                topic,
                {"event": "started", "status": "processing", "analysis_id": job.analysis_id},
            )
            future = self._relay.submit(self._execute, job, context, stages)
        except BaseException:
            self.release()
            await asyncio.get_running_loop().run_in_executor(
                self._relay, cleanup_upload, Path(job.storage_path)
            )
            raise

        payload_future = asyncio.wrap_future(future)
        while True:
            await self._drain_stages(topic, stages)
            done, _ = await asyncio.wait({payload_future}, timeout=STAGE_DRAIN_INTERVAL)
            if done:
                break
        await self._drain_stages(topic, stages)

        payload = payload_future.result()
        if payload.get("status") == AnalysisStatus.COMPLETED.value:
            await task_queue.complete_task(job.analysis_id)
        else:
            await task_queue.fail_task(job.analysis_id)
        await event_bus.publish(topic, payload)

    async def _drain_stages(self, topic: str, stages: queue.SimpleQueue[dict[str, Any]]) -> None:
        while True:
            try:
                payload = stages.get_nowait()
            except queue.Empty:
                return
            try:
                await event_bus.publish(topic, payload)
            except Exception:  # pragma: no cover - bus is in-process only
                logger.debug("stage event dropped for %s", topic)

    # ------------------------------------------------------------- pipeline

    def _execute(
        self,
        job: AnalysisJob,
        context: JobContext,
        stages: queue.SimpleQueue[dict[str, Any]],
    ) -> dict[str, Any]:
        """Blocking analysis pipeline. Never raises; always releases capacity."""
        try:
            return self._analyze(job, context, stages)
        except Exception as exc:  # noqa: BLE001 - one job must never kill a thread
            logger.exception("Analysis %s failed", job.analysis_id)
            payload = {
                "event": "done",
                "status": AnalysisStatus.FAILED.value,
                "analysis_id": job.analysis_id,
                "error": str(exc) or type(exc).__name__,
            }
            try:
                analysis_store.save(job.analysis_id, self._failed_result(job, context, exc))
            except Exception:  # pragma: no cover - history write itself failed
                logger.exception("could not persist failure for %s", job.analysis_id)
            return payload
        finally:
            cleanup_upload(Path(job.storage_path))
            self.release()

    def _analyze(
        self,
        job: AnalysisJob,
        context: JobContext,
        stages: queue.SimpleQueue[dict[str, Any]],
    ) -> dict[str, Any]:
        outcome = self._pool.run_job(job, self._stage_collector(stages))
        features = self._require_features(outcome, job)

        ml_result, ml_error = self._predict(features, job.file_type, job.file_name)
        pe_subtype = self._pe_subtype(features, job.file_type)
        stages.put({"event": "stage", "stage": "ml_prediction"})

        risk_result, explanation = self._score(features, ml_result)
        stages.put({"event": "stage", "stage": "risk_assessment"})

        analysis_store.save(
            job.analysis_id,
            AnalysisResult(
                file_name=context.safe_name,
                file_type=job.file_type,
                sha256=context.file_hash,
                file_size=context.size,
                is_malicious=ml_result.prediction == 1 if ml_result else None,
                ml_result=ml_result,
                risk_result=risk_result,
                explanation=explanation,
                features=features,
                started_at=context.started_at,
                completed_at=datetime.now(timezone.utc),
                status=AnalysisStatus.COMPLETED.value,
                ml_error=ml_error,
                pe_subtype=pe_subtype,
                # M10 in-memory provenance: carried on the result object only,
                # never persisted to the database schema (outstanding decision).
                structural_validation=outcome.structural,
                extraction_provenance=outcome.extraction,
            ),
        )
        return {
            "event": "done",
            "status": AnalysisStatus.COMPLETED.value,
            "analysis_id": job.analysis_id,
        }

    def _failed_result(
        self, job: AnalysisJob, context: JobContext, exc: BaseException
    ) -> AnalysisResult:
        return AnalysisResult(
            file_name=context.safe_name,
            file_type=job.file_type,
            sha256=context.file_hash,
            file_size=context.size,
            is_malicious=None,
            ml_result=None,
            risk_result=risk_engine.compute({}, None),
            explanation="",
            features={},
            started_at=context.started_at,
            completed_at=datetime.now(timezone.utc),
            error=str(exc) or type(exc).__name__,
            status=AnalysisStatus.FAILED.value,
            ml_error=None,
        )

    # -------------------------------------------------------------- internals

    @staticmethod
    def _stage_collector(stages: queue.SimpleQueue[dict[str, Any]]):
        def record(stage: str) -> None:
            stages.put({"event": "stage", "stage": stage})

        return record

    @staticmethod
    def _require_features(outcome: WorkerOutcome, job: AnalysisJob) -> dict[str, Any]:
        if outcome.ok:
            logger.debug(
                "analysis %s finished in %.3fs (worker pid=%s)",
                job.analysis_id,
                outcome.elapsed_seconds,
                outcome.worker_pid,
            )
            return outcome.features
        kind = outcome.error_kind or "analysis"
        logger.warning(
            "analysis %s rejected by the worker (%s): %s",
            job.analysis_id,
            kind,
            outcome.error,
        )
        raise RuntimeError(outcome.error or f"analysis {kind}")

    def _predict(self, features: dict[str, Any], file_type: str, file_name: str):
        """Score the upload, or record why ML declined to.

        PE uploads are routed by **subtype**, not by feature contract. The
        historical path resolves the ``universal`` contract and answers anything
        it was fitted against; for PE that answer was never backed by a
        per-subtype measurement, so ``pe`` is passed explicitly and
        :class:`~malguard.ml.inference.InferenceService` asks which registered
        model carries a capability record covering the subtype actually detected.
        Every other file type is untouched.
        """
        target = "pe" if file_type == "pe" else "universal"
        try:
            return self.inference_service.predict(
                features, file_type=file_type, target_analyzer=target
            ), None
        except (UnsupportedFileType, FeatureSchemaMismatch) as exc:
            logger.info("ML prediction withheld for %s (%s): %s", file_name, file_type, exc)
            return None, str(exc)
        except Exception as exc:  # noqa: BLE001 - reported as an inconclusive run
            logger.warning(
                "ML prediction unavailable for %s (%s): %s",
                file_name,
                file_type,
                f"{type(exc).__name__}: {exc}",
            )
            return None, f"{type(exc).__name__}: {exc}"

    @staticmethod
    def _pe_subtype(features: dict[str, Any], file_type: str) -> str | None:
        """The PE subtype of this upload, or ``None`` if it is not a PE.

        Recomputed from the extracted features rather than read back from the
        routing decision, so it is present on exactly the same inputs whether or
        not a model was selected -- including the refusal case, where naming the
        subtype is the most useful thing the UI can do. Returns ``None`` for a PE
        whose subtype cannot be determined, because a UI that guesses here would
        be the same defect this change exists to remove.
        """
        if file_type != "pe":
            return None
        try:
            return detect_pe_subtype(features).subtype.value
        except Exception:  # noqa: BLE001 - a naming failure must not fail the job
            logger.debug("PE subtype detection failed for this upload",
                         exc_info=True)
            return None

    @staticmethod
    def _score(features: dict[str, Any], ml_result):
        risk_result = risk_engine.compute(features, ml_result)
        return risk_result, risk_explainer.explain(risk_result)

    # ------------------------------------------------------------------ stats

    def stats(self) -> dict[str, Any]:
        return {
            "in_flight": self.in_flight,
            "capacity": self.capacity,
            "max_concurrent_analyses": settings.max_concurrent_analyses,
            "max_queued_analyses": settings.max_queued_analyses,
            "pool": self._pool.stats(),
        }


analysis_executor = AnalysisExecutor()
