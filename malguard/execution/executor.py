"""Bounded, asynchronous orchestration of analysis jobs.

The API process keeps everything that is cheap and central -- status
transitions, ML inference through the single
:class:`malguard.ml.inference.InferenceService`, risk scoring and history
persistence -- while the expensive, untrusted parsing is delegated to a
supervised worker process (see :mod:`malguard.execution.pool`). Process
isolation is not an OS sandbox: workers have no OS-level memory, filesystem or
network confinement, so the pool's timeout/RSS/tree-kill supervision is the
only boundary, not a hardened security boundary.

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
from malguard.common.constants import AnalysisStatus, Verdict
from malguard.common.types import AnalysisResult
from malguard.common.utils.logger import get_logger
from malguard.core.events import event_bus
from malguard.core.exceptions import QueueAtCapacity
from malguard.core.task_queue import task_queue
from malguard.evidence.diagnostics import diagnose_features, failed_diagnostics
from malguard.evidence.envelope import AnalysisEvidence
from malguard.evidence.observations import build_extraction_observations
from malguard.evidence.trace import (
    DecisionTrace,
    EventKind,
    TraceStage,
    failure_trace,
)
from malguard.execution.contracts import WORKER_STATE_OK, AnalysisJob, WorkerOutcome
from malguard.execution.pool import WorkerPool, analysis_pool
from malguard.forensics.similarity import SimilarityFingerprinter
from malguard.forensics.watchlist_alerts import alert_store, watchlist_store
from malguard.ml.applicability import OutOfDomainInput, assess_applicability
from malguard.ml.enforcement import (
    AMBIGUOUS_REGISTRY_IDENTITY,
    EnforcementPolicyError,
    apply_decision,
    decide_enforcement,
    reconcile_registry_identity,
)
from malguard.ml.inference import InferenceService, UnsupportedFileType
from malguard.ml.model_selection import ModelSelectionManager
from malguard.ml.pe_subtypes import (
    detect_pe_subtype,
    detect_pe_subtype_from_path,
)
from malguard.ml.schema import FeatureSchemaMismatch
from malguard.monitoring.metrics import (
    record_analysis_completed,
    record_analysis_failed,
    record_analysis_request,
    record_feature_extraction_duration,
    record_model_inference_duration,
    record_prediction_error,
    record_routing,
)
from malguard.risk import outcome as outcome_policy
from malguard.risk.engine import risk_engine
from malguard.risk.explainer import risk_explainer
from malguard.risk.outcome import determine_system_outcome
from malguard.security.limits import enforce_path_size_limit
from malguard.security.quarantine import QuarantineManager
from malguard.security_intelligence.ioc.models import IOC
from malguard.security_intelligence.ioc.normalizer import IOCNormalizer
from malguard.security_intelligence.ioc.validator import IOCValidator
from malguard.security_intelligence.pipeline import SecurityIntelligenceService

#: Script static inference services, keyed by the exact centrally selected
#: candidate. A selection change loads a different entry; nothing is hardcoded.
_SCRIPT_INFERENCE_SERVICES: dict[tuple[str, ...], Any] = {}


def _script_inference_service(selection: dict[str, Any] | None = None):
    """Build (or reuse) the script inference service for a resolved candidate.

    With ``selection``, the service is bound to the exact artifact, digest and
    identity the central :class:`ModelSelectionManager` returned, so inference
    follows the persisted selection rather than a module-level default. Called
    without one, it keeps the historical dedicated-service behaviour for
    direct callers.
    """
    from malguard.mobile.script_inference import ScriptInferenceService

    if selection is None:
        return ScriptInferenceService()
    key = (
        str(selection.get("model_name") or ""),
        str(selection.get("model_version") or ""),
        str(selection.get("artifact_path") or ""),
        str(selection.get("sidecar_path") or ""),
        str(selection.get("artifact_sha256") or ""),
    )
    service = _SCRIPT_INFERENCE_SERVICES.get(key)
    if service is None:
        sidecar_path = str(selection.get("sidecar_path") or "")
        service = ScriptInferenceService(
            artifact_path=Path(str(selection.get("artifact_path") or "")),
            sidecar_path=Path(sidecar_path) if sidecar_path else None,
            expected_sha256=str(selection.get("artifact_sha256") or "") or None,
            model_name=str(selection.get("model_name") or ""),
            model_version=str(selection.get("model_version") or ""),
        )
        _SCRIPT_INFERENCE_SERVICES[key] = service
    return service

logger = get_logger("execution.executor")

#: Legacy PowerPoint family extensions and the PresentationML sniff are shared
#: with the worker's secondary-extraction module; imported under their historic
#: names so existing callers keep working.
from malguard.execution.secondary_features import (  # noqa: E402 - after logger
    LEGACY_PPT_SUFFIXES as _LEGACY_PPT_SUFFIXES,
    is_presentationml_package as _is_presentationml_package,
    precomputed_section,
)

#: Hard upper bound on relay threads. Real analysis concurrency is governed by
#: :meth:`AnalysisExecutor.reserve`, which is capped by
#: ``settings.max_concurrent_analyses + settings.max_queued_analyses``.
MAX_RELAY_THREADS = 64

#: How often the event loop picks up stage events emitted by a worker.
STAGE_DRAIN_INTERVAL = 0.02

#: File types whose analyzers produce universal-contract (EMBER2024) features;
#: kept in step with the worker's own set.
_CONTRACT_TYPES = frozenset({"pdf", "apk", "pe"})

#: Worker stage-frame names this executor recognises, mapped to trace stages.
_WORKER_STAGE_EVENTS = {"feature_extraction": TraceStage.FEATURE_EXTRACTION}

#: Order of trace stages the executor is responsible for recording after the
#: worker stages. Used only to mark stages a failed analysis never reached.
_EXECUTOR_ORDER = (
    TraceStage.FEATURE_EXTRACTION,
    TraceStage.STRUCTURAL_VALIDATION,
    TraceStage.EXTRACTION_PROVENANCE,
    TraceStage.ML_PREDICTION,
    TraceStage.RISK_ASSESSMENT,
    TraceStage.FEATURE_DIAGNOSTICS,
    TraceStage.VERDICT,
)


class _AnalysisFailure(Exception):
    """Carries the in-flight decision trace out of a failed analysis.

    The terminal failure payload is byte-identical to the pre-M11 one; this
    only lets the already-recorded observations travel with it instead of
    being lost at exactly the point where they matter most.
    """

    def __init__(self, cause: BaseException, trace: DecisionTrace) -> None:
        super().__init__(str(cause))
        self.cause = cause
        self.trace = trace


def _failure_kind(exc: BaseException) -> str:
    """Stable classification of a pipeline failure for trace detail only."""
    if isinstance(exc, _WorkerRejection):
        # Preserve the stage that classified it (pool supervision code or the
        # worker's own catch-all): used for observability only.
        return exc.worker_error_kind
    if isinstance(exc, FileNotFoundError):
        return "missing_upload"
    return type(exc).__name__


def _send_watchlist_notifications(alert, entry) -> None:
    """Send notifications for a newly created alert.

    Delivery failures are caught and logged; they never break the analysis
    path. Webhook and email are attempted independently so one failure does
    not prevent the other.
    """
    from sqlalchemy import select

    from malguard.db.models.watchlist_alert import (
        NotificationConfig,
        NotificationConfigSecret,
    )
    from malguard.db.session import session_scope

    # Load the webhook secret if configured.
    webhook_secret = None
    try:
        with session_scope() as db:
            config_row = (
                db.execute(
                    select(NotificationConfig).where(
                        NotificationConfig.config_type == "webhook",
                        NotificationConfig.is_enabled == True,  # noqa: E712
                    )
                )
                .scalars()
                .first()
            )
            if config_row and config_row.webhook_url:
                secret_row = (
                    db.execute(
                        select(NotificationConfigSecret).where(
                            NotificationConfigSecret.config_id == config_row.id,
                            NotificationConfigSecret.secret_key == "webhook_secret",
                        )
                    )
                    .scalars()
                    .first()
                )
                if secret_row:
                    webhook_secret = secret_row.encrypted_value
    except Exception:  # noqa: BLE001
        logger.exception("could not load webhook config")

    # Webhook delivery.
    try:
        from malguard.security_intelligence.notifications import (
            notification_adapter as _adapter,
        )

        with session_scope() as db:
            config_row = (
                db.execute(
                    select(NotificationConfig).where(
                        NotificationConfig.config_type == "webhook",
                        NotificationConfig.is_enabled == True,  # noqa: E712
                    )
                )
                .scalars()
                .first()
            )
            if config_row and config_row.webhook_url:
                delivery = _adapter.deliver_webhook(
                    alert=alert,
                    config=config_row,
                    secret=webhook_secret,
                )
                db.add(delivery)
                db.flush()
    except Exception:  # noqa: BLE001
        logger.exception("webhook notification failed for alert %s", alert.id)

    # Email delivery.
    try:
        with session_scope() as db:
            config_row = (
                db.execute(
                    select(NotificationConfig).where(
                        NotificationConfig.config_type == "email",
                        NotificationConfig.is_enabled == True,  # noqa: E712
                    )
                )
                .scalars()
                .first()
            )
            if config_row and config_row.to_addresses:
                delivery = _adapter.deliver_email(
                    alert=alert,
                    config=config_row,
                )
                db.add(delivery)
                db.flush()
    except Exception:  # noqa: BLE001
        logger.exception("email notification failed for alert %s", alert.id)


class _WorkerRejection(RuntimeError):
    """A worker outcome the executor could not turn into features.

    Carries the *supervising stage's own* classification so the failed
    record can say whether the upload vanished (``missing_upload``), the
    routed type has no analyzer (``unsupported``), the analyzer crashed
    (``analyzer_error``), or pool supervision ended the job (``timeout`` /
    ``memory`` / ``crash`` / ``unavailable``) -- instead of collapsing every
    case into one opaque runtime error string.
    """

    def __init__(self, message: str, worker_error_kind: str | None) -> None:
        super().__init__(message)
        self.worker_error_kind = worker_error_kind or "analysis"


def _ml_governance(
    ml_result,
    selection: dict[str, Any] | None = None,
    inference: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """The ML serving policy that has no detection column.

    Persisted inside the observability JSON so a reload keeps the applied
    threshold, its provenance and the enforcement decision alongside the
    prediction instead of reconstructing them from defaults. The selection
    block is recorded even when no prediction followed: which candidate the
    selection layer named is a separate fact from what executed. The
    ``inference`` block keeps the structured refusal/execution state so a
    reload does not have to classify the free-text ``ml_error``.
    """
    governance: dict[str, Any] = {}
    # The APK route hands over the raw ``resolve_for_inference`` shape
    # (``model_name``/``model_version``), while the PE path hands over the
    # already-normalized selection record. Both name the same facts.
    selected_model = (selection or {}).get("selected_model") or (
        selection or {}
    ).get("model_name")
    if selection and selected_model:
        governance["selection"] = {
            "route": selection.get("route") or selection.get("target_analyzer") or "",
            "selected_model": selected_model,
            "selected_version": selection.get("selected_version")
            or selection.get("model_version"),
            "algorithm": selection.get("algorithm"),
            "selection_tier": selection.get("selection_tier"),
            "selection_status": selection.get("selection_status"),
            "comparison_status": selection.get("comparison_status"),
            "quality_gate_failures": selection.get("quality_gate_failures") or [],
            "policy_version": selection.get("policy_version")
            or selection.get("selection_policy_version"),
            "reason": selection.get("reason") or selection.get("selection_reason"),
            "artifact_sha256": selection.get("artifact_sha256"),
        }
    if inference:
        governance["inference"] = {
            key: value for key, value in inference.items() if value is not None
        }
    if ml_result is not None:
        governance.update({
            "threshold": ml_result.threshold,
            "threshold_source": ml_result.threshold_source,
            "calibration_status": ml_result.calibration_status,
            "enforcement_eligible": ml_result.enforcement_eligible,
            "enforcement_reason": ml_result.enforcement_reason,
            "configured_enforcement_mode": ml_result.configured_enforcement_mode,
            "effective_enforcement_mode": ml_result.effective_enforcement_mode,
            "experimental": ml_result.experimental,
            # Report-only serving stores ``prediction=0`` as a placeholder and keeps
            # the model's own answer in ``shadow_prediction``. Persist both so a
            # reload can show the advisory class instead of falling back to the
            # placeholder (or guessing it from the probability).
            "report_only": ml_result.report_only,
            "shadow_prediction": ml_result.shadow_prediction,
        })
    return governance or None


def _malicious_flag(outcome: str) -> bool | None:
    """The legacy tri-state flag, derived from the system outcome."""
    if outcome == outcome_policy.MALICIOUS:
        return True
    if outcome == outcome_policy.BENIGN:
        return False
    return None


def _record_skipped_stages(trace: DecisionTrace, progress: int) -> None:
    """Record stages a failed analysis honestly never reached.

    Everything after ``progress`` in the executor's own stage order gets a
    ``not_run`` event with the observed failure as its reason context. This
    is derived metadata about the *pipeline*, labelled as such, never a
    fabricated stage outcome. Stages that already carry an event (e.g. an
    extraction whose stage frame arrived before a pool-level kill) are left
    alone: the trace must not contradict its own earlier observations.
    """
    already_recorded = {event.stage for event in trace.events}
    for stage in _EXECUTOR_ORDER[progress:]:
        if stage in already_recorded:
            continue
        trace.stage_not_run(stage, "analysis ended earlier", after_stage="failure")


def cleanup_upload(path: Path) -> None:
    """Best-effort removal of an uploaded file. Never raises.

    Never deletes files inside managed retention store.
    """
    try:
        if path.exists():
            try:
                root = Path(settings.retention_path).resolve()
                if path.resolve().is_relative_to(root):
                    logger.debug("Skipping cleanup for managed retained sample: %s", path.name)
                    return
            except Exception:
                pass
            path.unlink()
        logger.debug("Cleaned up %s", path)
    except Exception:
        logger.warning("Failed to delete %s", path)


def _quarantine_if_malicious(storage_path: Path, verdict: str) -> bool:
    """Copy a malicious upload into quarantine; return whether a copy exists.

    SEC-20. Disabled by default because retaining malware is a storage and
    retention policy, not a detection behaviour. The copy is non-destructive:
    the upload area is cleaned up by :func:`cleanup_upload` either way, so this
    only decides whether the sample survives that cleanup.

    A retention failure must never turn a recorded verdict into a failed
    analysis, so it is logged and reported as "not quarantined".
    """
    if not settings.quarantine_malicious or verdict != Verdict.MALICIOUS.value:
        return False
    try:
        QuarantineManager().quarantine_file(storage_path)
    except Exception:  # noqa: BLE001 - retention must not fail the verdict
        logger.exception("quarantine failed for %s", storage_path)
        return False
    return True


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
        self.selection_manager = ModelSelectionManager()
        self.security_intelligence = SecurityIntelligenceService()

    def refresh_models(self) -> None:
        """Make this API process observe a lifecycle change it just made.

        Inference runs in this process (``self.inference_service``); analysis
        workers only parse and never hold a model. A second API process still
        needs the same call or a restart -- see ``InferenceService.refresh``.
        """
        try:
            self.inference_service.refresh()
            # Increment the generation counter to notify other API processes
            from malguard.ml.model_refresh import increment_generation

            new_generation = increment_generation()
            # Record the generation change
            from malguard.monitoring.metrics import record_refresh_generation_change

            record_refresh_generation_change(new_generation)
        except Exception:  # noqa: BLE001 - refresh failures shouldn't break the API
            from malguard.monitoring.metrics import record_registry_refresh_failure

            record_registry_refresh_failure()
            logger.exception("Model refresh failed")
            raise
    def _resolve_selected_model(
        self, target_analyzer: str
    ) -> tuple[str, str, Path] | None:
        """Resolve the selected candidate for a route via the model selection
        manager.

        Returns ``(model_name, model_version, sidecar_path)`` or ``None`` when
        no eligible candidate exists -- ML is withheld, static analysis
        continues, no silent activation.
        """
        resolved = self.selection_manager.resolve_for_inference(target_analyzer)
        if resolved is None:
            return None
        model_dir = Path(self.selection_manager.model_dir)
        sidecar_path = (
            model_dir / f"{resolved['model_name']}_v{resolved['model_version']}.json"
        )
        return resolved["model_name"], resolved["model_version"], sidecar_path

    def _apk_inference_for(self, job: AnalysisJob) -> dict[str, Any] | None:
        """Central APK selection handed to the supervision worker.

        The worker must not choose a model. The API resolves the persisted
        selection here and passes the exact artifact path and digest; an
        unresolved selection yields ``None`` and the worker withholds ML.
        """
        if job.file_type != "apk":
            return None
        try:
            return self.selection_manager.resolve_for_inference("apk")
        except Exception:  # noqa: BLE001 - selection failure withholds ML
            logger.exception("APK selection resolution failed for %s", job.analysis_id)
            return None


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


    def _execute(
        self,
        job: AnalysisJob,
        context: JobContext,
        stages: queue.SimpleQueue[dict[str, Any]],
    ) -> dict[str, Any]:
        """Blocking analysis pipeline. Never raises; always releases capacity."""
        try:
            return self._analyze(job, context, stages)
        except _AnalysisFailure as failure:
            logger.warning("Analysis %s failed: %s", job.analysis_id, failure.cause)
            return self._terminal_failure(job, context, failure.cause, failure.trace)
        except Exception as exc:  # noqa: BLE001 - one job must never kill a thread
            logger.exception("Analysis %s failed", job.analysis_id)
            return self._terminal_failure(job, context, exc, failure_trace(job.analysis_id, exc))
        finally:
            try:
                self._maybe_retain_sample(job, context)
            except Exception:  # noqa: BLE001
                logger.exception("managed retention hook failed for %s", job.analysis_id)
            cleanup_upload(Path(job.storage_path))
            self.release()

    def _terminal_failure(
        self,
        job: AnalysisJob,
        context: JobContext,
        exc: BaseException,
        trace: DecisionTrace,
    ) -> dict[str, Any]:
        """The failed-terminal payload, with the failure recorded honestly."""
        payload = {
            "event": "done",
            "status": AnalysisStatus.FAILED.value,
            "analysis_id": job.analysis_id,
            "error": str(exc) or type(exc).__name__,
        }
        try:
            analysis_store.save(
                job.analysis_id,
                self._failed_result(job, context, exc, trace=trace),
            )
        except Exception:  # pragma: no cover - history write itself failed
            logger.exception("could not persist failure for %s", job.analysis_id)
        return payload

    @staticmethod
    def _maybe_retain_sample(job: AnalysisJob, context: JobContext) -> None:
        """Default-off managed retention copy before upload cleanup.

        Separate from SEC-20 quarantine. Never changes analysis outcome.
        """
        if not settings.retention_enabled:
            return
        try:
            from malguard.forensics.retention import retention_store
            retention_store.retain_upload(
                source_path=Path(job.storage_path),
                sha256=job.sha256,
                file_name=job.file_name,
                file_type=job.file_type,
                file_size=job.file_size,
                mime_type=None,
                source_analysis_id=job.analysis_id,
                owner_id=None,
                owner_username=getattr(context, "owner_username", None),
            )
        except Exception:  # noqa: BLE001
            logger.warning("retention copy failed for %s", job.analysis_id, exc_info=True)

    def _analyze(
        self,
        job: AnalysisJob,
        context: JobContext,
        stages: queue.SimpleQueue[dict[str, Any]],
    ) -> dict[str, Any]:
        trace = DecisionTrace(job.analysis_id)
        progress = 0
        # The central per-format ceiling, checked from filesystem metadata
        # against the content-detected type before a worker parses anything.
        # A mismatch between the declared type and content is caught here.
        enforce_path_size_limit(job.storage_path, detected_type=job.file_type)
        outcome: WorkerOutcome | None = None
        ml_result = None
        ml_error: str | None = None
        ml_outcome = "unavailable"
        # Structured refusal/execution detail. Free-text ``ml_error`` is kept
        # for compatibility, but presentation must not have to parse it.
        ml_inference: dict[str, Any] = {}
        features: dict[str, Any] = {}
        risk_result = risk_engine.compute({}, None)
        explanation = ""
        diagnostics = None
        pe_subtype: str | None = None
        deobfuscation_result: dict[str, Any] | None = None
        language_metadata: dict[str, Any] | None = None
        worker_enrichment: dict[str, Any] | None = None
        model_input_extraction: dict[str, Any] | None = None
        apk_selection: dict[str, Any] | None = None
        result_fingerprints = None
        try:
            trace.record(
                TraceStage.SUBMITTED,
                EventKind.INFO,
                "analysis job dispatched",
                file_type=job.file_type,
                file_size=job.file_size,
            )
            # Record analysis request
            record_analysis_request(job.file_type)
            start_time = time.monotonic()
            if isinstance(self._pool, WorkerPool):
                # Only the real pool understands the enrichment extension;
                # injected doubles keep the original two-argument contract.
                # The resolved selection is retained: the worker loads exactly
                # this artifact, and the selection is a separate persisted fact
                # from the executed identity.
                apk_selection = self._apk_inference_for(job)
                outcome = self._pool.run_job(
                    job,
                    self._stage_collector(stages),
                    enrich=True,
                    inference=apk_selection,
                )
            else:
                outcome = self._pool.run_job(job, self._stage_collector(stages))
            observed = getattr(outcome, "enrichment", None)
            worker_enrichment = observed if isinstance(observed, dict) else None
            self._record_worker_stages(trace, outcome)
            features = self._require_features(outcome, job)
            progress = 3

            # Record feature extraction duration
            record_feature_extraction_duration(time.monotonic() - start_time)

            if job.file_type == "archive":
                scored_archive, archive_label = self._scored_archive_features(
                    worker_enrichment
                )
                if scored_archive is not None:
                    model_input_extraction = self._archive_model_input_extraction(
                        worker_enrichment, archive_label, scored_archive
                    )

            if worker_enrichment is not None and "deobfuscation" in worker_enrichment:
                # The worker already read and decoded the upload under pool
                # supervision; do not feed the untrusted bytes to the decoder
                # a second time in the API process.
                deobfuscation_result = worker_enrichment["deobfuscation"]
            else:
                deobfuscation_result = self._run_deobfuscation(job, context, features)
            if deobfuscation_result is not None:
                stages.put({"event": "stage", "stage": "deobfuscation"})
            if job.file_type == "script":
                deob = (
                    deobfuscation_result
                    if isinstance(deobfuscation_result, dict)
                    else {}
                )
                primary = deob.get("primary_language") or features.get(
                    "script_language"
                )
                embedded = deob.get("embedded_interpreters")
                language_metadata = {
                    "primary_language": primary,
                    "primary_language_source": (
                        "script_content_classifier"
                        if primary
                        else "not_recorded"
                    ),
                    "primary_language_confidence": features.get(
                        "script_language_confidence"
                    ),
                    "primary_language_evidence": features.get(
                        "script_language_evidence"
                    ),
                    "embedded_interpreters": embedded,
                    "embedded_interpreters_source": (
                        "verified_invocation_scan"
                        if embedded is not None
                        else "not_recorded"
                    ),
                    "decoded_content_language": deob.get(
                        "decoded_content_language"
                    ),
                    "decoded_content_language_reason": deob.get(
                        "decoded_content_language_reason", "not_recorded"
                    ),
                    "deobfuscation_detected_language": deob.get(
                        "detected_language"
                    ),
                    "deobfuscation_detected_language_meaning": (
                        "deobfuscation engine language selection (a "
                        "decoder-table heuristic); it does not identify the "
                        "primary file language"
                    ),
                }

            inference_start = time.monotonic()

            # Script inference is a text stage: it must not run on an upload
            # whose structure was never verified. The worker records the
            # structural result; when it is anything other than VALIDATED the
            # model is withheld with the exact reason instead of scoring bytes
            # that are empty, binary, or of unknown structure.
            withheld_reason = self._structural_withhold_reason(job.file_type, outcome)
            if withheld_reason is not None:
                ml_result, ml_error, ml_outcome = None, withheld_reason, "withheld"
                ml_inference = {
                    "inference_status": "withheld",
                    "gate": "structural_validation",
                }
            else:
                ml_result, ml_error, ml_outcome = self._predict(
                    features, job.file_type, job.file_name, job.storage_path,
                    worker_enrichment=worker_enrichment,
                    apk_selection=apk_selection,
                    detail_out=ml_inference,
                )
            inference_duration = time.monotonic() - inference_start
            self._record_ml_outcome(
                trace, ml_outcome, ml_result, ml_error, ml_inference
            )
            # Why no prediction exists is a separate fact from whether one was
            # enforced. The SI assessment reports it instead of inferring
            # "enforced" from a missing result.
            if ml_result is not None:
                model_state = (
                    "advisory"
                    if (ml_result.report_only or not ml_result.enforcement_eligible)
                    else "enforced"
                )
            elif withheld_reason is not None or ml_outcome == "withheld":
                model_state = "withheld"
            elif ml_outcome == "unavailable":
                model_state = "unavailable"
            else:
                model_state = "not_invoked"
            pe_subtype = self._pe_subtype(
                features, job.file_type, job.storage_path
            )
            stages.put({"event": "stage", "stage": "ml_prediction"})
            progress = 4

            # Record model inference metrics. A withheld prediction is a policy
            # outcome and is not an error; an unavailable one is, and is counted
            # so a model/serving failure is visible instead of silently producing
            # inconclusive verdicts.
            if ml_result is not None:
                record_model_inference_duration(
                    inference_duration,
                    ml_result.model_name,
                    ml_result.model_version,
                )
                record_routing(ml_result.model_name)
            elif ml_outcome == "unavailable":
                record_prediction_error("inference_unavailable")

            risk_result, explanation = self._score(
                features, ml_result, outcome.pe_indicators, job.file_type
            )
            self._record_risk(trace, risk_result)
            stages.put({"event": "stage", "stage": "risk_assessment"})
            progress = 5

            # --- Security Intelligence Layer ---
            # Run independent evidence engines (YARA, IOC, capa, ATT&CK) on the
            # file, correlate findings, and extend the risk assessment. Every
            # engine is best-effort: a failure here never fails the analysis.
            si_result = None
            try:
                si_result = self.security_intelligence.analyze(
                    analysis_id=job.analysis_id,
                    file_sha256=context.file_hash,
                    file_type=job.file_type,
                    storage_path=job.storage_path,
                    features=features,
                    ml_result=ml_result,
                    baseline_risk_result=risk_result,
                    deobfuscation_result=deobfuscation_result,
                    worker_enrichment=worker_enrichment,
                    extraction=outcome.extraction,
                    model_input_extraction=model_input_extraction,
                    structural=outcome.structural,
                    model_state=model_state,
                    ml_inference=ml_inference or None,
                )
            except Exception:  # noqa: BLE001 - never fail analysis on SI
                logger.exception(
                    "Security intelligence analysis failed for %s", job.analysis_id
                )
            if si_result is not None:
                si_coverage = (
                    getattr(getattr(si_result, "extended_risk", None), "coverage", None)
                    or {}
                )
                core_cov = si_coverage.get("core_analysis") or {}
                optional_cov = si_coverage.get("optional_enrichment") or {}
                if core_cov or optional_cov:
                    trace.record(
                        TraceStage.ANALYSIS,
                        EventKind.INFO,
                        "core analysis and optional enrichment coverage recorded",
                        core_analysis_status=str(core_cov.get("status") or "unknown"),
                        core_analysis_complete=bool(core_cov.get("complete")),
                        optional_enrichment_status=str(
                            optional_cov.get("status") or "unknown"
                        ),
                        optional_enrichment_complete=bool(optional_cov.get("complete")),
                        core_engines_completed=core_cov.get("engines_completed"),
                        core_engines_configured_total=core_cov.get(
                            "engines_configured_total"
                        ),
                        optional_engines_completed=optional_cov.get(
                            "engines_completed"
                        ),
                        optional_engines_configured_total=optional_cov.get(
                            "engines_configured_total"
                        ),
                    )

            # --- Watchlist matching ---
            # Match IOCs from this analysis against enabled watchlist entries.
            # Matching considers all enabled entries (regardless of ownership);
            # alert visibility is ownership-scoped at read time. Matching
            # failures are logged and skipped; they never fail the analysis
            # or block alert creation. Transient rescan pipeline rows are
            # excluded: they are deleted after comparison and must not create
            # alerts pointing at nonexistent analysis ids.
            try:
                if si_result and si_result.evidence_store and not str(job.analysis_id).startswith("rescan-"):
                    normalizer = IOCNormalizer()
                    validator = IOCValidator()
                    for ev in si_result.evidence_store.all():
                        if not ev.indicator_type or not ev.indicator_value:
                            continue
                        ioc = IOC(
                            indicator_type=ev.indicator_type,
                            original_value=ev.indicator_value,
                        )
                        ioc = validator.validate(ioc)
                        if ioc.validation_status != "valid":
                            continue
                        ioc = normalizer.normalize(ioc)
                        # Match against all enabled watchlist entries of the same type.
                        entries = watchlist_store.list_entries(
                            owner=None,
                            indicator_type=ioc.indicator_type,
                            enabled=True,
                            include_all=True,
                            limit=500,
                        )
                        for entry in entries:
                            if entry.normalized_value == ioc.normalized_value:
                                alert = alert_store.create_alert(
                                    watchlist_entry_id=str(entry.id),
                                    analysis_id=job.analysis_id,
                                    evidence_id=ev.evidence_id,
                                    matched_indicator_type=ioc.indicator_type,
                                    matched_indicator_value=ioc.normalized_value,
                                    matched_indicator_defanged=ioc.defanged,
                                    severity=entry.severity,
                                    source_engine=ev.engine,
                                )
                                if alert:
                                    _send_watchlist_notifications(alert, entry)
            except Exception:  # noqa: BLE001 - never fail analysis on matching
                logger.exception(
                    "Watchlist matching failed for %s", job.analysis_id
                )

            # --- Similarity fingerprints ---
            # The worker already read and fingerprinted the upload under pool
            # supervision. Only an injected/legacy worker that sends no
            # secondary bundle falls back to computing here.
            secondary = (
                worker_enrichment.get("secondary")
                if isinstance(worker_enrichment, dict)
                else None
            )
            if isinstance(secondary, dict):
                fingerprints = secondary.get("fingerprints")
                result_fingerprints = (
                    fingerprints if isinstance(fingerprints, list) else None
                )
            else:
                try:
                    storage_path = Path(job.storage_path)
                    if storage_path.is_file():
                        data = storage_path.read_bytes()
                        fps = SimilarityFingerprinter().fingerprint(
                            data=data,
                            features=features,
                            file_type=job.file_type,
                            file_subtype=pe_subtype,
                        )
                        result_fingerprints = [
                            {
                                "algorithm": fp.algorithm,
                                "algorithm_version": fp.algorithm_version,
                                "fingerprint_value": fp.fingerprint_value,
                                "similarity_threshold": fp.similarity_threshold,
                                "feature_summary": fp.feature_summary,
                            }
                            for fp in fps
                        ]
                    else:
                        result_fingerprints = None
                except Exception:  # noqa: BLE001 - fingerprinting must not fail analysis
                    logger.exception(
                        "Fingerprinting failed for %s", job.analysis_id
                    )
                    result_fingerprints = None

            diagnostics = self._diagnose(
                features,
                job.file_type,
                outcome.extraction,
                ml_result,
                worker_enrichment=worker_enrichment,
            )
            self._record_diagnostics(trace, diagnostics)
            progress = 6
        except _AnalysisFailure:
            raise
        except Exception as exc:  # noqa: BLE001 - reported, never propagated
            _record_skipped_stages(trace, progress)
            trace.record(
                TraceStage.ANALYSIS,
                EventKind.FAILED,
                "analysis failed",
                error_kind=_failure_kind(exc),
                reason=str(exc) or type(exc).__name__,
            )
            raise _AnalysisFailure(exc, trace) from exc

        # Structural validity is not inspection coverage: a PDF that declares
        # encryption is structurally valid while its encrypted strings and
        # stream bodies were never read. Name that gap so the outcome cannot
        # turn a low score over uninspected content into a clean answer.
        content_gap = None
        content_gap_finding = "Encrypted content not inspected"
        if job.file_type == "pdf" and outcome is not None:
            from malguard.validation.pdf import content_coverage_gap

            content_gap = content_coverage_gap(outcome.structural)
        elif job.file_type == "legacy_office" and outcome is not None:
            # A legacy Office file whose compound structure or VBA source was
            # not read was not inspected either. Name that gap so an
            # uninspected file cannot be presented as a clean low-risk result.
            from malguard.validation.legacy_office import (
                content_coverage_gap as legacy_content_coverage_gap,
            )

            content_gap = legacy_content_coverage_gap(
                outcome.structural, deobfuscation_result
            )
            if content_gap:
                content_gap_finding = "Legacy Office content not fully inspected"

        # Model/detector coverage is a separate fact from structural validity.
        # A kernel-mode/native-subsystem PE is scored by a user-mode PE model
        # with no recorded driver evaluation, so a low static score over it is
        # not evidence of a clean file. Name that gap so the outcome cannot
        # turn it into a clean ``low_risk`` answer.
        driver_coverage_gap = None
        if job.file_type == "pe" and outcome is not None:
            from malguard.ml.pe_subtypes import kernel_mode_coverage_gap

            driver_coverage_gap = kernel_mode_coverage_gap(features)

        # The outcome is decided from evidence before the envelope is built, so
        # the trace, the envelope and the saved record all quote one decision.
        system = determine_system_outcome(
            status=AnalysisStatus.COMPLETED.value,
            risk_result=risk_result,
            ml_result=ml_result,
            evidence=(
                si_result.evidence_store.all()
                if si_result is not None and si_result.evidence_store is not None
                else ()
            ),
            content_gap=content_gap,
            content_gap_finding=content_gap_finding,
            driver_coverage_gap=driver_coverage_gap,
            static_only_basis=(
                ml_inference.get("static_only_basis")
                if isinstance(ml_inference, dict)
                else None
            ),
        )

        # The envelope is observability metadata; its failure must never turn
        # a completed detection into a failed analysis.
        try:
            evidence = self._build_evidence(
                job,
                trace,
                outcome,
                ml_outcome,
                ml_result,
                ml_error,
                risk_result,
                diagnostics,
                system,
                features,
                content_gap,
                driver_coverage_gap,
            )
        except Exception:  # noqa: BLE001 - metadata, detected, never fatal
            logger.exception(
                "evidence envelope could not be constructed for %s",
                job.analysis_id,
            )
            evidence = None
            trace.record(
                TraceStage.ANALYSIS,
                EventKind.FAILED,
                "evidence envelope could not be constructed (the analysis itself is unaffected)",
            )

        trace.record(
            TraceStage.VERDICT,
            EventKind.COMPLETED,
            "result constructed",
            verdict=system.outcome,
        )

        analysis_result = AnalysisResult(
            file_name=context.safe_name,
            file_type=job.file_type,
            sha256=context.file_hash,
            file_size=context.size,
            is_malicious=_malicious_flag(system.outcome),
            ml_result=ml_result,
            risk_result=risk_result,
            explanation=explanation,
            features=features,
            started_at=context.started_at,
            completed_at=datetime.now(timezone.utc),
            status=AnalysisStatus.COMPLETED.value,
            ml_error=ml_error,
            pe_subtype=pe_subtype,
            # M10/M11 in-memory provenance: carried on the result object
            # only, never persisted to the database schema (outstanding
            # decision).
            structural_validation=outcome.structural if outcome else None,
            extraction_provenance=outcome.extraction if outcome else None,
            authenticode=outcome.authenticode if outcome else None,
            feature_diagnostics=diagnostics.as_dict() if diagnostics else None,
            analysis_trace=trace.as_dict(),
            analysis_evidence=(
                {
                    **(evidence.as_dict() if evidence is not None else {}),
                    **({"security_intelligence": si_result.to_dict()} if si_result is not None else {}),
                    **({"deobfuscation": deobfuscation_result} if deobfuscation_result else {}),
                }
                if (evidence is not None or si_result is not None or deobfuscation_result)
                else None
            ),
            similarity_fingerprints=result_fingerprints,
            deobfuscation=deobfuscation_result,
            language_metadata=language_metadata,
            ml_governance=_ml_governance(
                ml_result,
                (
                    self.inference_service.selection_for(pe_subtype)
                    if job.file_type == "pe"
                    else apk_selection
                ),
                inference=ml_inference or None,
            ),
            system_outcome=system.outcome,
            outcome_reason=system.reason,
            verdict_basis=system.basis,
            outcome_evidence=list(system.findings) or None,
            finding_evidence=risk_result.finding_evidence,
        )
        self._attach_consistency(analysis_result, job.analysis_id)
        quarantined = _quarantine_if_malicious(Path(job.storage_path), analysis_result.verdict)
        analysis_store.save(job.analysis_id, analysis_result, quarantined=quarantined)
        # Record successful completion metrics
        record_analysis_completed(time.monotonic() - start_time)
        return {
            "event": "done",
            "status": AnalysisStatus.COMPLETED.value,
            "analysis_id": job.analysis_id,
        }

    def _run_deobfuscation(
        self,
        job: AnalysisJob,
        context: JobContext,
        features: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Bounded static deobfuscation. Never executes content; never fails analysis."""
        try:
            from malguard.analyzers.deobfuscation import DeobfuscationEngine, DeobfuscationLimits

            limits = DeobfuscationLimits(
                max_input_bytes=min(int(getattr(settings, "deobfuscation_max_input_bytes", 1024 * 1024)), 4 * 1024 * 1024),
                max_decoded_bytes=min(int(getattr(settings, "deobfuscation_max_decoded_bytes", 256 * 1024)), 1024 * 1024),
                max_depth=min(int(getattr(settings, "deobfuscation_max_depth", 4)), 8),
                max_processing_seconds=min(float(getattr(settings, "deobfuscation_max_processing_seconds", 2.0)), 5.0),
                max_extracted_strings=min(int(getattr(settings, "deobfuscation_max_extracted_strings", 64)), 256),
                max_decode_attempts=min(int(getattr(settings, "deobfuscation_max_decode_attempts", 32)), 128),
            )
            engine = DeobfuscationEngine(limits)
            result = engine.deobfuscate_file(
                Path(job.storage_path),
                file_type=job.file_type,
                analysis_id=job.analysis_id,
            )
            if result is None:
                return None
            payload = result.to_dict()
            # Keep decoded content inert and bounded in analysis evidence/features.
            decoded = payload.get("decoded_content")
            if isinstance(decoded, str) and len(decoded.encode("utf-8", errors="replace")) > limits.max_decoded_bytes:
                payload["decoded_content"] = decoded.encode("utf-8", errors="replace")[: limits.max_decoded_bytes].decode("utf-8", errors="replace")
                payload["warnings"] = list(payload.get("warnings") or []) + ["decoded content truncated for storage"]
                payload["partially_decoded"] = True
            # Decoded content is inert evidence only; never feed as verdict/ML features.
            return payload
        except Exception:  # noqa: BLE001 - deobfuscation must not fail core analysis
            logger.exception("Static deobfuscation failed for %s", job.analysis_id)
            return {
                "analysis_id": job.analysis_id,
                "file_type": job.file_type,
                "detected_language": None,
                "original_hash": context.file_hash,
                "status": "failed",
                "obfuscation_detected": False,
                "decoded": False,
                "partially_decoded": False,
                "decoded_content": None,
                "warnings": [],
                "errors": ["deobfuscation_failed"],
                "limit_reached": None,
                "original_content_preserved": True,
            }

    def _failed_result(
        self,
        job: AnalysisJob,
        context: JobContext,
        exc: BaseException,
        trace: DecisionTrace | None = None,
    ) -> AnalysisResult:
        # Record failure metrics
        record_analysis_failed(_failure_kind(exc))
        failed = AnalysisResult(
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
            # The failure trace travels with the failed record so an honest
            # "why did this fail" answer is possible; no evidence sections are
            # attached because no evidence sections were produced.
            analysis_trace=trace.as_dict() if trace is not None else None,
        )
        self._attach_consistency(failed, job.analysis_id)
        return failed

    @staticmethod
    def _attach_consistency(result: AnalysisResult, analysis_id: str) -> None:
        """Attach the M13 WS-B consistency report (in-memory field).

        Diagnostics never affect the outcome: a consistency-pass failure is
        logged and skipped, never turned into an analysis failure.
        """
        try:
            from malguard.evidence.consistency import consistency_payload

            result.consistency_report = consistency_payload(result, analysis_id)
        except Exception:  # noqa: BLE001 - metadata, detected, never fatal
            logger.exception(
                "consistency check failed for %s (analysis outcome unaffected)",
                analysis_id,
            )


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
        kind = outcome.error_kind or (
            outcome.state if outcome.state != WORKER_STATE_OK else "analysis"
        )
        logger.warning(
            "analysis %s rejected by the worker (%s): %s",
            job.analysis_id,
            kind,
            outcome.error,
        )
        raise _WorkerRejection(outcome.error or f"analysis {kind}", worker_error_kind=kind)

    @staticmethod
    def _structural_withhold_reason(
        file_type: str, outcome: WorkerOutcome | None
    ) -> str | None:
        """Reason to withhold ML, or ``None`` when the structure is verified.

        Scripts are gated unconditionally: their dedicated model is a text
        scorer and nothing else proves the upload was text. PDFs are gated when
        the worker recorded a structural result and it is not ``VALIDATED``;
        an absent historical record keeps the prior behaviour. ``VALIDATED`` is
        the only structural state that means the bytes were verified.
        """
        if file_type not in {"script", "pdf"}:
            return None
        structural = getattr(outcome, "structural", None)
        if not isinstance(structural, dict):
            # Historical records may predate a validator. Script ML cannot run
            # blind; PDF keeps its prior behaviour when no result was recorded.
            if file_type == "script":
                return "structural validation not performed; script ML withheld"
            return None
        status = str(structural.get("status") or "not_checked")
        complete = bool(structural.get("complete", False))
        eligible = bool(structural.get("downstream_eligible", False))
        if status == "validated" and (eligible or file_type == "pdf"):
            return None
        return (
            f"ML inference withheld: {file_type} structural validation is "
            f"{status} (complete={complete}, downstream_eligible={eligible})"
        )

    def _predict(
        self,
        features: dict[str, Any],
        file_type: str,
        file_name: str,
        storage_path: str | None = None,
        *,
        worker_enrichment: dict[str, Any] | None = None,
        apk_selection: dict[str, Any] | None = None,
        detail_out: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Score the upload, then attach the effective enforcement decision.

        This wrapper is the single verdict boundary for every ML path,
        including the dedicated services (APK, script, PDF, Office, ELF,
        archives) that resolve their own model. No prediction reaches the
        executor's verdict logic without passing through governance.
        """
        result, error, outcome = self._predict_impl(
            features,
            file_type,
            file_name,
            storage_path,
            worker_enrichment=worker_enrichment,
            apk_selection=apk_selection,
            detail_out=detail_out,
        )
        result = self._govern_ml_result(result)
        # Mandatory fail-safe: an identity that is still ambiguous after
        # artifact-level reconciliation must not produce a scored prediction.
        # The prediction is discarded before it reaches the result envelope, so
        # no probability and no SHAP explanation is presented for it.
        withheld = self._withhold_ambiguous_identity(result)
        if withheld is None and result is not None:
            return None, str(result.enforcement_reason), "withheld"
        return withheld, error, outcome

    def _model_records(self, result: Any) -> list[Any]:
        """Every registry record behind a prediction, production first.

        Both registries are read, not just the first hit: the same name/version
        can exist in each with contradictory governance, and returning early
        would let registry ordering decide an enforcement question.
        """
        engines = [self.inference_service.engine]
        try:
            engines.append(self.inference_service._experimental())  # noqa: SLF001
        except Exception:  # noqa: BLE001 - optional registry
            pass
        records: list[Any] = []
        for engine in engines:
            registry = getattr(engine, "registry", None)
            if registry is None:
                continue
            try:
                record = registry.load(result.model_name, result.model_version)
            except Exception:  # noqa: BLE001 - unknown artifact is fail-closed
                continue
            if record is not None:
                records.append(record)
        return records

    @staticmethod
    def _same_artifact_records(records: list[Any]) -> list[Any]:
        """Records that can describe the same artifact as the first one.

        The production registry is read first and its artifact digest is
        verified at load. A record declaring a *different* digest names a
        different candidate that reused the identity, so it cannot grant or
        contradict this artifact's governance. A record with no digest stays:
        unknown identity is reconciled and fails closed.
        """
        if not records:
            return records

        def digest(record: Any) -> str | None:
            provenance = getattr(record, "provenance", None)
            if isinstance(provenance, dict):
                value = provenance.get("artifact_sha256")
                if value:
                    return str(value).strip().lower()
            return None

        canonical = digest(records[0])
        if not canonical:
            return records
        return [
            record for record in records if digest(record) in (None, canonical)
        ]

    @staticmethod
    def _withhold_ambiguous_identity(result: Any) -> Any:
        """Discard a prediction whose registry identity remains ambiguous."""
        if result is None:
            return None
        reason = str(getattr(result, "enforcement_reason", "") or "")
        return None if reason.startswith(AMBIGUOUS_REGISTRY_IDENTITY) else result

    def _govern_ml_result(
        self, result: Any, sidecar: dict[str, Any] | None = None
    ) -> Any:
        """Attach one effective decision, failing closed on missing metadata.

        Dedicated services pass their own verified sidecar; everything else is
        resolved through the registry. A result that already carries a decision
        is returned untouched.
        """
        if result is None or getattr(result, "governance_applied", False):
            return result

        decision = None
        if sidecar is not None:
            try:
                decision = decide_enforcement(sidecar)
            except EnforcementPolicyError as exc:
                result.enforcement_eligible = False
                result.effective_enforcement_mode = "report_only"
                result.enforcement_reason = f"invalid governance metadata: {exc}"
                result.governance_applied = True
                return result
        else:
            records = self._same_artifact_records(self._model_records(result))
            if records:
                ambiguous = reconcile_registry_identity(
                    str(result.model_name),
                    str(result.model_version),
                    [record.enforcement for record in records],
                )
                decision = (
                    ambiguous if ambiguous is not None else records[0].enforcement
                )

        if decision is None:
            result.enforcement_eligible = False
            result.effective_enforcement_mode = "report_only"
            result.enforcement_reason = (
                f"{result.model_name} v{result.model_version}: no governance "
                "metadata available; prediction is advisory"
            )
            result.governance_applied = True
            return result

        return apply_decision(result, decision)

    def _predict_impl(
        self,
        features: dict[str, Any],
        file_type: str,
        file_name: str,
        storage_path: str | None = None,
        *,
        worker_enrichment: dict[str, Any] | None = None,
        apk_selection: dict[str, Any] | None = None,
        detail_out: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Score the upload, or record why ML declined to.

        Returns ``(ml_result, ml_error, outcome)`` where ``outcome`` is one of
        ``"predicted"``, ``"withheld"`` (a compatibility/policy refusal: the
        format or subtype is outside the model's validated population, the
        candidate is inactive, or the schema does not match) or
        ``"unavailable"`` (an unexpected inference failure). The distinction
        is honest trace metadata; the returned values behave exactly as
        before.

        PE uploads are routed by **subtype**, not by feature contract. The
        historical path resolves the ``universal`` contract and answers anything
        it was fitted against; for PE that answer was never backed by a
        per-subtype measurement, so ``pe`` is passed explicitly and
        :class:`~malguard.ml.inference.InferenceService` asks which registered
        model carries a capability record covering the subtype actually detected.
        ELF uploads are routed to the dedicated ELF model family. APK uploads
        are routed to the experimental v0.3.0 APK inference service, which
        performs its own LAMDA feature extraction via apktool 2.9.3 and scores
        with the frozen v0.3.0 XGBoost booster. Every other file type uses the
        universal contract.
        """
        if storage_path is not None:
            enforce_path_size_limit(storage_path, detected_type=file_type)
        secondary = (
            worker_enrichment.get("secondary")
            if isinstance(worker_enrichment, dict)
            else None
        )
        if not isinstance(secondary, dict):
            secondary = None
        if file_type == "apk":
            apk_payload = (worker_enrichment or {}).get("apk")
            return self._predict_apk(
                storage_path, file_name,
                apk_payload=apk_payload if isinstance(apk_payload, dict) else None,
                apk_selection=apk_selection,
            )
        if file_type == "script":
            return self._predict_script(
                storage_path, file_name, detail_out=detail_out
            )
        if file_type == "legacy_office":
            return self._predict_legacy_office(storage_path, file_name, secondary)
        if file_type == "ooxml":
            return self._predict_ooxml_document(storage_path, file_name, secondary)
        if file_type == "msi":
            return self._predict_msi(storage_path, file_name, secondary)
        if file_type == "archive":
            return self._predict_archive(storage_path, file_name, secondary)
        if file_type == "pdf":
            return self._predict_pdf(features, file_name)
        if file_type == "pe":
            target = "pe"
        elif file_type == "elf":
            target = "elf"
        else:
            target = "universal"
        try:
            if file_type == "pe":
                pe_size = None
                if storage_path:
                    try:
                        pe_size = Path(storage_path).stat().st_size
                    except OSError:
                        pe_size = None
                # The applicability preflight runs inside the service, before the
                # model's prediction function, using the resolved model identity
                # and its own feature contract (see malguard/ml/applicability.py).
                ml_result = self.inference_service.predict(
                    features,
                    file_type=file_type,
                    target_analyzer=target,  # type: ignore[arg-type]
                    pe_detection=(
                        detect_pe_subtype_from_path(storage_path)
                        if storage_path
                        else None
                    ),
                    file_size=pe_size,
                )
            else:
                ml_result = self.inference_service.predict(
                    features,
                    file_type=file_type,
                    target_analyzer=target,  # type: ignore[arg-type]
                )
            return ml_result, None, "predicted"
        except (UnsupportedFileType, FeatureSchemaMismatch, OutOfDomainInput) as exc:
            logger.info("ML prediction withheld for %s (%s): %s", file_name, file_type, exc)
            return None, str(exc), "withheld"
        except Exception as exc:  # noqa: BLE001 - reported as an inconclusive run
            logger.warning(
                "ML prediction unavailable for %s (%s): %s",
                file_name,
                file_type,
                f"{type(exc).__name__}: {exc}",
            )
            return None, f"{type(exc).__name__}: {exc}", "unavailable"

    def _predict_pdf(
        self, features: dict[str, Any], file_name: str
    ) -> tuple[Any, str | None, str]:
        """Score a PDF upload with the dedicated PDF model family.

        Separate registry identity (``pdf``) from the universal model, which
        keeps its PE responsibilities only. Features are the already-extracted
        production PDF feature vector (the analyzer produced the exact
        231-feature EMBER2024 contract the dedicated model was fitted on), so
        training and serving features are identical by construction. The
        active model's frozen validation-selected threshold is read from its
        own sidecar and applied post-hoc (fail-closed: a model without a
        usable declared threshold is never served with the estimator's default
        decision rule). Failures degrade to ``withheld`` / ``unavailable``;
        they never raise out of the analysis and never silently classify a
        failing extraction as benign.
        """
        try:
            from malguard.ml.model_refresh import maybe_refresh_on_generation_change

            maybe_refresh_on_generation_change(self.inference_service)
            # Compatibility gate (raises UnsupportedFileType without a record).
            self.inference_service.check("pdf", "pdf")
            resolved = self._resolve_selected_model("pdf")
            if resolved is None:
                logger.info("no eligible PDF model; ML withheld for %s", file_name)
                return None, "no eligible PDF model registered", "withheld"
            model_name, model_version, sidecar_path = resolved
            engine = self.inference_service.engine
            threshold, threshold_source = self._legacy_threshold(sidecar_path)
            if threshold is None:
                logger.warning(
                    "selected PDF model %s v%s declares no usable threshold; "
                    "ML withheld for %s",
                    model_name,
                    model_version,
                    file_name,
                )
                return (
                    None,
                    "selected PDF model declares no usable threshold",
                    "withheld",
                )
            # Applicability gate: a structurally degenerate PDF is outside the
            # population the PDF model was trained on. Evaluated against the
            # resolved model's own feature contract, before engine.predict.
            record = engine.registry.load(model_name, model_version)
            applicability = assess_applicability(
                "pdf",
                features,
                model_name=model_name,
                model_version=model_version,
                feature_names=getattr(record, "feature_names", None) if record else None,
            )
            if not applicability.in_domain:
                logger.info(
                    "PDF ML withheld for %s: %s", file_name, applicability.reason
                )
                return None, applicability.reason, "withheld"
            if not applicability.rule_applied:
                logger.info(
                    "no applicability-domain rule is registered for %s v%s; "
                    "the domain gate was not applied",
                    model_name,
                    model_version,
                )
            result = engine.predict(
                features,  # type: ignore[arg-type]
                model_name=model_name,
                model_version=model_version,
                enforce_pe_subtypes=False,
            )
            if result.confidence is None:
                return None, "PDF model produced no probability", "unavailable"
            # Apply the frozen validation-selected threshold, unchanged.
            result.prediction = int(result.confidence >= threshold)
            result.threshold = threshold
            result.threshold_source = threshold_source
            logger.info(
                "PDF model %s v%s scored %s: probability=%.4f threshold=%.4f "
                "prediction=%s",
                model_name,
                model_version,
                file_name,
                result.confidence,
                threshold,
                result.prediction,
            )
            return result, None, "predicted"
        except (UnsupportedFileType, FeatureSchemaMismatch) as exc:
            logger.info(
                "ML prediction withheld for %s (pdf): %s", file_name, exc
            )
            return None, str(exc), "withheld"
        except Exception as exc:  # noqa: BLE001 - reported as an inconclusive run
            logger.warning(
                "ML prediction unavailable for %s (pdf): %s",
                file_name,
                f"{type(exc).__name__}: {exc}",
            )
            return None, f"{type(exc).__name__}: {exc}", "unavailable"

    def _predict_apk(
        self,
        storage_path: str | None,
        file_name: str,
        *,
        apk_payload: dict[str, Any] | None = None,
        apk_selection: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Score an APK upload from the worker-supervised inference result.

        The APK service performs its own LAMDA feature extraction via apktool
        2.9.3, so the worker's extracted features are not used for ML inference.
        The worker is the only place the model is loaded; it scores exactly the
        artifact the central selection resolved. If that payload is missing, ML
        is withheld rather than falling back to a hardcoded candidate.
        """
        if apk_payload is None:
            logger.info(
                "APK analysis has no worker inference result; withholding ML: %s",
                file_name,
            )
            return (
                None,
                "APK analysis has no supervised inference result for the selected "
                "candidate",
                "withheld",
            )

        status = str(apk_payload.get("status") or "failed")
        prediction = apk_payload.get("prediction")
        if status == "completed" and prediction != "Inconclusive":
            # A prediction is only an execution of the selected candidate when
            # both name the same identity. The artifact label belongs to the
            # selection's provenance, not to the model that answered.
            selected_name = str((apk_selection or {}).get("model_name") or "")
            selected_version = str((apk_selection or {}).get("model_version") or "")
            if not selected_name or not selected_version:
                logger.info(
                    "APK analysis has no central selection; withholding ML: %s",
                    file_name,
                )
                return (
                    None,
                    "APK analysis has no central selection record for the "
                    "executed candidate",
                    "withheld",
                )
            executed_name = str(apk_payload.get("model") or "")
            executed_version = str(apk_payload.get("model_version") or "")
            if executed_name != selected_name or executed_version != selected_version:
                reason = (
                    f"executed APK candidate {executed_name or 'unknown'} "
                    f"v{executed_version or 'unknown'} does not match the "
                    f"selected candidate {selected_name} v{selected_version}"
                )
                logger.info(
                    "APK candidate identity mismatch for %s: %s", file_name, reason
                )
                return None, reason, "withheld"

            from malguard.common.types import MLResult

            ml_result = MLResult(
                prediction=1 if prediction == "Suspicious" else 0,
                confidence=apk_payload.get("probability"),
                model_name=selected_name,
                model_version=selected_version,
                feature_importance={},
                feature_importance_kind="unknown",
                feature_importance_scope="global",
                local_explanation=None,
                feature_schema_id="apk_lamda_v030",
                schema_id="apk_lamda_v030",
                active_features=apk_payload.get("active_features"),
                feature_count=apk_payload.get("feature_count"),
                threshold=apk_payload.get("threshold"),
                threshold_source=(
                    "sidecar.threshold"
                    if apk_payload.get("threshold") is not None
                    else "estimator_default"
                ),
            )
            governance = apk_payload.get("governance")
            ml_result = self._govern_ml_result(
                ml_result,
                sidecar=governance if isinstance(governance, dict) else None,
            )
            logger.info(
                "APK %s v%s scored %s: probability=%.4f threshold=%.4f prediction=%s",
                ml_result.model_name,
                ml_result.model_version,
                file_name,
                apk_payload.get("probability", 0.0),
                apk_payload.get("threshold", 0.0),
                prediction,
            )
            return ml_result, None, "predicted"

        # Inconclusive (e.g. zero active features) or failed.
        ml_error = (
            apk_payload.get("error")
            or apk_payload.get("ml_error")
            or "APK analysis produced no verdict"
        )
        outcome = "withheld" if status == "completed" else "unavailable"
        logger.info("APK scored withheld for %s: %s", file_name, ml_error)
        return None, str(ml_error), outcome

    def _predict_script(
        self,
        storage_path: str | None,
        file_name: str,
        *,
        detail_out: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Score a script upload with the centrally selected PowerShell candidate.

        The script service performs its own static feature extraction from the
        raw bytes, so the worker's extracted features are not used for ML
        inference. The candidate is resolved through the central selection
        manager; the executor never names an artifact itself. ``None`` from the
        resolver means ML is withheld -- static analysis continues and no
        different format's model is substituted.

        ``detail_out`` receives the service's structured inference state, so a
        compatibility refusal (for example ``unsupported_language``) survives
        as a fact instead of only as prose in ``ml_error``.
        """

        def _record_detail(status: str, **extra: Any) -> None:
            if detail_out is not None:
                detail_out["inference_status"] = status
                detail_out.update(
                    {
                        key: value
                        for key, value in extra.items()
                        if value is not None
                    }
                )

        if not storage_path:
            logger.warning("Script analysis has no storage path: %s", file_name)
            _record_detail("inference_error", reason="missing_storage_path")
            return None, "no storage path for script analysis", "unavailable"
        resolved = self.selection_manager.resolve_for_inference("powershell")
        if resolved is None:
            logger.info(
                "PowerShell ML withheld for %s: no eligible candidate is "
                "centrally selected for the powershell route",
                file_name,
            )
            _record_detail("withheld", reason="no_selected_candidate")
            return (
                None,
                "no eligible PowerShell candidate is centrally selected; "
                "ML withheld",
                "withheld",
            )
        if not resolved.get("is_active"):
            logger.info(
                "PowerShell ML withheld for %s: selected candidate %s v%s is inactive",
                file_name,
                resolved.get("model_name"),
                resolved.get("model_version"),
            )
            _record_detail("withheld", reason="candidate_inactive")
            return (
                None,
                "the selected PowerShell candidate is not active; ML withheld",
                "withheld",
            )
        artifact_path = str(resolved.get("artifact_path") or "")
        if not artifact_path or not Path(artifact_path).is_file():
            logger.warning(
                "PowerShell ML withheld for %s: selected artifact is unavailable (%s)",
                file_name,
                artifact_path or "no path",
            )
            _record_detail("withheld", reason="artifact_unavailable")
            return (
                None,
                "the selected PowerShell candidate artifact is unavailable; "
                "ML withheld",
                "withheld",
            )
        try:
            service = _script_inference_service(resolved)
            result = service.analyze(Path(storage_path))
        except Exception as exc:  # noqa: BLE001 - service failure is reported
            logger.warning(
                "Script inference service unavailable for %s: %s", file_name, exc
            )
            _record_detail("inference_error", reason="service_error")
            return None, f"{type(exc).__name__}: {exc}", "unavailable"

        if result.status == "completed" and result.prediction != "Inconclusive":
            selected_identity = (
                str(resolved.get("model_name") or ""),
                str(resolved.get("model_version") or ""),
            )
            if (result.model, result.model_version) != selected_identity:
                logger.error(
                    "Script inference identity mismatch for %s: selected %s v%s, "
                    "loaded %s v%s",
                    file_name,
                    *selected_identity,
                    result.model,
                    result.model_version,
                )
                _record_detail("unavailable", reason="identity_mismatch")
                return (
                    None,
                    "the loaded PowerShell model identity does not match the "
                    "centrally selected candidate; ML withheld",
                    "unavailable",
                )
            from malguard.common.types import MLResult
            from malguard.ml.script_schema import SCHEMA_ID as SCRIPT_SCHEMA_ID

            ml_result = MLResult(
                prediction=1 if result.prediction == "Suspicious" else 0,
                confidence=result.probability,
                model_name=result.model,
                model_version=result.model_version,
                feature_importance={},
                feature_importance_kind="unknown",
                feature_importance_scope="global",
                local_explanation=None,
                feature_schema_id=SCRIPT_SCHEMA_ID,
                schema_id=SCRIPT_SCHEMA_ID,
                active_features=result.active_features,
                feature_count=result.feature_count,
                detected_language=result.detected_language,
                language_eligible=result.language_eligible,
                threshold=result.threshold,
                threshold_source=(
                    "sidecar.threshold"
                    if result.threshold is not None
                    else "estimator_default"
                ),
            )
            ml_result = self._govern_ml_result(
                ml_result,
                sidecar=(
                    result.governance
                    if isinstance(result.governance, dict)
                    else None
                ),
            )
            logger.info(
                "PowerShell %s v%s scored %s: probability=%.4f threshold=%.4f "
                "prediction=%s language=%s",
                result.model,
                result.model_version,
                file_name,
                result.probability,
                result.threshold,
                result.prediction,
                result.detected_language,
            )
            _record_detail(
                "predicted",
                detected_language=result.detected_language,
                language_eligible=result.language_eligible,
            )
            return ml_result, None, "predicted"

        # Inconclusive or failed. Preserve the service's structured status: a
        # completed run with an abstention is a compatibility refusal, while a
        # non-completed run is an inference error.
        detail_status = (
            result.inference_status
            if result.status == "completed"
            else "inference_error"
        )
        if detail_status == "completed":
            detail_status = "withheld"
        _record_detail(
            detail_status,
            detected_language=result.detected_language,
            language_eligible=result.language_eligible,
        )
        ml_error = result.error or result.ml_error or "Script analysis produced no verdict"
        outcome = "withheld" if result.status == "completed" else "unavailable"
        if result.inference_status == "unsupported_language":
            # The build has no model for this language. The verdict is decided
            # from the static evidence instead, and says so: the basis travels
            # to determine_system_outcome and onto the result page.
            _record_detail(
                detail_status,
                static_only_basis=(
                    "static analysis only: no "
                    f"{result.detected_language or 'script'} model in this build"
                ),
            )
        logger.info("PowerShell withheld for %s: %s", file_name, ml_error)
        return None, ml_error, outcome

    def _predict_legacy_office(
        self,
        storage_path: str | None,
        file_name: str,
        secondary: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Route a legacy Office upload to its dedicated model, or withhold.

        Each supported legacy family is served by its own registered model:
        ``.xls`` uploads are scored by the active Excel model
        (``legacy_office``), ``.doc`` uploads by the separate legacy Word model
        (``legacy_word``), and the ``.ppt`` family (``.ppt``/``.pps``/``.ppa``
        /``.ppam``/``.pot``, the ``_LEGACY_PPT_SUFFIXES`` gate) by the
        dedicated PowerPoint model (``legacy_powerpoint``). Every serving
        gate is extension-strict, so no format can ever be routed to the
        wrong legacy model by extension confusion.

        Each active model is resolved through the production model registry
        and loaded by its existing loading mechanism (hash-verified
        sidecar-bound artifact). Features come from the existing static
        document-malware extractor (``malguard.ml.document_malware_features``),
        producing exactly the canonical 88 measured keys of the
        document_malware schema (21ea8c11811f05a1) in canonical order. The
        model's frozen validation-selected threshold is read from its own
        sidecar and applied unchanged; it is never modified here.

        Inference failures degrade to ``unavailable`` / ``withheld`` outcomes;
        they never raise out of the analysis.
        """
        suffix = Path(file_name or "").suffix.lower()
        if suffix == ".doc":
            return self._predict_legacy_word(storage_path, file_name, secondary)
        if suffix == ".xls":
            return self._score_legacy_document(
                storage_path,
                file_name,
                ".xls",
                "legacy_office",
                "legacy Excel",
                secondary,
            )
        if suffix in _LEGACY_PPT_SUFFIXES:
            return self._predict_legacy_ppt(storage_path, file_name, secondary)
        # Extension-level gate: the approved Excel model is .xls-only.
        # Anything else (and .ppt-family failures inside the dedicated branch)
        # remains static-only and must never reach either legacy model.
        logger.info(
            "Legacy-office ML withheld for %s: extension %r is outside the "
            "legacy Office models' validated populations",
            file_name,
            suffix,
        )
        return (
            None,
            "legacy Office models score .xls/.doc/.ppt-family files only; "
            f"{suffix or 'extensionless'} files are statically analysed only",
            "withheld",
        )

    def _predict_legacy_word(
        self,
        storage_path: str | None,
        file_name: str,
        secondary: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Score a legacy Word (.doc) upload with the active legacy-word model.

        Separate registry identity (``legacy_word``) from the legacy Excel
        model (``legacy_office``): the two coexist independently and neither
        activation replaces the other. The serving gate is extension-strict:
        ``.doc`` only. The benign training population of the Word model is
        exclusively legacy .doc (OLE CFB), so ``.docx``/``.docm`` uploads are
        outside the validated population and stay on their existing
        static-analysis paths.
        """
        suffix = Path(file_name or "").suffix.lower()
        if suffix != ".doc":
            logger.info(
                "Legacy-word ML withheld for %s: extension %r is outside the "
                "legacy Word model's validated population (.doc only)",
                file_name,
                suffix,
            )
            return (
                None,
                "legacy Word model scores .doc files only; "
                f"{suffix or 'extensionless'} files are statically analysed only",
                "withheld",
            )
        return self._score_legacy_document(
            storage_path, file_name, ".doc", "legacy_word", "legacy Word", secondary
        )

    def _score_legacy_document(
        self,
        storage_path: str | None,
        file_name: str,
        allowed_ext: str,
        target_analyzer: str,
        label: str,
        secondary: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Shared legacy-document scoring core (Excel and Word models).

        Compatibility gate -> 88-feature static extraction -> active model
        resolved through the production registry for ``target_analyzer`` ->
        fail-closed sidecar threshold -> engine inference -> frozen threshold
        applied post-hoc. Failures degrade to ``withheld`` / ``unavailable``.
        """
        if not storage_path:
            logger.warning("Legacy-document analysis has no storage path: %s", file_name)
            return None, f"no storage path for {label.lower()} analysis", "unavailable"
        try:
            from malguard.ml.model_refresh import maybe_refresh_on_generation_change

            maybe_refresh_on_generation_change(self.inference_service)
            # Compatibility gate (raises UnsupportedFileType without a record).
            self.inference_service.check("legacy_office", target_analyzer)
            precomputed, section_problem = precomputed_section(
                secondary, "legacy_document", label
            )
            if section_problem:
                return None, section_problem, "unavailable"
            if precomputed is not None:
                features = precomputed
            else:
                from malguard.ml.document_malware_features import (
                    extract_document_malware_features,
                )

                features = extract_document_malware_features(
                    Path(storage_path).read_bytes()
                )
            resolved = self._resolve_selected_model(target_analyzer)
            if resolved is None:
                logger.info("no eligible %s model; ML withheld for %s", label, file_name)
                return None, f"no eligible {label.lower()} model registered", "withheld"
            model_name, model_version, sidecar_path = resolved
            threshold, threshold_source = self._legacy_threshold(sidecar_path)
            if threshold is None:
                # Fail closed: a model without a usable declared threshold must
                # not fall back to the estimator's default decision rule.
                logger.warning(
                    "selected %s model %s v%s declares no usable threshold; "
                    "ML withheld for %s",
                    label,
                    model_name,
                    model_version,
                    file_name,
                )
                return (
                    None,
                    f"selected {label.lower()} model declares no usable threshold",
                    "withheld",
                )
            engine = self.inference_service.engine
            result = engine.predict(
                features,  # type: ignore[arg-type]  # type: ignore[arg-type]
                model_name=model_name,
                model_version=model_version,
                enforce_pe_subtypes=False,
            )
            if result.confidence is None:
                return None, f"{label} model produced no probability", "unavailable"
            # Apply the frozen validation-selected threshold, unchanged.
            result.prediction = int(result.confidence >= threshold)
            result.threshold = threshold
            result.threshold_source = threshold_source
            logger.info(
                "%s model %s v%s scored %s: probability=%.4f "
                "threshold=%.4f prediction=%s",
                label,
                model_name,
                model_version,
                file_name,
                result.confidence,
                threshold,
                result.prediction,
            )
            return result, None, "predicted"
        except (UnsupportedFileType, FeatureSchemaMismatch) as exc:
            logger.info(
                "ML prediction withheld for %s (%s): %s",
                file_name,
                target_analyzer,
                exc,
            )
            return None, str(exc), "withheld"
        except Exception as exc:  # noqa: BLE001 - reported as an inconclusive run
            logger.warning(
                "ML prediction unavailable for %s (%s): %s",
                file_name,
                target_analyzer,
                f"{type(exc).__name__}: {exc}",
            )
            return None, f"{type(exc).__name__}: {exc}", "unavailable"

    def _predict_legacy_ppt(
        self,
        storage_path: str | None,
        file_name: str,
        secondary: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Score a legacy PowerPoint (.ppt family) upload with the ppt model.

        Dedicated registry identity (``legacy_powerpoint`` target analyzer),
        separate from the legacy Excel and Word models. Features come from the
        dedicated static PowerPoint extractor
        (``malguard.ml.powerpoint_features.extract_ppt_features``, PPT schema
        0.1.0 / d0d9715316cf790d), producing exactly the 45 measured keys in
        canonical order. The model's frozen validation-selected threshold is
        read from its own sidecar and applied unchanged. Failures degrade to
        ``withheld`` / ``unavailable`` and never raise out of the analysis.
        """
        if not storage_path:
            logger.warning("Legacy-PowerPoint analysis has no storage path: %s", file_name)
            return None, "no storage path for legacy PowerPoint analysis", "unavailable"
        try:
            from malguard.ml.model_refresh import maybe_refresh_on_generation_change

            maybe_refresh_on_generation_change(self.inference_service)
            # Compatibility gate (raises UnsupportedFileType without a record).
            self.inference_service.check("legacy_office", "legacy_powerpoint")
            precomputed, section_problem = precomputed_section(
                secondary, "legacy_ppt", "legacy PowerPoint"
            )
            if section_problem:
                return None, section_problem, "unavailable"
            if precomputed is not None:
                features = precomputed
            else:
                from malguard.ml.powerpoint_features import extract_ppt_features

                features = extract_ppt_features(Path(storage_path).read_bytes())
            resolved = self._resolve_selected_model("legacy_powerpoint")
            if resolved is None:
                logger.info("no eligible legacy PowerPoint model; ML withheld for %s", file_name)
                return None, "no eligible legacy PowerPoint model registered", "withheld"
            model_name, model_version, sidecar_path = resolved
            threshold, threshold_source = self._legacy_threshold(sidecar_path)
            if threshold is None:
                logger.warning(
                    "selected legacy PowerPoint model %s v%s declares no usable "
                    "threshold; ML withheld for %s",
                    model_name, model_version, file_name,
                )
                return (
                    None,
                    "selected legacy PowerPoint model declares no usable threshold",
                    "withheld",
                )
            engine = self.inference_service.engine
            result = engine.predict(
                features,  # type: ignore[arg-type]
                model_name=model_name,
                model_version=model_version,
                enforce_pe_subtypes=False,
            )
            if result.confidence is None:
                return None, "legacy PowerPoint model produced no probability", "unavailable"
            result.prediction = int(result.confidence >= threshold)
            result.threshold = threshold
            result.threshold_source = threshold_source
            logger.info(
                "Legacy PowerPoint model %s v%s scored %s: probability=%.4f "
                "threshold=%.4f prediction=%s",
                model_name, model_version, file_name,
                result.confidence, threshold, result.prediction,
            )
            return result, None, "predicted"
        except (UnsupportedFileType, FeatureSchemaMismatch) as exc:
            logger.info("ML prediction withheld for %s (legacy_powerpoint): %s", file_name, exc)
            return None, str(exc), "withheld"
        except Exception as exc:  # noqa: BLE001 - reported as an inconclusive run
            logger.warning(
                "ML prediction unavailable for %s (legacy_powerpoint): %s",
                file_name,
                f"{type(exc).__name__}: {exc}",
            )
            return None, f"{type(exc).__name__}: {exc}", "unavailable"

    def _predict_ooxml_document(
        self,
        storage_path: str | None,
        file_name: str,
        secondary: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Route one OOXML package to exactly one dedicated contract.

        Identification is structural, not nominal. The package's own
        ``[Content_Types].xml`` and part layout decide whether it is
        WordprocessingML or SpreadsheetML, macro-free or macro-enabled; the
        upload's filename is never consulted. PresentationML is delegated to the
        unchanged PowerPoint branch first, so ``pptx_candidate v0.6.0`` keeps its
        exact serving behaviour.

        A package that is unreadable, declares no canonical main part, or
        resolves to no supported Word/Excel subtype is withheld with a stated
        reason. It is never handed to the nearest model by extension, never
        handed to a legacy CFB model, and never handed to a shared Office model
        (there is no longer one to hand it to).
        """
        if not storage_path:
            logger.warning("OOXML analysis has no storage path: %s", file_name)
            return None, "no storage path for OOXML analysis", "unavailable"
        try:
            from malguard.ml.ooxml_document_features import features_from_summary
            from malguard.ml.ooxml_document_schema import TARGET_BY_SUBTYPE

            # The worker already ran the structural inspection. Once a worker
            # bundle exists, a missing or failed section is unavailability, not
            # an invitation to re-read the untrusted upload in the API process.
            precomputed, section_problem = precomputed_section(
                secondary, "ooxml", "OOXML"
            )
            if section_problem:
                return None, section_problem, "unavailable"
            if precomputed is not None:
                summary = None
                subtype = (precomputed.get("subtype") or "").strip().lower()
                package_readable = precomputed.get("package_readable")
                has_content_types = precomputed.get("has_content_types")
                content_types_readable = precomputed.get("content_types_readable")
                root_part_present = precomputed.get("root_part_present")
                presentationml = bool(precomputed.get("is_presentationml"))
                features = precomputed.get("features")
                limits_truncated = bool(precomputed.get("limits_truncated"))
                truncated_reason = precomputed.get("truncated_reason")
            else:
                from malguard.analyzers.ooxml.package import inspect_package

                path = Path(storage_path)
                summary = inspect_package(path)
                subtype = (summary.subtype or "").strip().lower()
                package_readable = summary.package_readable
                has_content_types = summary.has_content_types
                content_types_readable = summary.content_types_readable
                root_part_present = summary.root_part_present
                presentationml = _is_presentationml_package(path.read_bytes())
                features = None
                limits_truncated = summary.limits_truncated
                truncated_reason = summary.truncated_reason

            # A walk that stopped at the metadata/entry/byte budget saw only
            # part of the package. Counts and absence-of-part observations from
            # a partial walk are not a complete structural vector, so no
            # Word/Excel model may score it.
            if limits_truncated:
                logger.info(
                    "OOXML ML withheld for %s: package inspection truncated (%s)",
                    file_name,
                    truncated_reason or "unknown reason",
                )
                return (
                    None,
                    "OOXML package inspection was truncated at the metadata/entry "
                    f"budget ({truncated_reason or 'unknown reason'}); structural "
                    "features are incomplete",
                    "withheld",
                )

            # PresentationML keeps its existing, separately tested serving
            # branch. The content-type/part sniff is bytes-only and identical to
            # the pre-mission behaviour.
            if presentationml:
                return self._predict_pptx_ooxml(storage_path, file_name, secondary)

            if not package_readable:
                logger.info(
                    "OOXML ML withheld for %s: package is not readable as an OPC "
                    "archive",
                    file_name,
                )
                return None, "OOXML package is not readable as an OPC archive", "withheld"
            if not has_content_types or not content_types_readable:
                logger.info(
                    "OOXML ML withheld for %s: package has no readable "
                    "[Content_Types].xml",
                    file_name,
                )
                return (
                    None,
                    "OOXML package has no readable [Content_Types].xml",
                    "withheld",
                )
            if subtype not in TARGET_BY_SUBTYPE:
                logger.info(
                    "OOXML ML withheld for %s: structural subtype %r has no "
                    "dedicated Word/Excel contract",
                    file_name,
                    subtype,
                )
                return (
                    None,
                    f"OOXML structural subtype {subtype or 'undetermined'!r} "
                    "has no dedicated Word/Excel model",
                    "withheld",
                )
            if not root_part_present:
                logger.info(
                    "OOXML ML withheld for %s: package does not contain its "
                    "canonical %s main part",
                    file_name,
                    subtype,
                )
                return (
                    None,
                    f"OOXML package does not contain its canonical {subtype} main part",
                    "withheld",
                )

            target = TARGET_BY_SUBTYPE[subtype]
            if features is None:
                if precomputed is not None:
                    # A worker bundle that carries the package section but no
                    # feature vector is incomplete; never re-derive or re-parse
                    # in the API process.
                    return (
                        None,
                        "worker did not provide OOXML structural features",
                        "unavailable",
                    )
                features = features_from_summary(summary, subtype)
            from malguard.ml.model_refresh import maybe_refresh_on_generation_change

            maybe_refresh_on_generation_change(self.inference_service)
            # The routing decision is the compatibility + structural-subtype
            # gate. It may select only the dedicated contract for this subtype.
            decision = self.inference_service.route(
                features, file_type="ooxml", structural_subtype=subtype  # type: ignore[arg-type]
            )
            if not decision.may_predict:
                reason = decision.headline or (
                    f"no eligible {subtype} OOXML model for this package"
                )
                logger.info(
                    "OOXML ML withheld for %s (structural_subtype=%s): %s",
                    file_name,
                    subtype,
                    reason,
                )
                return None, reason, "withheld"
            contract = decision.candidate.capability.supported_format
            if contract != target:
                logger.warning(
                    "OOXML routing selected %s for %s, but the dedicated contract "
                    "is %s; withholding",
                    contract,
                    subtype,
                    target,
                )
                return (
                    None,
                    f"OOXML routing selected the wrong contract ({contract}) for "
                    f"{subtype}",
                    "withheld",
                )
            self.inference_service.check("ooxml", target)

            resolved = self._resolve_selected_model(target)
            if resolved is None:
                logger.info("no eligible %s model; ML withheld for %s", target, file_name)
                return None, f"no eligible {target} model registered", "withheld"
            model_name, model_version, sidecar_path = resolved
            threshold, threshold_source = self._legacy_threshold(sidecar_path)
            if threshold is None:
                logger.warning(
                    "selected %s model %s v%s declares no usable threshold; ML "
                    "withheld for %s",
                    target,
                    model_name,
                    model_version,
                    file_name,
                )
                return (
                    None,
                    f"selected {target} model declares no usable threshold",
                    "withheld",
                )
            engine = self.inference_service.engine
            result = engine.predict(
                features,  # type: ignore[arg-type]
                model_name=model_name,
                model_version=model_version,
                enforce_pe_subtypes=False,
            )
            if result.confidence is None:
                return None, f"{target} model produced no probability", "unavailable"
            would = int(result.confidence >= threshold)
            if self._report_only_flag(sidecar_path):
                result.report_only = True
                result.shadow_prediction = would
                result.prediction = 0
                result.threshold = threshold
                result.threshold_source = threshold_source
                logger.info(
                    "%s model %s v%s (report-only, structural_subtype=%s) scored "
                    "%s: probability=%.4f threshold=%.4f would-be=%s "
                    "(shadow mode: not enforced)",
                    target,
                    model_name,
                    model_version,
                    subtype,
                    file_name,
                    result.confidence,
                    threshold,
                    "malicious" if would else "benign",
                )
                return result, None, "predicted"
            result.prediction = would
            result.threshold = threshold
            result.threshold_source = threshold_source
            logger.info(
                "%s model %s v%s scored %s (structural_subtype=%s): "
                "probability=%.4f threshold=%.4f prediction=%s",
                target,
                model_name,
                model_version,
                file_name,
                subtype,
                result.confidence,
                threshold,
                result.prediction,
            )
            return result, None, "predicted"
        except (UnsupportedFileType, FeatureSchemaMismatch) as exc:
            logger.info(
                "ML prediction withheld for %s (ooxml structural subtype): %s",
                file_name,
                exc,
            )
            return None, str(exc), "withheld"
        except Exception as exc:  # noqa: BLE001 - reported as an inconclusive run
            logger.warning(
                "ML prediction unavailable for %s (ooxml structural subtype): %s",
                file_name,
                f"{type(exc).__name__}: {exc}",
            )
            return None, f"{type(exc).__name__}: {exc}", "unavailable"

    def _predict_msi(
        self,
        storage_path: str | None,
        file_name: str,
        secondary: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Score an MSI upload with the dedicated msi_candidate.

        The executor first confirms the package is a genuine MSI database
        through the MSI analyzer (structural identification, never the
        extension alone), then extracts MSI ML features and routes to the
        dedicated ``msi`` target analyzer. Only ``msi_candidate`` may answer;
        PE, legacy Office and every other format stay with their own routes.

        The candidate is active in report-only mode: the score and would-be
        verdict are recorded, nothing is enforced.
        """
        if not storage_path:
            logger.warning("MSI analysis has no storage path: %s", file_name)
            return None, "no storage path for MSI analysis", "unavailable"
        try:
            precomputed, section_problem = precomputed_section(
                secondary, "msi", "MSI"
            )
            if section_problem:
                return None, section_problem, "unavailable"
            if precomputed is not None:
                inventory_readable = precomputed.get("inventory_readable")
                confirmed = precomputed.get("confirmed")
                features = precomputed.get("features")
            else:
                from pathlib import Path as _Path

                from malguard.analyzers.msi.package import inspect_msi_file

                path = _Path(storage_path)
                # Structural identification: confirm the package is a genuine
                # MSI database. The extension alone is never sufficient.
                summary = inspect_msi_file(path)
                inventory_readable = summary.inventory_readable
                confirmed = summary.confirmed
                features = None
            if not inventory_readable:
                logger.info(
                    "MSI ML withheld for %s: package is not readable as a CFB "
                    "archive", file_name
                )
                return None, "MSI package is not readable as a CFB archive", "withheld"
            if not confirmed:
                logger.info(
                    "MSI ML withheld for %s: no MSI database evidence "
                    "(structural identification failed)", file_name
                )
                return (
                    None,
                    "MSI package has no MSI database evidence",
                    "withheld",
                )

            if features is None:
                if precomputed is not None:
                    # The worker declined to build MSI features even though the
                    # package passed identification; re-reading it in the API
                    # process would defeat the isolation boundary.
                    return (
                        None,
                        "worker did not provide MSI features",
                        "unavailable",
                    )
                from malguard.ml.msi_document_features import extract_msi_ml_features

                features = extract_msi_ml_features(Path(storage_path))
            from malguard.ml.model_refresh import maybe_refresh_on_generation_change

            maybe_refresh_on_generation_change(self.inference_service)
            # Compatibility gate: only the msi contract may score MSI files.
            self.inference_service.check("msi", "msi")

            resolved = self._resolve_selected_model("msi")
            if resolved is None:
                logger.info("no eligible MSI model; ML withheld for %s", file_name)
                return None, "no eligible MSI model registered", "withheld"
            model_name, model_version, sidecar_path = resolved
            threshold, threshold_source = self._legacy_threshold(sidecar_path)
            if threshold is None:
                logger.warning(
                    "selected MSI model %s v%s declares no usable threshold; "
                    "ML withheld for %s",
                    model_name, model_version, file_name,
                )
                return (
                    None,
                    "selected MSI model declares no usable threshold",
                    "withheld",
                )
            engine = self.inference_service.engine
            result = engine.predict(
                features,  # type: ignore[arg-type]
                model_name=model_name,
                model_version=model_version,
                enforce_pe_subtypes=False,
            )
            if result.confidence is None:
                return None, "MSI model produced no probability", "unavailable"
            would = int(result.confidence >= threshold)
            if self._report_only_flag(sidecar_path):
                result.report_only = True
                result.shadow_prediction = would
                result.prediction = 0
                result.threshold = threshold
                result.threshold_source = threshold_source
                logger.info(
                    "MSI model %s v%s (report-only) scored %s: "
                    "probability=%.4f threshold=%.4f would-be=%s "
                    "(shadow mode: not enforced)",
                    model_name, model_version, file_name,
                    result.confidence, threshold,
                    "malicious" if would else "benign",
                )
                return result, None, "predicted"
            result.prediction = would
            result.threshold = threshold
            result.threshold_source = threshold_source
            logger.info(
                "MSI model %s v%s scored %s: probability=%.4f "
                "threshold=%.4f prediction=%s",
                model_name, model_version, file_name,
                result.confidence, threshold, result.prediction,
            )
            return result, None, "predicted"
        except (UnsupportedFileType, FeatureSchemaMismatch) as exc:
            logger.info("ML prediction withheld for %s (msi): %s", file_name, exc)
            return None, str(exc), "withheld"
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "ML prediction unavailable for %s (msi): %s",
                file_name, f"{type(exc).__name__}: {exc}",
            )
            return None, f"{type(exc).__name__}: {exc}", "unavailable"

    def _identify_archive_format(self, path: Path) -> str | None:
        """Identify archive format by magic bytes, never extension alone.

        Returns one of "zip", "rar", "7z", "tar", "gzip" or None when the
        file is not a recognizable archive.
        """
        from malguard.analyzers.archive.format import detect_archive_format

        fmt = detect_archive_format(path)
        # Historical target name for 7-Zip; the shared detector uses the
        # short format key so analyzer and ML routing agree.
        return "sevenzip" if fmt == "7z" else fmt

    def _predict_archive(
        self,
        storage_path: str | None,
        file_name: str,
        secondary: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Score an archive upload with the dedicated format-specific candidate.

        The executor first confirms the file's structural format through magic
        bytes (never the extension alone), then extracts format-specific ML
        features and routes to the dedicated target analyzer. Only the
        matching candidate may answer; ZIP never routes to the RAR candidate,
        TAR never routes to the GZIP candidate, etc.

        A `.tar.gz` upload is routed once to GZIP (the outer container); its
        inner TAR metadata may be used as GZIP features but the file is never
        passed through both model routes.

        Every archive candidate is active in report-only mode: scores and
        shadow verdicts are recorded, nothing is enforced.
        """
        if not storage_path:
            logger.warning("Archive analysis has no storage path: %s", file_name)
            return None, "no storage path for archive analysis", "unavailable"
        fmt = None
        try:
            from pathlib import Path as _Path

            from malguard.ml.archive_schemas import FORMAT_BY_TARGET, TARGET_BY_FORMAT

            path = _Path(storage_path)
            fmt = self._identify_archive_format(path)
            if fmt is None:
                logger.info(
                    "Archive ML withheld for %s: no recognizable archive structure", file_name
                )
                return None, "no recognizable archive structure", "withheld"

            # Identification returns the target name for 7-Zip ("sevenzip"),
            # while TARGET_BY_FORMAT is keyed by the short format name ("7z").
            # Resolve through the inverse map so every format reaches its own
            # analyzer instead of raising KeyError at serving time.
            target = TARGET_BY_FORMAT[FORMAT_BY_TARGET[fmt]]

            # Prefer the worker's feature bundle (already extracted beside the
            # analyzer). A bundle that exists but lacks this section is an
            # explicit unavailability: the API process never re-parses the
            # untrusted upload after the worker already declined to.
            precomputed, section_problem = precomputed_section(
                secondary, "archive", "archive"
            )
            if section_problem:
                return None, section_problem, "unavailable"
            extraction: dict[str, Any] | None = None
            if precomputed is not None:
                if precomputed.get("format") != fmt:
                    return (
                        None,
                        f"worker extracted {precomputed.get('format')!r} features "
                        f"for a {fmt} upload",
                        "unavailable",
                    )
                features = precomputed.get("features")
                if not isinstance(features, dict):
                    return None, "worker archive features are missing", "unavailable"
                raw_status = precomputed.get("extraction")
                if isinstance(raw_status, dict):
                    extraction = raw_status
            else:
                from malguard.ml.archive_7z_features import (
                    extract_sevenzip_features_with_status,
                )
                from malguard.ml.archive_gzip_features import (
                    extract_gzip_features_with_status,
                )
                from malguard.ml.archive_rar_features import (
                    extract_rar_features_with_status,
                )
                from malguard.ml.archive_tar_features import (
                    extract_tar_features_with_status,
                )
                from malguard.ml.archive_zip_features import (
                    extract_zip_features_with_status,
                )

                # Extract format-specific features.
                if fmt == "zip":
                    features, status = extract_zip_features_with_status(path)
                elif fmt == "rar":
                    features, status = extract_rar_features_with_status(path)
                elif fmt == "sevenzip":
                    features, status = extract_sevenzip_features_with_status(path)
                elif fmt == "tar":
                    features, status = extract_tar_features_with_status(path)
                elif fmt == "gzip":
                    features, status = extract_gzip_features_with_status(path)
                else:  # pragma: no cover - unreachable given TARGET_BY_FORMAT keys
                    return None, "unsupported archive format: " + fmt, "withheld"
                extraction = status.to_dict()

            if not features.get(fmt + "_archive_readable", 0.0):
                logger.info(
                    "Archive ML withheld for %s: %s structure not readable", file_name, fmt
                )
                return None, fmt + " archive structure not readable", "withheld"

            if extraction is not None and not (
                extraction.get("readable") and not extraction.get("truncated")
            ):
                reason = extraction.get("reason") or "incomplete extraction"
                logger.info(
                    "Archive ML withheld for %s: %s extraction incomplete (%s)",
                    file_name, fmt, reason,
                )
                return None, f"{fmt} extraction incomplete: {reason}", "withheld"
            # Older worker bundles predate the explicit status; the numeric
            # truncation flag is still authoritative for them.
            if extraction is None and features.get(fmt + "_limits_truncated", 0.0):
                logger.info(
                    "Archive ML withheld for %s: %s extraction truncated",
                    file_name, fmt,
                )
                return None, f"{fmt} extraction incomplete: limits_truncated", "withheld"

            from malguard.ml.archive_schemas import ARCHIVE_SCHEMAS

            contract = next(
                (schema for schema in ARCHIVE_SCHEMAS if schema.label == fmt), None
            )
            if contract is not None:
                missing = sorted(contract.required_keys.difference(features))
                if missing:
                    logger.info(
                        "Archive ML withheld for %s: %s feature contract is "
                        "incomplete (%s)",
                        file_name, fmt, ", ".join(missing[:5]),
                    )
                    return (
                        None,
                        f"{fmt} feature contract is incomplete: "
                        + ", ".join(missing[:5]),
                        "withheld",
                    )

            from malguard.ml.model_refresh import maybe_refresh_on_generation_change

            maybe_refresh_on_generation_change(self.inference_service)
            # Compatibility gate: only the matching archive contract may score.
            self.inference_service.check("archive", target)

            resolved = self._resolve_selected_model(target)
            if resolved is None:
                logger.info(
                    "no eligible %s model; ML withheld for %s", target, file_name
                )
                return None, "no eligible %s model registered" % target, "withheld"
            model_name, model_version, sidecar_path = resolved
            threshold, threshold_source = self._legacy_threshold(sidecar_path)
            if threshold is None:
                logger.warning(
                    "selected %s model %s v%s declares no usable threshold; "
                    "ML withheld for %s",
                    target, model_name, model_version, file_name,
                )
                return (
                    None,
                    "selected %s model declares no usable threshold" % target,
                    "withheld",
                )
            engine = self.inference_service.engine
            result = engine.predict(
                features,  # type: ignore[arg-type]
                model_name=model_name,
                model_version=model_version,
                enforce_pe_subtypes=False,
            )
            if result.confidence is None:
                return None, "%s model produced no probability" % fmt, "unavailable"
            would = int(result.confidence >= threshold)
            if self._report_only_flag(sidecar_path):
                result.report_only = True
                result.shadow_prediction = would
                result.prediction = 0
                result.threshold = threshold
                result.threshold_source = threshold_source
                logger.info(
                    "%s model %s v%s (report-only) scored %s: "
                    "probability=%.4f threshold=%.4f would-be=%s "
                    "(shadow mode: not enforced)",
                    fmt, model_name, model_version, file_name,
                    result.confidence, threshold,
                    "malicious" if would else "benign",
                )
                return result, None, "predicted"
            result.prediction = would
            result.threshold = threshold
            result.threshold_source = threshold_source
            logger.info(
                "%s model %s v%s scored %s: probability=%.4f "
                "threshold=%.4f prediction=%s",
                fmt, model_name, model_version, file_name,
                result.confidence, threshold, result.prediction,
            )
            return result, None, "predicted"
        except (UnsupportedFileType, FeatureSchemaMismatch) as exc:
            logger.info("ML prediction withheld for %s (archive %s): %s", file_name, fmt, exc)
            return None, str(exc), "withheld"
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "ML prediction unavailable for %s (archive %s): %s",
                file_name, fmt, f"{type(exc).__name__}: {exc}",
            )
            return None, f"{type(exc).__name__}: {exc}", "unavailable"

    def _predict_pptx_ooxml(
        self,
        storage_path: str | None,
        file_name: str,
        secondary: dict[str, Any] | None = None,
    ) -> tuple[Any, str | None, str]:
        """Score OOXML uploads that are actually PowerPoint packages.

        The ``ooxml`` analyzer covers word/xl/presentation packages alike, so
        the branch first sniffs the package structure itself (in-memory,
        bytes-only): only packages whose ``[Content_Types].xml`` or parts
        declare PresentationML are scored by the dedicated pptx model
        (``powerpoint_ooxml`` target analyzer). Word and Excel OOXML packages
        are withheld exactly as before this branch existed. Features come from
        ``malguard.ml.powerpoint_features.extract_pptx_features`` (PPTX schema
        0.2.0 / 88111e69cad47b76, 62 keys in canonical order); the frozen
        validation-selected threshold and the report-only declaration both come
        from the model's own sidecar.
        Failures degrade to ``withheld`` / ``unavailable``.
        """
        if not storage_path:
            logger.warning("OOXML analysis has no storage path: %s", file_name)
            return None, "no storage path for OOXML analysis", "unavailable"
        try:
            precomputed, section_problem = precomputed_section(
                secondary, "ooxml", "PowerPoint OOXML"
            )
            if section_problem:
                return None, section_problem, "unavailable"
            if precomputed is not None:
                if precomputed.get("limits_truncated"):
                    return (
                        None,
                        "OOXML package inspection was truncated at the metadata/"
                        "entry budget; PowerPoint structural features are "
                        "incomplete",
                        "withheld",
                    )
                presentationml = bool(precomputed.get("is_presentationml"))
                pptx_features = precomputed.get("pptx_features")
            else:
                presentationml = _is_presentationml_package(
                    Path(storage_path).read_bytes()
                )
                pptx_features = None
            if not presentationml:
                logger.info(
                    "OOXML ML withheld for %s: package is not PresentationML "
                    "(Word/Excel packages stay outside the PowerPoint model's "
                    "validated population)",
                    file_name,
                )
                return (
                    None,
                    "PowerPoint OOXML model scores PresentationML packages only",
                    "withheld",
                )
            from malguard.ml.model_refresh import maybe_refresh_on_generation_change

            maybe_refresh_on_generation_change(self.inference_service)
            # Compatibility gate (raises UnsupportedFileType without a record).
            self.inference_service.check("ooxml", "powerpoint_ooxml")
            from malguard.execution.secondary_features import section_error

            error = section_error(pptx_features)
            if error:
                return (
                    None,
                    f"PowerPoint OOXML feature extraction failed: {error}",
                    "unavailable",
                )
            if isinstance(pptx_features, dict):
                features = pptx_features
            elif precomputed is not None:
                # A worker bundle that carries the package section but no
                # feature vector is incomplete; never re-parse here.
                return (
                    None,
                    "worker did not provide PowerPoint OOXML features",
                    "unavailable",
                )
            else:
                from malguard.ml.powerpoint_features import extract_pptx_features

                features = extract_pptx_features(Path(storage_path).read_bytes())
            resolved = self._resolve_selected_model("powerpoint_ooxml")
            if resolved is None:
                logger.info("no eligible PowerPoint OOXML model; ML withheld for %s", file_name)
                return None, "no eligible PowerPoint OOXML model registered", "withheld"
            model_name, model_version, sidecar_path = resolved
            threshold, threshold_source = self._legacy_threshold(sidecar_path)
            if threshold is None:
                logger.warning(
                    "selected PowerPoint OOXML model %s v%s declares no usable "
                    "threshold; ML withheld for %s",
                    model_name, model_version, file_name,
                )
                return (
                    None,
                    "selected PowerPoint OOXML model declares no usable threshold",
                    "withheld",
                )
            engine = self.inference_service.engine
            result = engine.predict(
                features,  # type: ignore[arg-type]
                model_name=model_name,
                model_version=model_version,
                enforce_pe_subtypes=False,
            )
            if result.confidence is None:
                return None, "PowerPoint OOXML model produced no probability", "unavailable"
            would = int(result.confidence >= threshold)
            if self._report_only_flag(sidecar_path):
                # Shadow (report-only) mode: the score and would-be verdict are
                # recorded for real-traffic evidence, but nothing is enforced.
                # ``prediction`` stays 0 so downstream consumers never act on a
                # verdict whose validation is not yet complete.
                result.report_only = True
                result.shadow_prediction = would
                result.prediction = 0
                result.threshold = threshold
                result.threshold_source = threshold_source
                logger.info(
                    "PowerPoint OOXML model %s v%s (report-only) scored %s: "
                    "probability=%.4f threshold=%.4f would-be=%s "
                    "(shadow mode: not enforced)",
                    model_name, model_version, file_name,
                    result.confidence, threshold,
                    "malicious" if would else "benign",
                )
                return result, None, "predicted"
            result.prediction = would
            result.threshold = threshold
            result.threshold_source = threshold_source
            logger.info(
                "PowerPoint OOXML model %s v%s scored %s: probability=%.4f "
                "threshold=%.4f prediction=%s",
                model_name, model_version, file_name,
                result.confidence, threshold, result.prediction,
            )
            return result, None, "predicted"
        except (UnsupportedFileType, FeatureSchemaMismatch) as exc:
            logger.info("ML prediction withheld for %s (powerpoint_ooxml): %s", file_name, exc)
            return None, str(exc), "withheld"
        except Exception as exc:  # noqa: BLE001 - reported as an inconclusive run
            logger.warning(
                "ML prediction unavailable for %s (powerpoint_ooxml): %s",
                file_name,
                f"{type(exc).__name__}: {exc}",
            )
            return None, f"{type(exc).__name__}: {exc}", "unavailable"

    @staticmethod
    def _report_only_flag(sidecar_path: Path) -> bool:
        """Whether the selected model is declared shadow (report-only).

        Read from the model's own sidecar (fail-closed to ``False`` -- a model
        without a declaration enforces its verdict, exactly as before shadow
        mode existed). Declared in the same file as the frozen threshold so the
        enforcement decision lives with the model it belongs to.
        """
        import json as _json

        try:
            meta = _json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
            return meta.get("report_only") is True
        except Exception:  # noqa: BLE001 - fail closed
            return False

    @staticmethod
    def _legacy_threshold(sidecar_path: Path) -> tuple[float | None, str]:
        """The frozen threshold declared by the selected model, and its source.

        Read from the model's own sidecar in the production registry (the same
        file the registry integrity-verified the artifact against), so the
        decision rule lives with the model it belongs to and is never hardcoded
        or adjusted at serving time. The source string is returned with the
        value so the analysis reports where the boundary came from instead of
        leaving that field empty.
        """
        import json as _json

        from malguard.ml.threshold import resolve_threshold

        try:
            meta = _json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
            # A declared but invalid threshold raises, and the caller withholds;
            # it never falls back to the estimator default. A missing threshold
            # returns None, which these legacy paths also treat as "withhold".
            declaration = resolve_threshold(meta)
            return declaration.value, declaration.source
        except Exception:  # noqa: BLE001 - fail closed on any sidecar problem
            return None, ""

    @staticmethod
    def _pe_subtype(
        features: dict[str, Any],
        file_type: str,
        storage_path: str | None = None,
    ) -> str | None:
        """Name a PE subtype from extracted features or bounded raw headers.

        Raw-header fallback is display and routing evidence only; it never
        adds features to the model input. Unknown or unreadable headers fail
        closed and remain UNKNOWN.
        """
        if file_type != "pe":
            return None
        try:
            from malguard.ml.pe_subtypes import CLR_HEADER_FEATURE, PESubtype

            if storage_path:
                return detect_pe_subtype_from_path(storage_path).subtype.value
            if "machine" in features and CLR_HEADER_FEATURE in features:
                return detect_pe_subtype(features).subtype.value
            return PESubtype.UNKNOWN.value
        except Exception:  # noqa: BLE001 - a naming failure must not fail the job
            logger.debug("PE subtype detection failed for this upload", exc_info=True)
            return "unknown"

    @staticmethod
    def _score(
        features: dict[str, Any],
        ml_result,
        pe_evidence: dict | None = None,
        file_type: str = "",
    ):
        risk_result = risk_engine.compute(
            features, ml_result, pe_evidence=pe_evidence, file_type=file_type
        )
        return risk_result, risk_explainer.explain(risk_result)

    # --------------------------------------------------- trace recording

    @staticmethod
    def _record_worker_stages(trace: DecisionTrace, outcome: WorkerOutcome) -> None:
        """Record what the worker actually reported, nothing more.

        Worker stage frames are observed completed-stage facts. Structural and
        provenance evidence only exist when the frame carried a decodable
        record; anything else is recorded as absent-with-reason rather than
        guessed into shape.
        """
        trace.record(
            TraceStage.WORKER_DISPATCH,
            EventKind.COMPLETED,
            "worker reported a result",
            elapsed_seconds=round(outcome.elapsed_seconds, 3),
            ok=outcome.ok,
            **({"error_kind": outcome.error_kind} if not outcome.ok else {}),  # type: ignore[arg-type]
        )
        for stage_name in outcome.stages:
            stage = _WORKER_STAGE_EVENTS.get(stage_name)
            if stage is not None:
                trace.record(stage, EventKind.COMPLETED, "observed worker stage frame")
            else:
                trace.record(
                    TraceStage.ANALYSIS,
                    EventKind.INFO,
                    "observed unrecognised worker stage frame",
                    stage_name=stage_name,
                )
        structural = outcome.structural
        if structural is None:
            trace.stage_not_run(
                TraceStage.STRUCTURAL_VALIDATION,
                "worker reported no structural evidence",
                after_stage="worker",
            )
        elif structural.get("status") is not None:
            status = str(structural.get("status"))
            # A state is not an outcome: "not checked" and "unsupported" did
            # not complete validation, and an invalid/indeterminate run failed
            # it. Only VALIDATED is a completed structural stage.
            kind = {
                "validated": EventKind.COMPLETED,
                "invalid": EventKind.FAILED,
                "indeterminate": EventKind.FAILED,
                "not_checked": EventKind.WITHHELD,
                "unsupported": EventKind.UNAVAILABLE,
            }.get(status, EventKind.INFO)
            trace.record(
                TraceStage.STRUCTURAL_VALIDATION,
                kind,
                "structural evidence recorded",
                structural_status=status,
                complete=bool(structural.get("complete", False)),
                downstream_eligible=bool(structural.get("downstream_eligible", False)),
            )
        extraction = outcome.extraction
        if extraction is None:
            trace.stage_not_run(
                TraceStage.EXTRACTION_PROVENANCE,
                "worker reported no extraction provenance",
                after_stage="worker",
            )
        elif extraction.get("status") is not None:
            status = str(extraction.get("status"))
            kind = EventKind.FAILED if status == "failed" else EventKind.COMPLETED
            detail = {"extraction_status": status}
            error = extraction.get("extraction_error")
            if error:
                detail["extraction_error"] = error
            trace.record(
                TraceStage.EXTRACTION_PROVENANCE,
                kind,
                "extraction provenance recorded",
                **detail,  # type: ignore[arg-type]
            )

    @staticmethod
    def _record_ml_outcome(
        trace: DecisionTrace,
        outcome: str,
        ml_result,
        ml_error: str | None,
        inference: dict[str, Any] | None = None,
    ) -> None:
        """Record the single inference decision and its outcome.

        ``withheld`` (the model's population/compatibility gate declined) is
        deliberately distinct from ``unavailable`` (an unexpected failure) and
        from ``not_run`` (the analysis never reached inference). The structured
        ``inference`` block keeps the service's own status, so a reader never
        has to classify an abstention from the prose in ``ml_error``.
        """
        detail: dict[str, Any] = {}
        if inference:
            detail.update(
                {
                    key: value
                    for key, value in inference.items()
                    if value is not None
                }
            )
        if ml_result is not None:
            detail.update(
                {
                    # The model's actual answer, not the enforcement-safe stored
                    # placeholder. Report-only keeps both so the trace can never
                    # present the placeholder as the prediction.
                    "prediction": ml_result.effective_prediction,
                    "stored_prediction": ml_result.prediction,
                    "shadow_prediction": ml_result.shadow_prediction,
                    "shadow_prediction_source": ml_result.shadow_prediction_source,
                    "prediction_unavailable_reason": (
                        ml_result.shadow_prediction_unavailable_reason
                    ),
                    "report_only": ml_result.report_only,
                    "prediction_status": (
                        "advisory" if ml_result.prediction_is_advisory else "enforced"
                    ),
                    "confidence": (
                        round(ml_result.confidence, 6)
                        if ml_result.confidence is not None
                        else None
                    ),
                    "model_name": ml_result.model_name,
                    "model_version": ml_result.model_version,
                    "schema_id": ml_result.schema_id,
                    "threshold": ml_result.threshold,
                    "threshold_source": ml_result.threshold_source,
                    "calibration_status": ml_result.calibration_status,
                    "enforcement_eligible": ml_result.enforcement_eligible,
                    "enforcement_reason": ml_result.enforcement_reason,
                    # The configured mode is what the artifact asked for; the
                    # effective mode is what governance actually allowed. Both
                    # are recorded so a bare ``report_only`` (the shadow-serving
                    # flag) is never read as the governance decision.
                    "configured_enforcement_mode": (
                        ml_result.configured_enforcement_mode or None
                    ),
                    "effective_enforcement_mode": (
                        ml_result.effective_enforcement_mode or None
                    ),
                }
            )
        if ml_result is not None and getattr(ml_result, "fallback", None):
            detail["fallback"] = dict(ml_result.fallback)
        if ml_error:
            detail["ml_error"] = ml_error
        kind = {
            "predicted": EventKind.COMPLETED,
            "withheld": EventKind.WITHHELD,
            "unavailable": EventKind.UNAVAILABLE,
        }.get(outcome, EventKind.INFO)
        trace.record(
            TraceStage.ML_PREDICTION,
            kind,
            f"inference outcome: {outcome}",
            **detail,
        )

    @staticmethod
    def _record_risk(trace: DecisionTrace, risk_result) -> None:
        """Record the risk engine's output. Arithmetic untouched by the trace.

        A ``0.0`` score with an ``inconclusive`` level is recorded as exactly
        that (an unscored analysis), never as a measured low risk.
        """
        trace.record(
            TraceStage.RISK_ASSESSMENT,
            EventKind.COMPLETED,
            "risk assessment produced",
            score=risk_result.score,
            level=risk_result.level,
            factor_count=len(risk_result.breakdown),
            score_basis=risk_result.score_basis,
        )

    @staticmethod
    def _record_diagnostics(trace: DecisionTrace, diagnostics) -> None:
        """Record the diagnostics outcome; a stages crash was already caught.

        ``diagnostics_failed`` in the report is the honest marker for a
        diagnostics-generation crash, not a clean-but-empty run.
        """
        detail: dict[str, Any] = {"warnings": ",".join(diagnostics.warnings)}
        if diagnostics.diagnostics_failed:
            kind = EventKind.FAILED
            detail["reason"] = diagnostics.diagnostics_failure
        else:
            kind = EventKind.COMPLETED
        trace.record(
            TraceStage.FEATURE_DIAGNOSTICS,
            kind,
            "feature diagnostics produced",
            observed_count=diagnostics.observed_count,
            measured_count=diagnostics.measured_count,
            policy_filled_count=diagnostics.policy_filled_count,
            unexpected_count=diagnostics.unexpected_count,
            extended_count=diagnostics.extended_count,
            missing_required_count=diagnostics.missing_required_count,
            model_input_status=diagnostics.model_input_status,
            **detail,
        )

    # --------------------------------------------------- diagnostics/envelope

    @staticmethod
    def _diagnose(
        features: dict[str, Any],
        file_type: str,
        extraction,
        ml_result=None,
        *,
        worker_enrichment: dict[str, Any] | None = None,
    ):
        """Feature-quality diagnostics for one extracted vector.

        Read-only over the vector. A diagnostics failure is captured as an
        explicit failed report; it cannot fail the analysis.

        The contract is the one the routed model actually scored against, not
        a generic per-file-type contract: a PE model's 373-name schema must not
        be reported as 165 "unexpected" names just because the universal
        contract is smaller. When no model ran, the current contract for the
        file type is used as the best available declaration.

        OOXML is scored from a second, format-specific vector built in the
        worker (``secondary.ooxml``); the analyzer's container vector is a
        different dict. When a model scored that second vector, diagnostics
        must describe the vector the model actually saw, or every DOCX report
        claims 43 required names are missing from a 28-name container dict.
        """
        try:
            contract = None
            extended_names: tuple[str, ...] | frozenset[str] | None = None
            diagnosed = features
            # The envelope the diagnosed vector's completeness is derived
            # from. For formats whose routed model scores a second vector
            # (archive, OOXML, legacy PowerPoint), this is that vector's own
            # envelope, never the primary analyzer's envelope for a different
            # dict.
            diagnostic_extraction = extraction
            if file_type == "ooxml":
                from malguard.analyzers.ooxml.features import OOXML_METADATA_KEYS

                # ``analysis_mode``/``ooxml_subtype``/``ooxml_family``/
                # ``truncated_reason`` are labels, not model inputs. Judging
                # their string values as feature types manufactures mismatches.
                extended_names = OOXML_METADATA_KEYS
                if ml_result is not None:
                    scored = AnalysisExecutor._scored_ooxml_features(
                        worker_enrichment
                    )
                    if scored is not None:
                        diagnosed = scored
                        contract = AnalysisExecutor._diagnostic_contract(
                            file_type, ml_result
                        )
            elif file_type in _CONTRACT_TYPES:
                contract = AnalysisExecutor._diagnostic_contract(
                    file_type, ml_result, diagnosed
                )
            elif file_type == "archive":
                from malguard.analyzers.archive.features import (
                    ARCHIVE_METADATA_KEYS,
                )

                # ``truncated_reason`` is a label, not a model input. Archives
                # are scored from a second, format-specific vector built in the
                # worker (``secondary.archive``); when a model scored that
                # vector, diagnostics must describe the vector the model saw,
                # not the analyzer's generic container dict.
                extended_names = ARCHIVE_METADATA_KEYS
                if ml_result is not None:
                    scored, label = AnalysisExecutor._scored_archive_features(
                        worker_enrichment
                    )
                    if scored is not None:
                        diagnosed = scored
                        contract = AnalysisExecutor._archive_contract(label)
                        model_envelope = (
                            AnalysisExecutor._archive_model_input_extraction(
                                worker_enrichment, label, scored
                            )
                        )
                        if model_envelope is not None:
                            diagnostic_extraction = model_envelope
            elif file_type == "legacy_office":
                from malguard.analyzers.legacy_office.features import (
                    LEGACY_OFFICE_METADATA_KEYS,
                )

                # ``analysis_mode``/``legacy_subtype``/``subtype_evidence`` are
                # labels, not model inputs. Legacy PowerPoint is scored from a
                # second, format-specific vector built in the worker
                # (``secondary.legacy_ppt``); when a model scored that vector,
                # diagnostics must describe the vector the model saw, not the
                # analyzer's container dict.
                extended_names = LEGACY_OFFICE_METADATA_KEYS
                if ml_result is not None:
                    scored = AnalysisExecutor._scored_legacy_document_features(
                        worker_enrichment
                    )
                    if scored is None:
                        scored = AnalysisExecutor._scored_legacy_ppt_features(
                            worker_enrichment
                        )
                    if scored is not None:
                        diagnosed = scored
                        contract = AnalysisExecutor._diagnostic_contract(
                            file_type, ml_result
                        )
            if file_type == "apk":
                from malguard.analyzers.apk.features import (
                    APK_STATIC_FEATURE_NAMES,
                )

                extended_names = APK_STATIC_FEATURE_NAMES
            elif file_type == "pe":
                from malguard.analyzers.pe.features import (
                    PE_ANALYZER_EXTENSION_NAMES,
                )
                from malguard.ml.ember_pe_schema import (
                    EMBER_PE_FEATURE_NAMES,
                )
                from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES

                # Every PE analyzer layer that is not the routed model's
                # contract is a deliberate measurement, not a schema
                # surprise: the Win64 model reads the 2,568 EMBER names, while
                # subtype detection and the Win32 model read the 373-name PE
                # contract, and the static indicators sit outside both.
                # ``diagnose_features`` still skips whichever set is the
                # active contract, so this union is safe for every PE model.
                extended_names = (
                    *PE_ANALYZER_EXTENSION_NAMES,
                    *PE_FEATURE_NAMES,
                    *EMBER_PE_FEATURE_NAMES,
                )
            elif file_type == "pdf":
                from malguard.analyzers.pdf.features import (
                    PDF_ANALYZER_EXTENSION_NAMES,
                )

                # JavaScript/launch/form/embedded-file/stream observations are
                # independent static security evidence outside the 231-feature
                # model contract. Declaring them extensions keeps them visible
                # without reporting them as schema violations.
                extended_names = PDF_ANALYZER_EXTENSION_NAMES
            return diagnose_features(
                diagnosed,
                contract=contract,
                extraction=diagnostic_extraction,
                extended_names=extended_names,
            )
        except Exception as exc:  # noqa: BLE001 - diagnostics, not enforcement
            logger.exception("feature diagnostics failed for this analysis")
            return failed_diagnostics(exc)

    @staticmethod
    def _scored_archive_features(
        worker_enrichment: dict[str, Any] | None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """The worker-built archive vector the dedicated model scored, and its
        structural format label (``rar``/``zip``/``sevenzip``/``tar``/``gzip``).
        """
        if not isinstance(worker_enrichment, dict):
            return None, None
        secondary = worker_enrichment.get("secondary")
        if not isinstance(secondary, dict):
            return None, None
        section = secondary.get("archive")
        if not isinstance(section, dict):
            return None, None
        candidate = section.get("features")
        if not isinstance(candidate, dict):
            return None, None
        label = section.get("format")
        return candidate, (str(label) if label else None)

    @staticmethod
    def _archive_contract(label: str | None):
        """The dedicated archive schema for one structural format label."""
        if not label:
            return None
        from malguard.ml.archive_schemas import archive_schema_for

        return archive_schema_for(label)

    @staticmethod
    def _archive_model_input_extraction(
        worker_enrichment: dict[str, Any] | None,
        label: str | None,
        features: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """Extraction envelope for the dedicated archive model vector.

        New workers provide ``extraction_provenance`` built by the same
        :class:`ExtractionRecord` contract used elsewhere. Older/injected
        worker bundles that only carry the readable/truncated status are
        normalized through the same builder so diagnostics still derive their
        counts from an envelope for this vector rather than guessing.
        """
        if not isinstance(worker_enrichment, dict):
            return None
        secondary = worker_enrichment.get("secondary")
        if not isinstance(secondary, dict):
            return None
        section = secondary.get("archive")
        if not isinstance(section, dict):
            return None
        record = section.get("extraction_provenance")
        if isinstance(record, dict):
            return record
        raw = section.get("extraction")
        if not isinstance(raw, dict) or not isinstance(features, dict):
            return None
        fmt = str(label or section.get("format") or "")
        if not fmt:
            return None
        from malguard.ml.archive_schemas import build_archive_extraction_record

        return build_archive_extraction_record(
            fmt,
            features,
            readable=bool(raw.get("readable")),
            truncated=bool(raw.get("truncated")),
            reason=str(raw.get("reason")) if raw.get("reason") else None,
        )

    @staticmethod
    def _scored_legacy_document_features(
        worker_enrichment: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """The worker-built 88-feature legacy Word/Excel vector, if any."""
        if not isinstance(worker_enrichment, dict):
            return None
        secondary = worker_enrichment.get("secondary")
        if not isinstance(secondary, dict):
            return None
        return precomputed_section(secondary, "legacy_document", "legacy document")[0]

    @staticmethod
    def _scored_legacy_ppt_features(
        worker_enrichment: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """The worker-built legacy PowerPoint vector the model scored, if any."""
        if not isinstance(worker_enrichment, dict):
            return None
        secondary = worker_enrichment.get("secondary")
        if not isinstance(secondary, dict):
            return None
        section = secondary.get("legacy_ppt")
        return section if isinstance(section, dict) else None

    @staticmethod
    def _scored_ooxml_features(
        worker_enrichment: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        """The worker-built OOXML vector the dedicated model scored, if any."""
        if not isinstance(worker_enrichment, dict):
            return None
        secondary = worker_enrichment.get("secondary")
        if not isinstance(secondary, dict):
            return None
        section = secondary.get("ooxml")
        if not isinstance(section, dict):
            return None
        key = "pptx_features" if section.get("is_presentationml") else "features"
        candidate = section.get(key)
        return candidate if isinstance(candidate, dict) else None

    @staticmethod
    def _diagnostic_contract(file_type: str, ml_result=None, features=None):
        """Resolve the schema the model input was built against."""
        schema_id = str(getattr(ml_result, "schema_id", "") or "")
        if schema_id:
            from malguard.ml.engine import _registered_schemas

            for schema in _registered_schemas():
                if getattr(schema, "schema_id", None) == schema_id:
                    return schema
        if file_type == "pe":
            # No model answered (withheld, inactive, unsupported). The best
            # available declaration is the contract the detected subtype's
            # model reads: the 2,568-column EMBER vector for native Win64, the
            # 373-column Win32 contract otherwise.
            try:
                from malguard.ml.pe_schema import PE_SCHEMA
                from malguard.ml.pe_subtypes import PESubtype, detect_pe_subtype

                if (
                    isinstance(features, dict)
                    and detect_pe_subtype(features).subtype is PESubtype.WIN64
                ):
                    from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA

                    return EMBER_PE_SCHEMA
                return PE_SCHEMA
            except Exception:  # pragma: no cover - broken install
                pass
        if file_type in _CONTRACT_TYPES:
            from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

            return UNIVERSAL_SCHEMA
        return None

    @staticmethod
    def _build_evidence(
        job: AnalysisJob,
        trace: DecisionTrace,
        outcome: WorkerOutcome,
        ml_outcome: str,
        ml_result,
        ml_error: str | None,
        risk_result,
        diagnostics,
        system,
        features: dict[str, Any] | None = None,
        content_gap: str | None = None,
        driver_coverage_gap: str | None = None,
    ) -> AnalysisEvidence:
        """Assemble the canonical evidence envelope from produced facts.

        The ``evidence`` package version is stated once; section contents are
        the producer's own serialized forms (M10 dicts, the M11 diagnostics
        and trace payloads). No section is synthesized: an absent fact stays
        ``recorded: false``.
        """
        inference: dict[str, Any] = {
            "outcome": ml_outcome,
            "prediction": ml_result.prediction if ml_result else None,
            "confidence": round(ml_result.confidence, 6) if ml_result else None,
            "model_name": ml_result.model_name if ml_result else None,
            "model_version": ml_result.model_version if ml_result else None,
            "schema_id": (ml_result.schema_id if ml_result else None),
            "threshold": (ml_result.threshold if ml_result else None),
            "threshold_source": (ml_result.threshold_source if ml_result else None),
            "calibration_status": (
                ml_result.calibration_status if ml_result else None
            ),
            "enforcement_eligible": (
                ml_result.enforcement_eligible if ml_result else None
            ),
            "enforcement_reason": (ml_result.enforcement_reason if ml_result else None),
            "configured_enforcement_mode": (
                ml_result.configured_enforcement_mode if ml_result else None
            ),
            "effective_enforcement_mode": (
                ml_result.effective_enforcement_mode if ml_result else None
            ),
            "experimental": (ml_result.experimental if ml_result else None),
            "ml_error": ml_error,
        }
        risk: dict[str, Any] = {
            "score": risk_result.score,
            "level": risk_result.level,
            "factor_count": len(risk_result.breakdown),
            "score_basis": risk_result.score_basis,
            "model_confidence": risk_result.model_confidence,
            "model_name": risk_result.model_name,
            "model_version": risk_result.model_version,
            # Structured, versioned explanation of the engine's own output
            # (M11 WS-F): derived, bounded, arithmetic-preserving.
            "explanation": risk_explainer.explain_struct(risk_result),
        }
        verdict: dict[str, Any] = {
            "verdict": system.outcome,
            "status": AnalysisStatus.COMPLETED.value,
            "is_malicious": _malicious_flag(system.outcome),
            "reason": system.reason,
            "evidence": list(system.findings),
            # ``None`` means no coverage gap was proven, not that every byte
            # was parsed. A non-null value names content or an input population
            # the analysis could not cover and that constrained the verdict.
            "coverage_gap": content_gap or driver_coverage_gap,
        }
        return AnalysisEvidence(
            analysis_id=job.analysis_id,
            structural=outcome.structural,
            extraction=outcome.extraction,
            # Values the analyzer declared outside the routed model's contract:
            # recorded here while they still exist in the run, never recomputed
            # from a re-read of the file.
            observations=build_extraction_observations(
                features, (outcome.extraction or {}).get("extra_names")
            ),
            diagnostics=diagnostics.as_dict() if diagnostics else None,
            inference=inference,
            risk=risk,
            verdict=verdict,
        )


    def stats(self) -> dict[str, Any]:
        return {
            "in_flight": self.in_flight,
            "capacity": self.capacity,
            "max_concurrent_analyses": settings.max_concurrent_analyses,
            "max_queued_analyses": settings.max_queued_analyses,
            "pool": self._pool.stats(),
        }


analysis_executor = AnalysisExecutor()
