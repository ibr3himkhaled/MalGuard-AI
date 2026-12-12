"""The normal executor path must ask the worker for enrichment.

Without the ``enrich=True`` dispatch the worker returns no IOC/capa/deobfuscation
payload, so the API silently re-parses the untrusted upload. This pins the
boundary: a real :class:`WorkerPool` is asked for enrichment, while legacy
inject doubles keep working.
"""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from malguard.execution.contracts import AnalysisJob, WorkerOutcome
from malguard.execution.executor import AnalysisExecutor, JobContext
from malguard.execution.pool import WorkerPool


class _SpyPool(WorkerPool):
    """A real WorkerPool shape that records the dispatch flags."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.outcome = WorkerOutcome(
            ok=True,
            features={"a": 1.0},
            stages=["feature_extraction"],
            error=None,
            error_kind=None,
            elapsed_seconds=0.01,
            worker_pid=42,
            structural=None,
            extraction=None,
        )
        self.outcome.enrichment = {"deobfuscation": None}

    def run_job(self, job, on_stage=None, *, op="run", enrich=False, inference=None):
        self.calls.append({"op": op, "enrich": enrich, "inference": inference})
        if on_stage is not None:
            on_stage("feature_extraction")
        return self.outcome


class ExecutorEnrichmentWiringTests(unittest.TestCase):
    def test_real_pool_is_asked_for_enrichment(self) -> None:
        pool = _SpyPool()
        executor = AnalysisExecutor(pool=pool)
        with tempfile.TemporaryDirectory() as tmp:
            storage = Path(tmp) / "missing.pdf"
            job = AnalysisJob(
                analysis_id="executor-enrichment-01",
                storage_path=str(storage),
                file_name=storage.name,
                file_type="pdf",
                sha256="a" * 64,
                file_size=1024,
            )
            context = JobContext(
                safe_name=storage.name,
                file_hash="a" * 64,
                size=1024,
                started_at=datetime.now(timezone.utc),
            )
            import queue

            stages: queue.SimpleQueue = queue.SimpleQueue()
            with mock.patch.object(
                AnalysisExecutor, "_predict", return_value=(None, None, "withheld")
            ), mock.patch("malguard.execution.executor.analysis_store"), mock.patch(
                "malguard.execution.executor._quarantine_if_malicious",
                return_value=False,
            ):
                executor.security_intelligence = mock.Mock()
                executor.security_intelligence.analyze.return_value = None
                executor._analyze(job, context, stages)

        # A non-APK job carries no central inference selection.
        self.assertEqual(
            pool.calls, [{"op": "run", "enrich": True, "inference": None}]
        )
        self.assertEqual(
            executor.security_intelligence.analyze.call_args.kwargs["model_state"],
            "withheld",
        )

    def test_legacy_double_is_not_broken(self) -> None:
        class LegacyPool:
            def run_job(self, job, on_stage=None):
                return WorkerOutcome(
                    ok=False,
                    features=None,
                    stages=[],
                    error="worker rejected",
                    error_kind="analyzer_error",
                    elapsed_seconds=0.01,
                    worker_pid=42,
                    structural=None,
                    extraction=None,
                )

        executor = AnalysisExecutor(pool=LegacyPool())
        with tempfile.TemporaryDirectory() as tmp:
            storage = Path(tmp) / "missing.pdf"
            job = AnalysisJob(
                analysis_id="executor-legacy-01",
                storage_path=str(storage),
                file_name=storage.name,
                file_type="pdf",
                sha256="a" * 64,
                file_size=1024,
            )
            context = JobContext(
                safe_name=storage.name,
                file_hash="a" * 64,
                size=1024,
                started_at=datetime.now(timezone.utc),
            )
            import queue

            stages: queue.SimpleQueue = queue.SimpleQueue()
            # The legacy double must reach the worker-rejection path, not die
            # on an unexpected ``enrich`` keyword.
            with self.assertRaises(Exception) as ctx, mock.patch(
                "malguard.execution.executor.analysis_store"
            ):
                executor._analyze(job, context, stages)
        self.assertNotIsInstance(ctx.exception, TypeError)


class ExecutorAuthenticodeWiringTests(unittest.TestCase):
    def test_outcome_authenticode_reaches_the_saved_result(self) -> None:
        """The worker's verified signature evidence is carried, not recomputed."""
        record = {
            "num_certs": 4,
            "signature_integrity": "invalid",
            "signature_reason": "invalid_digest",
            "signer_name": "JAM Software GmbH",
        }
        pool = _SpyPool()
        pool.outcome.authenticode = record
        executor = AnalysisExecutor(pool=pool)
        with tempfile.TemporaryDirectory() as tmp:
            storage = Path(tmp) / "missing.pdf"
            job = AnalysisJob(
                analysis_id="executor-authenticode-01",
                storage_path=str(storage),
                file_name=storage.name,
                file_type="pdf",
                sha256="a" * 64,
                file_size=1024,
            )
            context = JobContext(
                safe_name=storage.name,
                file_hash="a" * 64,
                size=1024,
                started_at=datetime.now(timezone.utc),
            )
            import queue

            stages: queue.SimpleQueue = queue.SimpleQueue()
            with mock.patch.object(
                AnalysisExecutor, "_predict", return_value=(None, None, "withheld")
            ), mock.patch(
                "malguard.execution.executor.analysis_store"
            ) as store, mock.patch(
                "malguard.execution.executor._quarantine_if_malicious",
                return_value=False,
            ):
                executor.security_intelligence = mock.Mock()
                executor.security_intelligence.analyze.return_value = None
                executor._analyze(job, context, stages)

        saved = store.save.call_args.args[1]
        self.assertEqual(saved.authenticode, record)


if __name__ == "__main__":
    unittest.main()
