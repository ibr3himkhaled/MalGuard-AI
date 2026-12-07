"""A rescan must share executor capacity without deleting retained source files."""

from __future__ import annotations

import queue
import threading
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from malguard.execution.contracts import AnalysisJob
from malguard.execution.executor import AnalysisExecutor, JobContext


def test_execute_preserving_sample_reserves_and_releases_shared_capacity(tmp_path):
    sample = tmp_path / "retained.bin"
    sample.write_bytes(b"retained source")
    executor = object.__new__(AnalysisExecutor)
    executor._lock = threading.Lock()
    executor._in_flight = 0

    observed: dict[str, object] = {}

    def fake_analyze(job, context, stages, *, preserve_sample=False):
        observed["preserve_sample"] = preserve_sample
        observed["path_exists_during_analysis"] = Path(job.storage_path).is_file()
        return {"event": "done", "status": "completed", "analysis_id": job.analysis_id}

    executor._analyze = fake_analyze
    executor._maybe_retain_sample = mock.Mock()

    job = AnalysisJob(
        analysis_id="rescan-preserve-01",
        storage_path=str(sample),
        file_name=sample.name,
        file_type="pe",
        sha256="a" * 64,
        file_size=sample.stat().st_size,
    )
    context = JobContext(
        safe_name=job.file_name,
        file_hash=job.sha256,
        size=job.file_size,
        started_at=datetime.now(timezone.utc),
    )

    with mock.patch("malguard.execution.executor.cleanup_upload") as cleanup:
        result = executor.execute_preserving_sample(job, context, queue.SimpleQueue())

    assert result["status"] == "completed"
    assert observed["preserve_sample"] is True
    assert observed["path_exists_during_analysis"] is True
    assert sample.is_file()
    assert executor.in_flight == 0
    executor._maybe_retain_sample.assert_not_called()
    cleanup.assert_not_called()
