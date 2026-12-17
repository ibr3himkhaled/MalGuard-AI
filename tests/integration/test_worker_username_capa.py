"""Worker boundary regressions for USERNAME propagation and CAPA execution.

Windows bundled capa/vivisect calls ``getpass.getuser()``. Without
``USERNAME`` in the worker environment it falls back to the POSIX-only
``pwd`` module and capa exits 1 with ``ModuleNotFoundError``.

The first test runs everywhere: it inspects the real worker process spawned by
``WorkerPool`` to prove the pool environment carries ``USERNAME`` across the
process boundary while still withholding unrelated parent secrets. The second
test exercises the real worker -> ``CapaRunner`` -> ``capa.exe`` path on a
harmless synthetic PE when Windows and an installed capa executable are
available; CI runs on Linux without the bundled binary, so it is explicitly
skipped there instead of faking a CAPA success.
"""

from __future__ import annotations

import os
from pathlib import Path

import psutil
import pytest

from config.settings import settings
from malguard.execution.contracts import AnalysisJob, limits_from_settings
from malguard.execution.pool import WorkerPool
from tests.support.minimal_pe import build_minimal_pe

_CI_LIMITATION = (
    "requires Windows and the bundled capa.exe (CI runs Linux without the "
    "binary); worker USERNAME propagation is covered by "
    "test_worker_process_environment_preserves_username"
)


def _job(sample: Path, file_type: str, analysis_id: str) -> AnalysisJob:
    return AnalysisJob(
        analysis_id=analysis_id,
        storage_path=str(sample),
        file_name=sample.name,
        file_type=file_type,
        sha256="a" * 64,
        file_size=sample.stat().st_size,
        limits=limits_from_settings(settings),
    )


def _live_process_tree(pid: int) -> list[psutil.Process]:
    root = psutil.Process(pid)
    return [root, *root.children(recursive=True)]


def _environments(pid: int) -> list[dict[str, str]]:
    environs: list[dict[str, str]] = []
    for process in _live_process_tree(pid):
        try:
            environs.append(process.environ())
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return environs


def test_worker_process_environment_preserves_username(monkeypatch) -> None:
    monkeypatch.setenv("USERNAME", "malguard-worker-boundary-user")
    monkeypatch.setenv("MALGUARD_TEST_PARENT_SECRET", "must-not-cross-boundary")

    pool = WorkerPool(max_workers=1, timeout_seconds=30.0)
    pool.start()
    worker = None
    try:
        worker = pool._spawn()
        environs = _environments(worker.pid)
    finally:
        if worker is not None:
            pool._force_stop(worker)
        pool.shutdown(timeout=5.0)

    assert environs, "the real worker process tree must expose its environment"
    assert any(
        env.get("USERNAME") == "malguard-worker-boundary-user"
        for env in environs
    )
    assert all("MALGUARD_TEST_PARENT_SECRET" not in env for env in environs)


@pytest.mark.skipif(os.name != "nt", reason=_CI_LIMITATION)
def test_windows_worker_capa_runs_on_synthetic_pe(tmp_path: Path) -> None:
    from malguard.security_intelligence.capa.runner import CapaRunner

    if not CapaRunner().is_available():
        pytest.skip("capa executable is not available in this checkout")

    sample = tmp_path / "synthetic-minimal.exe"
    sample.write_bytes(build_minimal_pe())
    pool = WorkerPool(max_workers=1, timeout_seconds=90.0)
    pool.start()
    try:
        outcome = pool.run_job(_job(sample, "pe", "a-capa-worker"), enrich=True)
    finally:
        pool.shutdown(timeout=5.0)

    assert outcome.ok, outcome.error
    assert "capa" in outcome.stages
    enrichment = getattr(outcome, "enrichment", None)
    assert isinstance(enrichment, dict), "worker result must carry enrichment"
    capa = enrichment.get("capa")
    assert isinstance(capa, dict), "enrichment must carry the capa section"
    assert capa["status"] in {"completed_no_findings", "completed_with_findings"}
    assert capa["error"] is None
    assert (capa.get("diagnostics") or {}).get("exit_code") == 0
