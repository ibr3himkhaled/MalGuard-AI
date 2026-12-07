"""The API process must never fall back to parsing uploaded samples in sandbox mode."""

from __future__ import annotations

from config.settings import settings
from malguard.security_intelligence.models import EngineStatus
from malguard.security_intelligence.pipeline import SecurityIntelligenceService


def _pipeline() -> SecurityIntelligenceService:
    return object.__new__(SecurityIntelligenceService)


def test_missing_worker_ioc_result_does_not_read_sample_in_sandbox(monkeypatch) -> None:
    monkeypatch.setattr(settings, "worker_os_sandbox_enabled", True)

    result = _pipeline()._run_ioc(
        store=None,
        collector=None,
        storage_path="/not-mounted/customer.exe",
        file_type="pe",
        file_sha256="a" * 64,
        analysis_id="sandbox-ioc-missing",
        worker_ioc=None,
    )

    assert result.status == EngineStatus.ERROR.value
    assert "API-side file reads are disabled" in result.error


def test_missing_worker_capa_result_does_not_scan_sample_in_sandbox(monkeypatch) -> None:
    monkeypatch.setattr(settings, "worker_os_sandbox_enabled", True)

    result = _pipeline()._run_capa(
        store=None,
        collector=None,
        storage_path="/not-mounted/customer.exe",
        file_type="pe",
        file_sha256="a" * 64,
        analysis_id="sandbox-capa-missing",
        worker_capa=None,
    )

    assert result.status == EngineStatus.ERROR.value
    assert "API-side file scans are disabled" in result.error


def test_missing_worker_yara_result_is_not_a_clean_scan() -> None:
    result = _pipeline()._run_yara_from_worker(
        store=None,
        worker_yara=None,
        file_sha256="a" * 64,
        analysis_id="sandbox-yara-missing",
    )

    assert result.status == EngineStatus.ERROR.value
    assert result.evidence_count == 0
    assert "API-side file scanning is disabled" in result.error
