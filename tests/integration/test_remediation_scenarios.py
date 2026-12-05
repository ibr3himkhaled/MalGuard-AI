"""Ten end-to-end remediation scenarios, one per closed review finding.

These are deliberately boundary-level: an HTTP request, a real worker process,
or the analyzer/executor entry point the API actually calls. Each scenario
asserts the security property, not an implementation detail. The rest of the
suite pins the same behaviour at unit granularity; this file is the evidence
that the boundaries compose.

Run with::

    .venv\\Scripts\\python.exe -m pytest tests/integration/test_remediation_scenarios.py -q
"""

from __future__ import annotations

import io
import struct
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from config.settings import settings
from malguard.analyzers.archive.features import extract_archive_features
from malguard.common.types import MLResult, RiskResult
from malguard.execution.contracts import (
    WORKER_STATE_CRASH,
    WORKER_STATE_TIMEOUT,
    AnalysisJob,
)
from malguard.execution.executor import AnalysisExecutor, _WorkerRejection
from malguard.execution.pool import WorkerPool
from malguard.risk.outcome import MALICIOUS, determine_system_outcome
from malguard.security.upload_admission import (
    MULTIPART_OVERHEAD_BYTES,
    upload_admission,
)
from malguard.security_intelligence.confidence import ConfidenceAssessor
from malguard.security_intelligence.models import (
    ConfidenceLevel,
    Evidence,
    EvidenceSource,
)
from tests.conftest import wait_for_analysis

WORKERS_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "workers"
HANGING = WORKERS_DIR / "hanging_worker.py"
CRASHING = WORKERS_DIR / "crashing_worker.py"


@pytest.fixture(autouse=True)
def _reset_upload_admission():
    upload_admission.reset()
    yield
    upload_admission.reset()


def _command(script: Path) -> list[str]:
    return [sys.executable, "-u", str(script)]


def _job(path: Path, file_type: str = "script") -> AnalysisJob:
    return AnalysisJob(
        analysis_id="0f7f8f22-1111-4222-8333-444444444444",
        storage_path=str(path),
        file_name=path.name,
        file_type=file_type,
        sha256="0" * 64,
        file_size=path.stat().st_size,
    )


def _upload_snapshot() -> set[str]:
    directory = settings.upload_path
    if not directory.is_dir():
        return set()
    return {p.name for p in directory.iterdir() if p.is_file()}


def _zip64_declaration(*, entries: int) -> bytes:
    record = bytearray(56)
    record[0:4] = b"PK\x06\x06"
    struct.pack_into("<Q", record, 32, entries)
    struct.pack_into("<Q", record, 40, 56)
    struct.pack_into("<Q", record, 48, 0)
    locator = (
        b"PK\x06\x07"
        + struct.pack("<I", 0)
        + struct.pack("<Q", 0)
        + struct.pack("<I", 1)
    )
    eocd = bytearray(22)
    eocd[0:4] = b"PK\x05\x06"
    struct.pack_into("<H", eocd, 10, 0xFFFF)
    struct.pack_into("<I", eocd, 12, 0xFFFFFFFF)
    struct.pack_into("<I", eocd, 16, 0xFFFFFFFF)
    return bytes(record) + locator + bytes(eocd)


# 1 -------------------------------------------------------------------------
def test_scenario_1_declared_body_over_global_limit_is_refused_before_parsing(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_upload_size_mb", 0)
    before = _upload_snapshot()

    response = client.post(
        "/api/v1/analyze/upload",
        content=b"x" * (MULTIPART_OVERHEAD_BYTES + 1024),
        headers={"content-type": "multipart/form-data; boundary=x"},
    )

    assert response.status_code == 413
    assert response.json()["error"] == "file_too_large"
    assert upload_admission.in_flight == 0
    assert _upload_snapshot() == before


# 2 -------------------------------------------------------------------------
def test_scenario_2_excess_concurrent_uploads_are_refused_before_parsing(
    client: TestClient, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_concurrent_uploads", 0)

    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": ("sample.pdf", b"%PDF-1.4\nsmall", "application/pdf")},
    )

    assert response.status_code == 429
    assert response.json()["error"] == "upload_capacity"
    assert upload_admission.in_flight == 0


# 3 -------------------------------------------------------------------------
def test_scenario_3_per_format_ceiling_rejects_before_enqueue(
    client: TestClient, monkeypatch
) -> None:
    from malguard.security.limits import PER_ANALYZER_MAX_SIZE

    monkeypatch.setitem(PER_ANALYZER_MAX_SIZE, "pdf", 64)
    before = _upload_snapshot()

    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": ("sample.pdf", b"%PDF-1.4\n" + b"A" * 200, "application/pdf")},
    )

    assert response.status_code == 413
    assert upload_admission.in_flight == 0
    assert _upload_snapshot() == before, "rejected upload left a staged file"


# 4 -------------------------------------------------------------------------
def test_scenario_4_benign_zip_completes_end_to_end(client: TestClient) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("readme.txt", "benign")

    response = client.post(
        "/api/v1/analyze/analyze",
        files={"file": ("sample.zip", buffer.getvalue(), "application/zip")},
    )
    assert response.status_code == 200

    result = wait_for_analysis(client, response.json()["analysis_id"], timeout=60)
    assert result["status"] == "completed"
    assert result["file_type"] == "archive"
    assert result["completed_at"]


# 5 -------------------------------------------------------------------------
def test_scenario_5_padded_tar_members_are_charged_and_reported(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 3)
    path = tmp_path / "padded.tar"
    with tarfile.open(path, "w") as archive:
        for index in range(5):
            info = tarfile.TarInfo(f"link{index}")
            info.type = tarfile.SYMTYPE
            info.linkname = "target"
            archive.addfile(info)

    features = extract_archive_features(path)

    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "max_archive_entries"
    assert features["num_files"] <= 3, "padded links were not all charged"
    assert features["num_files"] < 5


# 6 -------------------------------------------------------------------------
def test_scenario_6_zip64_metadata_bomb_is_refused_without_materialisation(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(settings, "max_archive_entries", 10)
    path = tmp_path / "bomb.zip"
    path.write_bytes(_zip64_declaration(entries=50))

    def explode(*args, **kwargs):
        raise AssertionError("zipfile.ZipFile must not materialise the directory")

    monkeypatch.setattr(zipfile, "ZipFile", explode)

    features = extract_archive_features(path)

    assert features["limits_truncated"] is True
    assert features["truncated_reason"] == "max_archive_entries"
    assert features["num_files"] == 0


# 7 -------------------------------------------------------------------------
def test_scenario_7_timeout_is_terminal_and_never_yields_features(
    tmp_path: Path,
) -> None:
    sample = tmp_path / "hang.ps1"
    sample.write_bytes(b'Write-Host "hi"')
    job = _job(sample)

    pool = WorkerPool(
        max_workers=1,
        timeout_seconds=1.5,
        command=_command(HANGING),
    )
    pool.start()
    try:
        outcome = pool.run_job(job)
    finally:
        pool.shutdown(timeout=2.0)

    assert outcome.ok is False
    assert outcome.state == WORKER_STATE_TIMEOUT
    assert outcome.features == {}

    with pytest.raises(_WorkerRejection) as excinfo:
        AnalysisExecutor._require_features(outcome, job)
    assert excinfo.value.worker_error_kind == WORKER_STATE_TIMEOUT


# 8 -------------------------------------------------------------------------
def test_scenario_8_crash_is_terminal_and_never_yields_features(
    tmp_path: Path,
) -> None:
    sample = tmp_path / "crash.ps1"
    sample.write_bytes(b'Write-Host "hi"')
    job = _job(sample)

    pool = WorkerPool(
        max_workers=1,
        timeout_seconds=10.0,
        command=_command(CRASHING),
    )
    pool.start()
    try:
        outcome = pool.run_job(job)
    finally:
        pool.shutdown(timeout=2.0)

    assert outcome.ok is False
    assert outcome.state == WORKER_STATE_CRASH
    assert outcome.features == {}

    with pytest.raises(_WorkerRejection):
        AnalysisExecutor._require_features(outcome, job)


# 9 -------------------------------------------------------------------------
def test_scenario_9_truncated_ooxml_withholds_both_word_and_powerpoint_ml(
    monkeypatch,
) -> None:
    import malguard.analyzers.ooxml.package as package

    def explode(*args, **kwargs):
        raise AssertionError("the API must not re-open the OOXML package")

    monkeypatch.setattr(package, "inspect_package", explode)
    executor = object.__new__(AnalysisExecutor)

    word, word_error, word_outcome = executor._predict_ooxml_document(
        "C:/unused.docx",
        "sample.docx",
        {
            "ooxml": {
                "package_readable": True,
                "subtype": "docx",
                "has_content_types": True,
                "content_types_readable": True,
                "root_part_present": True,
                "is_presentationml": False,
                "limits_truncated": True,
                "truncated_reason": "max_archive_entries",
                "features": {"word_part_count": 1.0},
            }
        },
    )
    slides, slides_error, slides_outcome = executor._predict_pptx_ooxml(
        "C:/unused.pptx",
        "sample.pptx",
        {
            "ooxml": {
                "is_presentationml": True,
                "limits_truncated": True,
                "truncated_reason": "max_zip_central_directory_bytes",
                "pptx_features": {"slide_count": 1.0},
            }
        },
    )

    assert (word, word_outcome) == (None, "withheld")
    assert "truncated" in word_error
    assert (slides, slides_outcome) == (None, "withheld")
    assert "truncated" in slides_error


# 10 ------------------------------------------------------------------------
def _yara_evidence(digest: str | None) -> Evidence:
    return Evidence(
        evidence_id="ev-yara",
        analysis_id="analysis",
        engine="yara",
        component="yara_scanner",
        finding_type="yara_match",
        description="YARA rule VENDOR_EMOTET_LOADER matched",
        severity="critical",
        confidence=ConfidenceLevel.STRONG_STATIC,
        source=EvidenceSource.YARA_ENGINE,
        matched_rule="VENDOR_EMOTET_LOADER",
        rule_source_sha256=digest,
        tags=["yara", "yara_provenance:vendor_signature"],
    )


def _outcome(evidence: Evidence):
    advisory = MLResult(
        prediction=0,
        confidence=0.1,
        model_name="candidate",
        model_version="0.1.0",
        enforcement_eligible=False,
        report_only=True,
    )
    return determine_system_outcome(
        status="completed",
        risk_result=RiskResult(score=80.0, level="high", breakdown=[], score_basis="static"),
        ml_result=advisory,
        evidence=[evidence],
    )


def test_scenario_10_yara_trust_comes_from_the_registry_not_the_label(
    yara_trust_registry,
) -> None:
    approved = _yara_evidence(yara_trust_registry)
    forged = _yara_evidence("0" * 64)

    assert ConfidenceAssessor().assess(approved).confidence is ConfidenceLevel.STRONG_STATIC
    assert _outcome(approved).outcome == MALICIOUS
    assert ConfidenceAssessor().assess(forged).confidence is ConfidenceLevel.MODERATE_STATIC
    assert _outcome(forged).outcome != MALICIOUS
