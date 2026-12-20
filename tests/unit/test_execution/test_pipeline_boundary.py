"""M10 WS-G: the analysis-pipeline structural boundary.

The worker now attaches structural-validation evidence and a feature-
provenance envelope to every successful result frame. These tests pin the
boundary contract:

* the numeric feature vector handed to inference is byte-for-byte the
  analyzer's own return value (the envelope never mutates it),
* evidence crosses the frame boundary as bounded dicts, never as None
  masquerading as success or success masquerading as evidence,
* formats without a validator get an explicit NOT_CHECKED record,
* failure frames still carry nothing -- a failed run does not invent
  evidence.

Run in-process against :func:`malguard.execution.worker.run_job` with a
capturing ``send``; the cross-process behaviour is covered by the real
subprocess suite in ``tests/integration/test_worker_protocol.py``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from malguard.execution.contracts import AnalysisJob
from malguard.execution.worker import run_job
from malguard.validation.result import StructuralValidationResult


def _job(file_type: str, path: Path, analysis_id: str = "a-m10") -> AnalysisJob:
    return AnalysisJob(
        analysis_id=analysis_id,
        storage_path=str(path),
        file_name=path.name,
        file_type=file_type,
        sha256="0" * 64,
        file_size=path.stat().st_size if path.exists() else 0,
    )


def _run(job: AnalysisJob) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    run_job(job, frames.append)
    return frames


@pytest.fixture()
def header_only_pdf(tmp_path: Path) -> Path:
    target = tmp_path / "claim.pdf"
    target.write_bytes(b"%PDF-1.4\n")
    return target


class TestWorkerAttachesEvidence:
    def test_invalid_pdf_claim_carries_honest_evidence(
        self, header_only_pdf: Path
    ) -> None:
        frames = _run(_job("pdf", header_only_pdf))
        stage = [f for f in frames if f.get("type") == "stage"]
        # M15 WS-B: every job-bound frame echoes the dispatched analysis id.
        assert stage == [
            {
                "type": "stage",
                "stage": "feature_extraction",
                "analysis_id": "a-m10",
            }
        ]
        result = frames[-1]
        assert result["ok"] is True

        structural = result["structural"]
        assert structural["status"] == "invalid"
        assert structural["downstream_eligible"] is False
        # Name the defect in the serialized checks list.
        assert any(not check["passed"] for check in structural["checks"])

    def test_extraction_envelope_references_the_structural_verdict(
        self, header_only_pdf: Path
    ) -> None:
        result = _run(_job("pdf", header_only_pdf))[-1]
        extraction = result["extraction"]
        assert extraction["analyzer"] == "pdf"
        assert extraction["validation_ref"] == "pdf:invalid"
        # The two verdicts are independent, and this file shows why: a header-only
        # PDF is structurally invalid *and* fully extracted (every feature group
        # the PDF route measures was measured). Extraction used to read partial
        # here only because the contract's PE columns were counted as policy
        # fills; those are not applicable to a PDF, so they no longer bound it.
        # Structural invalidity is carried by validation_ref, not by pretending
        # the extraction was incomplete.
        assert extraction["status"] == "complete"
        assert extraction["not_applicable_names"]
        assert list(extraction["default_value_names"]) == []
        # provenance, not values: nothing here is a number
        for value in (
            extraction["defaulted_names"]
            + extraction["unavailable_names"]
            + extraction["extra_names"]
        ):
            assert isinstance(value, str)

    def test_feature_vector_is_untouched_by_the_evidence_stage(
        self, header_only_pdf: Path
    ) -> None:
        from malguard.analyzers.pdf.analyzer import PDFAnalyzer

        result = _run(_job("pdf", header_only_pdf))[-1]
        direct = PDFAnalyzer().extract_features(header_only_pdf)
        assert result["features"] == direct

    def test_structural_evidence_round_trips_through_the_contract(
        self, header_only_pdf: Path
    ) -> None:
        """The serialized form is decodable through the shared contract,
        not a private shape carried only inside the worker.
        """
        result = _run(_job("pdf", header_only_pdf))[-1]
        rebuilt = StructuralValidationResult.from_dict(result["structural"])
        assert rebuilt is not None
        assert rebuilt.status.name == "INVALID"

    def test_script_text_gets_a_validated_structural_record(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "benign.ps1"
        target.write_bytes(b'Write-Host "hello world"\n')
        result = _run(_job("script", target))[-1]
        structural = result["structural"]
        assert structural["status"] == "validated"
        assert structural["downstream_eligible"] is True
        assert structural["complete"] is True
        # The validator ran, so per-file structural evidence is present.
        assert [c["name"] for c in structural["checks"]] == [
            "non_empty",
            "text_content",
            "has_content",
        ]
        assert all(c["passed"] for c in structural["checks"])

    def test_binary_script_is_invalid_and_ineligible(self, tmp_path: Path) -> None:
        target = tmp_path / "blob.ps1"
        target.write_bytes(b"\x00\x01\x02\x00\xff" * 16)
        result = _run(_job("script", target))[-1]
        structural = result["structural"]
        assert structural["status"] == "invalid"
        assert structural["downstream_eligible"] is False
        assert any(not c["passed"] for c in structural["checks"])

    def test_validated_pe_claim_is_eligible_and_envelope_complete(
        self, tmp_path: Path
    ) -> None:
        from tests.unit.test_validation.test_pe_validator import build_valid_pe

        target = tmp_path / "minimal.exe"
        target.write_bytes(build_valid_pe())
        result = _run(_job("pe", target))[-1]
        assert result["ok"] is True
        structural = result["structural"]
        assert structural["status"] == "validated"
        assert structural["downstream_eligible"] is True
        extraction = result["extraction"]
        assert extraction["validation_ref"] == "pe:validated"
        assert extraction["contract_version"] is not None
        assert extraction["status"] in ("complete", "partial")

    def test_missing_upload_failure_frame_carries_no_evidence(
        self, tmp_path: Path
    ) -> None:
        job = AnalysisJob(
            analysis_id="a-miss",
            storage_path=str(tmp_path / "ghost.pdf"),
            file_name="ghost.pdf",
            file_type="pdf",
            sha256="",
            file_size=0,
        )
        frames = _run(job)
        assert frames[-1]["ok"] is False
        assert "structural" not in frames[-1]
        assert "extraction" not in frames[-1]


class TestPoolDecode:
    def test_result_frame_decodes_into_outcome_fields(self) -> None:
        from malguard.execution.contracts import WorkerOutcome

        outcome = WorkerOutcome(
            ok=True,
            structural={"status": "invalid"},
            extraction={"status": "partial"},
        )
        assert outcome.structural == {"status": "invalid"}
        assert outcome.extraction == {"status": "partial"}

        # Failure-path constructors keep the evidence absent, not fabricated.
        assert WorkerOutcome(ok=False, error="x").structural is None
        assert WorkerOutcome(ok=False, error="x").extraction is None


class TestAnalysisResultFields:
    def test_new_fields_default_to_none_and_preserve_verdict(self) -> None:
        from datetime import datetime, timezone

        from malguard.common.constants import AnalysisStatus
        from malguard.common.types import AnalysisResult
        from malguard.risk.engine import risk_engine

        result = AnalysisResult(
            file_name="minimal.exe",
            file_type="pe",
            sha256="0" * 64,
            file_size=1024,
            is_malicious=None,
            ml_result=None,
            risk_result=risk_engine.compute({}, None),
            explanation="",
            features={},
            started_at=datetime.now(timezone.utc),
            status=AnalysisStatus.FAILED.value,
        )
        assert result.structural_validation is None
        assert result.extraction_provenance is None
        assert result.verdict == "failed"

        result.structural_validation = {"status": "validated"}
        result.extraction_provenance = {"status": "complete"}
        assert result.verdict == "failed"

    def test_serialized_evidence_is_plain_json(self) -> None:
        import json

        from malguard.validation.result import StructuralValidationResult

        rebuilt = StructuralValidationResult.from_dict(
            {
                "contract_version": "1.0.0",
                "file_type": "pdf",
                "status": "invalid",
                "validator": "pdf_structural_v1",
                "parser_available": True,
                "signature_only_detection": False,
                "reason": None,
                "complete": True,
                "checks": [
                    {"name": "pdf_header", "passed": False, "evidence": "no header"}
                ],
            }
        )
        assert rebuilt is not None
        encoded = json.dumps(rebuilt.as_dict())
        assert "pdf_header" in encoded
        assert rebuilt.downstream_eligible is False
