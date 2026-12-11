"""Declared PDF encryption is a coverage gap, not a clean result.

A PDF that declares ``/Encrypt`` is structurally valid while its encrypted
string values and stream bodies are ciphertext. The static analyzer never
decrypts, so those bytes were never inspected. These tests pin that the
coverage gap is derived from the validator's own evidence and that the outcome
policy refuses to turn a low score over uninspected content into ``low_risk``
or ``benign`` -- without treating encryption as malicious.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.risk.outcome import (
    INCONCLUSIVE,
    LOW_RISK,
    MALICIOUS,
    SUSPICIOUS,
    determine_system_outcome,
)
from malguard.validation.pdf import content_coverage_gap, validate_pdf
from malguard.validation.result import StructuralStatus
from tests.unit.test_validation.test_pdf_validator import build_valid_pdf


def _ml(prediction: int = 0, *, eligible: bool = False) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=0.1,
        model_name="pdf_xgboost_unified_candidate",
        model_version="1.0.0",
        enforcement_eligible=eligible,
        effective_enforcement_mode="full_enforcement" if eligible else "report_only",
        enforcement_reason="" if eligible else "PDF model is report-only",
        report_only=not eligible,
        governance_applied=True,
    )


def _risk(level: str = "low", score: float = 4.0) -> RiskResult:
    return RiskResult(
        score=score,
        level=level,
        breakdown=[],
        score_basis="static analysis indicators only",
    )


def _write(tmp_path: Path, data: bytes, name: str = "sample.pdf") -> Path:
    target = tmp_path / name
    target.write_bytes(data)
    return target


class TestStructuralEvidence:
    def test_encrypted_pdf_is_valid_but_has_a_coverage_gap(
        self, tmp_path: Path
    ) -> None:
        result = validate_pdf(_write(tmp_path, build_valid_pdf(with_encrypt=True)))

        assert result.status is StructuralStatus.VALIDATED
        assert result.downstream_eligible
        assert content_coverage_gap(result) is not None
        # The serialized form the worker sends must agree with the object.
        assert content_coverage_gap(result.as_dict()) == content_coverage_gap(result)

    def test_plain_pdf_has_no_coverage_gap(self, tmp_path: Path) -> None:
        result = validate_pdf(_write(tmp_path, build_valid_pdf()))

        assert result.status is StructuralStatus.VALIDATED
        assert content_coverage_gap(result) is None

    def test_encryption_inherited_by_an_incremental_update_is_still_found(
        self, tmp_path: Path
    ) -> None:
        # The latest trailer may omit /Encrypt; only an earlier trailer in the
        # same file declares it. The bounded tail search must still see it.
        data = bytearray(build_valid_pdf(with_encrypt=True))
        appended = len(data)
        data += b"5 0 obj\n<< /Type /Annots >>\nendobj\n"
        new_xref = len(data)
        data += b"xref\n5 1\n" + f"{appended:010d} 00000 n\r\n".encode()
        data += (
            b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n"
            + str(new_xref).encode()
            + b"\n%%EOF\n"
        )

        result = validate_pdf(_write(tmp_path, bytes(data)))

        assert result.status is StructuralStatus.VALIDATED
        assert content_coverage_gap(result) is not None

    def test_failed_encryption_check_proves_nothing(self) -> None:
        assert (
            content_coverage_gap(
                {"checks": [{"name": "encryption_declared", "passed": False}]}
            )
            is None
        )
        assert content_coverage_gap(None) is None


class TestOutcomePolicy:
    def test_advisory_low_risk_over_uninspected_content_is_inconclusive(
        self, tmp_path: Path
    ) -> None:
        gap = content_coverage_gap(
            validate_pdf(_write(tmp_path, build_valid_pdf(with_encrypt=True)))
        )
        outcome = determine_system_outcome(
            status="completed",
            risk_result=_risk("low", 0.0),
            ml_result=_ml(prediction=0),
            content_gap=gap,
        )

        assert outcome.outcome == INCONCLUSIVE
        assert outcome.outcome != LOW_RISK
        assert "not inspect" in outcome.reason.lower()
        assert "Encrypted content not inspected" in outcome.findings

    def test_coverage_gap_does_not_downgrade_a_suspicious_static_result(
        self, tmp_path: Path
    ) -> None:
        gap = content_coverage_gap(
            validate_pdf(_write(tmp_path, build_valid_pdf(with_encrypt=True)))
        )
        outcome = determine_system_outcome(
            status="completed",
            risk_result=_risk("medium", 35.0),
            ml_result=_ml(prediction=0),
            content_gap=gap,
        )

        assert outcome.outcome == SUSPICIOUS

    def test_coverage_gap_blocks_an_enforced_benign_conclusion(
        self, tmp_path: Path
    ) -> None:
        gap = content_coverage_gap(
            validate_pdf(_write(tmp_path, build_valid_pdf(with_encrypt=True)))
        )
        outcome = determine_system_outcome(
            status="completed",
            risk_result=_risk("low", 0.0),
            ml_result=_ml(prediction=0, eligible=True),
            content_gap=gap,
        )

        assert outcome.outcome == INCONCLUSIVE

    def test_enforced_malicious_prediction_survives_the_gap(
        self, tmp_path: Path
    ) -> None:
        gap = content_coverage_gap(
            validate_pdf(_write(tmp_path, build_valid_pdf(with_encrypt=True)))
        )
        outcome = determine_system_outcome(
            status="completed",
            risk_result=_risk("low", 0.0),
            ml_result=_ml(prediction=1, eligible=True),
            content_gap=gap,
        )

        assert outcome.outcome == MALICIOUS

    def test_no_gap_keeps_the_existing_low_risk_policy(self) -> None:
        outcome = determine_system_outcome(
            status="completed",
            risk_result=_risk("low", 0.0),
            ml_result=_ml(prediction=0),
        )

        assert outcome.outcome == LOW_RISK

    def test_derived_verdict_uses_the_recorded_structural_gap(
        self, tmp_path: Path
    ) -> None:
        result = validate_pdf(_write(tmp_path, build_valid_pdf(with_encrypt=True)))
        analysis = AnalysisResult(
            file_name="sample.pdf",
            file_type="pdf",
            sha256="0" * 64,
            file_size=1,
            is_malicious=None,
            ml_result=_ml(prediction=0),
            risk_result=_risk("low", 0.0),
            explanation="",
            features={},
            started_at=datetime.now(timezone.utc),
            structural_validation=result.as_dict(),
        )

        assert analysis.verdict == INCONCLUSIVE
