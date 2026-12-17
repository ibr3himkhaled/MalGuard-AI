"""The downloadable report carries the same Authenticode evidence as the GUI.

The assertions read the report's own story objects (the exact paragraphs the
PDF is built from) rather than extracted PDF text, so no PDF reader is
required in the test environment.
"""

from __future__ import annotations

from datetime import datetime, timezone

from malguard.common.types import AnalysisResult, RiskResult
from malguard.report.generator import ReportGenerator


def _result(*, file_type: str = "pe", authenticode=None) -> AnalysisResult:
    return AnalysisResult(
        file_name="sample.exe",
        file_type=file_type,
        sha256="b" * 64,
        file_size=2048,
        is_malicious=False,
        ml_result=None,
        risk_result=RiskResult(20.0, "low", [], "static analysis indicators only"),
        explanation="static analysis summary",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        authenticode=authenticode,
    )


INVALID = {
    "num_certs": 4,
    "self_signed": 0,
    "chain_max_depth": 3,
    "latest_signing_time": 1_700_000_000,
    "signature_integrity": "invalid",
    "signature_reason": "invalid_digest",
    "signer_name": "JAM Software GmbH",
    "program_name": "TreeSize Free",
}

VALID = dict(
    INVALID,
    signature_integrity="valid",
    signature_reason="successful",
    signature_verified=True,
    verified_publisher="JAM Software GmbH",
    chain_validation="not_evaluated",
    timestamp_present=True,
    timestamp_verification="not_evaluated",
    certificate_validity="not_evaluated",
)

UNSIGNED = {
    "num_certs": 0,
    "self_signed": 0,
    "chain_max_depth": 0,
    "latest_signing_time": 0,
    "signature_integrity": "not_applicable",
    "signature_reason": "not_applicable",
    "signer_name": None,
    "program_name": None,
}


def _section_text(result: AnalysisResult) -> str:
    story = ReportGenerator()._authenticode_section(result)
    return "\n".join(getattr(item, "text", "") for item in story)


def test_invalid_digest_is_reported_with_reason_and_signer() -> None:
    text = _section_text(_result(authenticode=INVALID))
    assert "Authenticode Signature" in text
    assert "Signature: Present" in text
    assert "Integrity: invalid" in text
    assert "Invalid digest" in text
    assert "Signer: JAM Software GmbH" in text
    assert "Program name: TreeSize Free" in text


def test_valid_digest_names_a_digest_verified_signer_not_a_trusted_publisher() -> None:
    text = _section_text(_result(authenticode=VALID))
    assert "Digest-verified signer: JAM Software GmbH" in text
    assert "Verified publisher" not in text
    assert (
        "Certificate-chain trust and current certificate validity have not "
        "been evaluated" in text
    )
    assert "Chain validation: not_evaluated" in text
    assert "Timestamp: Present (not validated)" in text
    assert "Certificate validity: not_evaluated" in text


def test_invalid_digest_does_not_display_a_verified_signer() -> None:
    record = dict(INVALID, signature_verified=False, verified_publisher=None)
    text = _section_text(_result(authenticode=record))
    assert "Digest-verified signer: Not verified" in text
    assert "Digest-verified signer: JAM Software GmbH" not in text


def test_missing_program_name_is_not_borrowed_from_the_signer() -> None:
    record = dict(INVALID, program_name=None)
    text = _section_text(_result(authenticode=record))
    assert "Signer: JAM Software GmbH" in text
    assert "Program name: Not available" in text


def test_missing_signer_is_not_borrowed_from_the_program_name() -> None:
    record = dict(INVALID, signer_name=None)
    text = _section_text(_result(authenticode=record))
    assert "Signer: Not available" in text
    assert "Program name: TreeSize Free" in text


def test_unsigned_file_is_not_applicable() -> None:
    text = _section_text(_result(authenticode=UNSIGNED))
    assert "Signature: Absent" in text
    assert "Integrity: not_applicable" in text
    assert "Not applicable (no signature)" in text


def test_legacy_record_without_evidence_says_not_available() -> None:
    text = _section_text(_result(authenticode=None))
    assert "Authenticode Signature" in text
    assert "no recorded Authenticode" in text


def test_non_pe_report_has_no_authenticode_section() -> None:
    assert _section_text(_result(file_type="pdf", authenticode=INVALID)) == ""


def test_pdf_still_builds_with_the_section(tmp_path) -> None:
    out = tmp_path / "report.pdf"
    ReportGenerator(tmp_path / "reports").generate_pdf(
        _result(authenticode=INVALID), out
    )
    assert out.is_file() and out.stat().st_size > 0
