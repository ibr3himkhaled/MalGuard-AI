"""M13 WS-J: the consistency report on the API/operator surface.

Extends the M11 WS-H surface contract with the M13 WS-B consistency report:
an optional, pass-through, JSON-plain payload that synthesizes nothing and
cannot change a verdict or a risk score.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from malguard.api.analysis_store import analysis_store
from malguard.api.presentation import build_analysis_response
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, RiskResult
from malguard.evidence.consistency import check_consistency


def build_report_for_surface(analysis_id: str):
    """A real report with one finding, produced by the shipped checker."""
    # ML withheld (documented degradation): the checker reports it as a
    # warning; the surface passes the report through verbatim.
    result = _completed(analysis_id, ml_error="withheld")
    report = check_consistency(result, analysis_id=analysis_id)
    assert report.findings, "the withholding fixture must produce findings"
    return report


def _completed(analysis_id: str = "m13-api-1", **observability) -> AnalysisResult:
    return AnalysisResult(
        file_name=f"{analysis_id}.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1024,
        is_malicious=True,
        ml_result=None,
        risk_result=RiskResult(
            score=15.0,
            level="low",
            breakdown=[],
            score_basis="static analysis indicators only",
        ),
        explanation="explanation text",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status=AnalysisStatus.COMPLETED.value,
        **observability,
    )


def test_consistency_report_field_defaults_to_none() -> None:
    response = build_analysis_response("m13-surface", _completed())
    assert response.consistency_report is None
    # Pre-M13 fields untouched.
    assert response.risk_score == 15.0
    assert response.verdict == "inconclusive"


def test_consistency_report_passes_through_untouched() -> None:
    report = build_report_for_surface("m13-surface2")
    response = build_analysis_response(
        "m13-surface2",
        _completed("m13-surface2", consistency_report=report.as_dict()),
    )
    assert response.consistency_report == report.as_dict()
    assert response.verdict == "inconclusive"


def test_report_payload_is_json_plain_and_bounded() -> None:
    report = build_report_for_surface("m13-surface3")
    blob = json.dumps(report.as_dict())
    assert "nan" not in blob.lower()
    reparsed = json.loads(blob)
    assert reparsed["consistency_version"] == "1"
    findings = reparsed["findings"]
    assert isinstance(findings, list)
    for finding in findings:
        assert set(finding) <= {"severity", "code", "detail"}
        assert len(finding["detail"]) <= 300


def test_overlay_round_trip_keeps_the_report_bounded() -> None:
    analysis_id = "m13-surface-overlay"
    analysis_store.create(
        analysis_id,
        file_name=f"{analysis_id}.pdf",
        file_type="pdf",
        sha256="a" * 64,
        file_size=1024,
    )
    report = build_report_for_surface(analysis_id)
    analysis_store.save(
        analysis_id,
        _completed(analysis_id, consistency_report=report.as_dict()),
    )
    rebuilt = analysis_store.get(analysis_id)
    assert rebuilt is not None
    assert rebuilt.consistency_report == report.as_dict()
