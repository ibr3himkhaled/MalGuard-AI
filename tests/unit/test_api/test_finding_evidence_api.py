"""API contract for per-finding evidence retrieval.

Covers auth/ownership (404, never an information leak), cross-analysis
isolation, not-found findings, and historical rows that predate the snapshot.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, RiskFinding, RiskResult, Severity
from malguard.evidence.findings import build_finding_evidence, finding_id_for


def _store_result(
    *,
    factor_name: str = "High Entropy",
    with_snapshot: bool = True,
    score: float = 15.0,
) -> tuple[str, str]:
    analysis_id = f"fe-{uuid.uuid4().hex}"
    sha = uuid.uuid4().hex * 2
    now = datetime.now(timezone.utc)
    finding = RiskFinding(
        factor_name=factor_name,
        contribution=score,
        description="observed value",
        severity=Severity.HIGH,
        category="structural",
    )
    snapshot = (
        build_finding_evidence(
            breakdown=[finding],
            features={"entropy": 7.5, "section_max_entropy": 7.9},
            pe_evidence={},
            ml_result=None,
            file_type="pe",
            score_basis="static analysis indicators only",
        )
        if with_snapshot
        else None
    )
    analysis_store.create(
        analysis_id,
        file_name="sample.exe",
        file_type="pe",
        sha256=sha,
        file_size=128,
    )
    result = AnalysisResult(
        file_name="sample.exe",
        file_type="pe",
        sha256=sha,
        file_size=128,
        is_malicious=False,
        ml_result=None,
        risk_result=RiskResult(
            score=score,
            level="low",
            breakdown=[finding],
            score_basis="static analysis indicators only",
        ),
        explanation="",
        features={},
        started_at=now,
        completed_at=now,
        status=AnalysisStatus.COMPLETED.value,
        finding_evidence=snapshot,
    )
    analysis_store.save(analysis_id, result)
    return analysis_id, finding_id_for(factor_name)


def test_recorded_finding_evidence_round_trips(client) -> None:
    analysis_id, finding_id = _store_result()

    response = client.get(f"/api/v1/analyze/{analysis_id}/findings/{finding_id}/evidence")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["recorded"] is True
    assert body["analysis_id"] == analysis_id
    assert body["finding_id"] == finding_id
    assert body["contribution"] == 15.0
    assert body["score_before"] == 0.0
    assert body["score_after"] == 15.0
    assert {item["feature"] for item in body["evidence"]} == {
        "entropy",
        "section_max_entropy",
    }
    assert body["capability"]["analyzer"] == "malguard.analyzers.pe"


def test_finding_id_is_exposed_on_the_analysis_breakdown(client) -> None:
    analysis_id, finding_id = _store_result()

    response = client.get(f"/api/v1/analyze/{analysis_id}")

    assert response.status_code == 200, response.text
    breakdown = response.json()["breakdown"]
    assert breakdown[0]["finding_id"] == finding_id


def test_historical_row_reports_not_recorded_not_empty_evidence(client) -> None:
    analysis_id, finding_id = _store_result(with_snapshot=False)

    response = client.get(f"/api/v1/analyze/{analysis_id}/findings/{finding_id}/evidence")

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["recorded"] is False
    assert body["evidence"] == []
    assert body["score_before"] is None
    assert body["unavailable_reason"]


def test_finding_from_another_analysis_is_not_found(client) -> None:
    first_id, first_finding = _store_result(factor_name="High Entropy")
    second_id, _ = _store_result(factor_name="Suspicious API Imports")

    response = client.get(
        f"/api/v1/analyze/{second_id}/findings/{first_finding}/evidence"
    )

    assert response.status_code == 404


def test_unknown_analysis_and_unknown_finding_are_404(client) -> None:
    assert client.get(
        f"/api/v1/analyze/{uuid.uuid4().hex}/findings/f_dead/evidence"
    ).status_code == 404

    analysis_id, _ = _store_result()
    assert client.get(
        f"/api/v1/analyze/{analysis_id}/findings/f_dead/evidence"
    ).status_code == 404


def test_anonymous_caller_cannot_read_evidence(anonymous_client) -> None:
    analysis_id, finding_id = _store_result()

    response = anonymous_client.get(
        f"/api/v1/analyze/{analysis_id}/findings/{finding_id}/evidence"
    )

    # Unauthenticated is rejected before ownership is even considered.
    assert response.status_code in (401, 404)
