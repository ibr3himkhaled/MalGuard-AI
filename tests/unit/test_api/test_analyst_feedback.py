"""Focused API tests for analyst feedback endpoints.

Covers: feedback submission, retrieval, update, deletion, audit trail,
evaluation metrics, export, and unauthenticated access.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, RiskResult


def _sha() -> str:
    return uuid.uuid4().hex * 2


def _completed(sha: str) -> AnalysisResult:
    now = datetime.now(timezone.utc)
    return AnalysisResult(
        file_name="sample.exe",
        file_type="pe",
        sha256=sha,
        file_size=128,
        is_malicious=False,
        ml_result=None,
        risk_result=RiskResult(score=0.0, level="inconclusive", breakdown=[]),
        explanation="",
        features={},
        started_at=now,
        completed_at=now,
        status=AnalysisStatus.COMPLETED.value,
    )


def _make_analysis(client, analysis_id: str | None = None) -> str:
    """Create an analysis via the API so it exists in the database."""
    analysis_id = analysis_id or f"an-{uuid.uuid4().hex}"
    sha = _sha()
    # Use the analysis store directly to create the analysis
    analysis_store.create(
        analysis_id,
        file_name="sample.exe",
        file_type="pe",
        sha256=sha,
        file_size=128,
        owner_username="analyst",
    )
    analysis_store.save(analysis_id, _completed(sha))
    return analysis_id


VALID_FEEDBACK = {
    "assessment": "false_positive",
    "category": "false_positive",
    "reason": "Legitimate signed installer",
    "tags": ["signed", "installer"],
    "reviewer_confidence": "high",
}


def test_submit_feedback(client):
    analysis_id = _make_analysis(client)
    r = client.post(
        f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        json=VALID_FEEDBACK,
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["assessment"] == "false_positive"
    assert body["system_verdict"] == "inconclusive"
    assert "id" in body


def test_submit_feedback_duplicate(client):
    analysis_id = _make_analysis(client)
    r1 = client.post(
        f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        json=VALID_FEEDBACK,
    )
    assert r1.status_code == 201, r1.text
    r2 = client.post(
        f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        json=VALID_FEEDBACK,
    )
    assert r2.status_code == 409, r2.text


def test_submit_feedback_invalid_assessment(client):
    analysis_id = _make_analysis(client)
    payload = dict(VALID_FEEDBACK)
    payload["assessment"] = "not-a-valid-assessment"
    r = client.post(
        f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        json=payload,
    )
    assert r.status_code == 400, r.text


def test_get_feedback_for_analysis(client):
    analysis_id = _make_analysis(client)
    client.post(
        f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        json=VALID_FEEDBACK,
    )
    r = client.get(f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback")
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body) == 1
    assert body[0]["assessment"] == "false_positive"


def test_list_feedback(client):
    analysis_id = _make_analysis(client)
    client.post(
        f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        json=VALID_FEEDBACK,
    )
    r = client.get("/api/v1/analyst-feedback/feedback")
    assert r.status_code == 200, r.text
    assert isinstance(r.json(), list)


def test_get_feedback_audit(client):
    analysis_id = _make_analysis(client)
    create = client.post(
        f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        json=VALID_FEEDBACK,
    )
    assert create.status_code == 201
    feedback_id = create.json()["id"]

    r = client.get(f"/api/v1/analyst-feedback/feedback/{feedback_id}/audit")
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(body) == 1
    assert body[0]["action"] == "created"


def test_update_feedback(client):
    analysis_id = _make_analysis(client)
    create = client.post(
        f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        json=VALID_FEEDBACK,
    )
    assert create.status_code == 201
    feedback_id = create.json()["id"]

    r = client.patch(
        f"/api/v1/analyst-feedback/feedback/{feedback_id}",
        json={"reason": "Updated reason", "assessment": "confirmed_correct"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["reason"] == "Updated reason"
    assert body["assessment"] == "confirmed_correct"
    assert body["category"] == "confirmed_correct"


def test_update_feedback_not_found(client):
    r = client.patch(
        f"/api/v1/analyst-feedback/feedback/{uuid.uuid4()}",
        json={"reason": "nope"},
    )
    assert r.status_code == 404, r.text


def test_delete_feedback(client):
    analysis_id = _make_analysis(client)
    create = client.post(
        f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        json=VALID_FEEDBACK,
    )
    assert create.status_code == 201
    feedback_id = create.json()["id"]

    r = client.delete(f"/api/v1/analyst-feedback/feedback/{feedback_id}")
    assert r.status_code == 204, r.text

    r = client.get(f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback")
    assert r.status_code == 200
    assert len(r.json()) == 0


def test_delete_feedback_not_found(client):
    r = client.delete(f"/api/v1/analyst-feedback/feedback/{uuid.uuid4()}")
    assert r.status_code == 404, r.text


def test_get_feedback_evaluation(client):
    r = client.get("/api/v1/analyst-feedback/feedback/evaluation")
    assert r.status_code == 200, r.text
    assert isinstance(r.json(), list)


def test_export_feedback_jsonl(client):
    r = client.get("/api/v1/analyst-feedback/feedback/export?format=jsonl")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/jsonl")


def test_export_feedback_csv(client):
    r = client.get("/api/v1/analyst-feedback/feedback/export?format=csv")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/csv")


def test_export_csv_neutralizes_spreadsheet_formulas(client):
    import csv
    import io

    analysis_id = _make_analysis(client)
    formula = "\\t=HYPERLINK(\"https://attacker.example\",\"open\")"
    payload = dict(VALID_FEEDBACK)
    payload["reason"] = formula
    created = client.post(
        f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        json=payload,
    )
    assert created.status_code == 201, created.text

    response = client.get("/api/v1/analyst-feedback/feedback/export?format=csv")
    assert response.status_code == 200
    rows = list(csv.reader(io.StringIO(response.text)))
    reason_index = rows[0].index("analyst_reason")
    exported = next(row[reason_index] for row in rows[1:] if row[reason_index])
    assert exported == "'" + formula
    assert exported != formula


def test_export_feedback_invalid_format(client):
    r = client.get("/api/v1/analyst-feedback/feedback/export?format=xml")
    assert r.status_code == 400, r.text


def test_unauthenticated_access(anonymous_client):
    for path, method in [
        ("/api/v1/analyst-feedback/feedback", "get"),
        ("/api/v1/analyst-feedback/feedback/evaluation", "get"),
        ("/api/v1/analyst-feedback/feedback/export", "get"),
    ]:
        r = getattr(anonymous_client, method)(path)
        assert r.status_code == 401, f"{method} {path}: {r.status_code}"

    analysis_id = f"an-{uuid.uuid4().hex}"
    r = anonymous_client.post(
        f"/api/v1/analyst-feedback/analyze/{analysis_id}/feedback",
        json=VALID_FEEDBACK,
    )
    assert r.status_code == 401
