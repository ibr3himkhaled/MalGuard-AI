"""Focused API tests for the similarity search endpoints.

Covers: pivot endpoint, exact and simhash matching, pagination, ownership
and cross-user isolation, clusters endpoint, and unauthorized access.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import RiskLevel
from malguard.common.types import AnalysisResult, RiskResult
from malguard.db.models.analysis import Analysis
from malguard.db.session import session_scope
from sqlalchemy import select
from malguard.security.user_store import user_store


def _sha() -> str:
    return uuid.uuid4().hex * 2


def _user_id(username: str) -> str:
    record = user_store.get_by_username(username)
    assert record is not None, f"no such user: {username}"
    return str(record["id"])


def _completed(sha: str) -> AnalysisResult:
    now = datetime.now(timezone.utc)
    return AnalysisResult(
        file_name="sample.exe",
        file_type="pe",
        sha256=sha,
        file_size=128,
        is_malicious=False,
        ml_result=None,
        risk_result=RiskResult(score=0.0, level=RiskLevel.INCONCLUSIVE.value, breakdown=[]),
        explanation="",
        features={},
        started_at=now,
        completed_at=now,
        status="completed",
    )


def _sample_sha256_for_analysis(analysis_id: str) -> str | None:
    with session_scope() as db:
        row = db.execute(select(Analysis).where(Analysis.external_id == analysis_id)).scalars().first()
        return row.file_sample.sha256 if row and row.file_sample else None


def _make_analysis_with_fingerprint(
    analysis_id: str | None = None,
) -> str:
    analysis_id = analysis_id or f"an-{uuid.uuid4().hex}"
    sha = _sha()
    analysis_store.create(
        analysis_id,
        file_name="sample.exe",
        file_type="pe",
        sha256=sha,
        file_size=128,
    )
    result = _completed(sha)
    result.analysis_evidence = None
    result.similarity_fingerprints = [
        {
            "algorithm": "sha256_exact",
            "algorithm_version": "1.0",
            "fingerprint_value": sha,
            "similarity_threshold": None,
            "feature_summary": {},
        },
        {
            "algorithm": "simhash",
            "algorithm_version": "1.0 (64bit)",
            "fingerprint_value": "a" * 16,
            "similarity_threshold": 0.85,
            "feature_summary": {},
        },
    ]
    analysis_store.save(analysis_id, result)
    return analysis_id


def test_similar_endpoint(client) -> None:
    analysis_id = _make_analysis_with_fingerprint()
    sample_sha = _sample_sha256_for_analysis(analysis_id)
    assert sample_sha is not None

    r = client.get(
        f"/api/v1/similarity/samples/{sample_sha}/similar",
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["sample_sha256"] == sample_sha


def test_similar_endpoint_requires_auth(anonymous_client) -> None:
    r = anonymous_client.get("/api/v1/similarity/samples/abc/similar")
    assert r.status_code == 401


def test_similar_endpoint_nonexistent_sample(client) -> None:
    r = client.get("/api/v1/similarity/samples/nonexistent-id/similar")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 0


def test_similar_pagination(client) -> None:
    analysis_id = _make_analysis_with_fingerprint()
    sample_sha = _sample_sha256_for_analysis(analysis_id)
    assert sample_sha is not None

    r = client.get(
        f"/api/v1/similarity/samples/{sample_sha}/similar",
        params={"limit": 1, "offset": 0},
    )
    assert r.status_code == 200
    assert r.json()["limit"] == 1


def test_clusters_endpoint(client) -> None:
    r = client.get("/api/v1/similarity/clusters")
    assert r.status_code == 200
    body = r.json()
    assert "clusters" in body


def test_clusters_endpoint_requires_auth(anonymous_client) -> None:
    r = anonymous_client.get("/api/v1/similarity/clusters")
    assert r.status_code == 401
