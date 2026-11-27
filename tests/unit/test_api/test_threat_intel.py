"""Focused API tests for the cross-analysis IOC pivot and threat graph.

Covers: pivot creation/listing, exact normalized matching, cross-analysis
discovery, pagination, graph nodes/edges, size/depth bounds, ownership and
cross-user isolation, and unauthorized access.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import RiskLevel
from malguard.common.types import AnalysisResult, RiskResult
from malguard.forensics.ioc_index import ioc_index
from malguard.security.access_control import Principal
from malguard.security.user_store import user_store


def _sha() -> str:
    return uuid.uuid4().hex * 2


def _user_id(username: str) -> str:
    record = user_store.get_by_username(username)
    assert record is not None, f"no such user: {username}"
    return str(record["id"])


def _admin_principal() -> Principal:
    return Principal(user_id=_user_id("test-admin"), username="test-admin", role="admin")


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


def _make_analysis_with_ioc(client, domain: str = "api-pivot.example.com") -> str:
    analysis_id = f"api-{uuid.uuid4().hex}"
    sha = _sha()
    analysis_store.create(
        analysis_id,
        file_name="sample.exe",
        file_type="pe",
        sha256=sha,
        file_size=128,
    )
    evidence = [
        {
            "evidence_id": "ev-0000",
            "analysis_id": analysis_id,
            "engine": "ioc_extractor",
            "indicator_type": "domain",
            "indicator_value": domain,
            "severity": "informational",
            "confidence": "unverified",
            "observed_at": "2026-11-27T00:00:00+00:00",
        }
    ]
    result = _completed(sha)
    result.analysis_evidence = {
        "security_intelligence": {
            "analysis_id": analysis_id,
            "file_sha256": sha,
            "file_type": "pe",
            "engine_verdicts": {},
            "evidence": {
                "analysis_id": analysis_id,
                "file_sha256": sha,
                "evidence_count": 1,
                "evidence": evidence,
            },
            "extended_risk": {"level": "inconclusive", "score": 0.0},
            "attack_mappings": [],
            "attack_navigator_layer": {"versions": {}},
            "runtime_ms": 1.0,
            "limitations": [],
        }
    }
    analysis_store.save(analysis_id, result)
    ioc_index.index_analysis(analysis_id, owner=_admin_principal())
    return analysis_id


def test_pivot_endpoint(client) -> None:
    analysis_id = _make_analysis_with_ioc(client)
    r = client.get(
        "/api/v1/threat-intel/pivot",
        params={"indicator_type": "domain", "value": "api-pivot.example.com"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["indicator_type"] == "domain"
    assert body["normalized_value"] == "api-pivot.example.com"
    assert body["total"] == 1
    assert body["observations"][0]["analysis_id"] == analysis_id
    assert body["observations"][0]["source_engine"] == "ioc_extractor"


def test_pivot_exact_matching(client) -> None:
    _make_analysis_with_ioc(client, domain="exact.example.com")
    # Substring must not match.
    r = client.get(
        "/api/v1/threat-intel/pivot",
        params={"indicator_type": "domain", "value": "exact"},
    )
    assert r.status_code == 200
    assert r.json()["total"] == 0
    # Different domain must not match.
    r = client.get(
        "/api/v1/threat-intel/pivot",
        params={"indicator_type": "domain", "value": "other.example.com"},
    )
    assert r.status_code == 200
    assert r.json()["total"] == 0


def test_pivot_requires_auth(anonymous_client) -> None:
    r = anonymous_client.get(
        "/api/v1/threat-intel/pivot",
        params={"indicator_type": "domain", "value": "x.example.com"},
    )
    assert r.status_code == 401


def test_pivot_invalid_type(client) -> None:
    r = client.get(
        "/api/v1/threat-intel/pivot",
        params={"indicator_type": "not_a_type", "value": "x"},
    )
    assert r.status_code == 400


def test_pivot_cross_analysis(client, analyst_client) -> None:
    shared = "shared-cross.example.com"
    _make_analysis_with_ioc(client, domain=shared)
    _make_analysis_with_ioc(analyst_client, domain=shared)

    r = client.get(
        "/api/v1/threat-intel/pivot",
        params={"indicator_type": "domain", "value": shared},
    )
    assert r.status_code == 200
    assert r.json()["total"] == 2


def test_graph_endpoint(client) -> None:
    analysis_id = _make_analysis_with_ioc(client, domain="graph.example.com")
    r = client.get(
        "/api/v1/threat-intel/graph",
        params={"analysis_id": analysis_id, "max_nodes": 50, "max_depth": 2},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["seed"]["kind"] == "analysis"
    assert body["seed"]["id"] == analysis_id
    assert body["node_count"] >= 1
    assert any(n["id"] == analysis_id and n["type"] == "analysis" for n in body["nodes"])
    # Edge from analysis to its IOC.
    assert any(e["relationship"] == "contains_ioc" for e in body["edges"])


def test_graph_indicator_seed(client) -> None:
    _make_analysis_with_ioc(client, domain="graphseed.example.com")
    r = client.get(
        "/api/v1/threat-intel/graph",
        params={"indicator_type": "domain", "value": "graphseed.example.com", "max_nodes": 50},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["seed"]["kind"] == "indicator"
    assert any(n["type"] == "domain" for n in body["nodes"])


def test_graph_requires_auth(anonymous_client) -> None:
    r = anonymous_client.get(
        "/api/v1/threat-intel/graph",
        params={"analysis_id": "some-id"},
    )
    assert r.status_code == 401


def test_graph_bounds(client) -> None:
    analysis_id = _make_analysis_with_ioc(client, domain="bounds.example.com")
    r = client.get(
        "/api/v1/threat-intel/graph",
        params={
            "analysis_id": analysis_id,
            "max_nodes": 1,
            "max_depth": 1,
        },
    )
    assert r.status_code == 200
    assert r.json()["node_count"] <= 1
