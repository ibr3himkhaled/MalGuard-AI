"""Focused tests for the durable cross-analysis IOC observation index.

Covers: indexing from Phase 1 persistent evidence, idempotent re-indexing,
exact normalized matching, cross-analysis discovery, pagination, and
ownership-scoped access.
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


def _principal(username: str, role: str = "analyst") -> Principal:
    return Principal(user_id=_user_id(username), username=username, role=role)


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


def _make_analysis(
    analysis_id: str,
    owner_username: str | None = None,
    domain: str | None = "bad.example.com",
    ip: str | None = "1.2.3.4",
    hash_value: str | None = None,
) -> str:
    sha = _sha()
    analysis_store.create(
        analysis_id,
        file_name="sample.exe",
        file_type="pe",
        sha256=sha,
        file_size=128,
        owner_username=owner_username,
    )
    evidence = []
    ordinal = 0
    if domain is not None:
        evidence.append(
            {
                "evidence_id": f"ev-{ordinal:04d}",
                "analysis_id": analysis_id,
                "engine": "ioc_extractor",
                "indicator_type": "domain",
                "indicator_value": domain,
                "severity": "informational",
                "confidence": "unverified",
                "observed_at": "2026-11-27T00:00:00+00:00",
            }
        )
        ordinal += 1
    if ip is not None:
        evidence.append(
            {
                "evidence_id": f"ev-{ordinal:04d}",
                "analysis_id": analysis_id,
                "engine": "ioc_extractor",
                "indicator_type": "ipv4",
                "indicator_value": ip,
                "severity": "informational",
                "confidence": "unverified",
                "observed_at": "2026-11-27T00:00:01+00:00",
            }
        )
        ordinal += 1
    if hash_value is not None:
        evidence.append(
            {
                "evidence_id": f"ev-{ordinal:04d}",
                "analysis_id": analysis_id,
                "engine": "yara",
                "indicator_type": "sha256",
                "indicator_value": hash_value,
                "severity": "medium",
                "confidence": "strong_static",
                "observed_at": "2026-11-27T00:00:02+00:00",
            }
        )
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
                "evidence_count": len(evidence),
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
    return analysis_id


def test_index_and_pivot_same_ioc_across_analyses() -> None:
    alice = _principal("test-analyst")
    shared_domain = "pivot-shared.example.com"
    a1 = _make_analysis(
        f"a1-{uuid.uuid4().hex}", owner_username="test-analyst", domain=shared_domain
    )
    a2 = _make_analysis(
        f"a2-{uuid.uuid4().hex}", owner_username="test-analyst", domain=shared_domain
    )
    a3 = _make_analysis(
        f"a3-{uuid.uuid4().hex}", owner_username="test-analyst", domain="other.example.com"
    )

    n1 = ioc_index.index_analysis(a1, owner=alice)
    n2 = ioc_index.index_analysis(a2, owner=alice)
    n3 = ioc_index.index_analysis(a3, owner=alice)
    assert n1 >= 1 and n2 >= 1 and n3 >= 1

    page = ioc_index.find_observations("domain", shared_domain, owner=alice)
    assert page["indicator_type"] == "domain"
    assert page["normalized_value"] == shared_domain
    assert page["total"] == 2
    assert page["has_more"] is False
    ids = {obs["analysis_id"] for obs in page["observations"]}
    assert ids == {a1, a2}
    for obs in page["observations"]:
        assert obs["source_engine"] == "ioc_extractor"
        assert obs["first_observed"] is not None


def test_reindexing_is_idempotent() -> None:
    alice = _principal("test-analyst")
    analysis_id = _make_analysis(f"id-{uuid.uuid4().hex}", owner_username="test-analyst")
    first = ioc_index.index_analysis(analysis_id, owner=alice)
    second = ioc_index.index_analysis(analysis_id, owner=alice)
    assert first == second

    page = ioc_index.find_observations("domain", "bad.example.com", owner=alice)
    total = page["total"]
    # Re-indexing both analyses must not double-count.
    ioc_index.index_analysis(analysis_id, owner=alice)
    page2 = ioc_index.find_observations("domain", "bad.example.com", owner=alice)
    assert page2["total"] == total


def test_pivot_pagination_and_limits() -> None:
    alice = _principal("test-analyst")
    shared_ip = "9.9.9.9"
    ids = [f"pq-{i}-{uuid.uuid4().hex}" for i in range(3)]
    for aid in ids:
        _make_analysis(aid, owner_username="test-analyst", ip=shared_ip, domain=None)
        ioc_index.index_analysis(aid, owner=alice)

    page1 = ioc_index.find_observations("ipv4", shared_ip, owner=alice, limit=2, offset=0)
    assert page1["total"] == 3
    assert page1["limit"] == 2
    assert page1["offset"] == 0
    assert page1["has_more"] is True
    assert len(page1["observations"]) == 2

    page2 = ioc_index.find_observations("ipv4", shared_ip, owner=alice, limit=2, offset=2)
    assert len(page2["observations"]) == 1
    assert page2["has_more"] is False


def test_exact_matching_only() -> None:
    alice = _principal("test-analyst")
    aid = f"exact-{uuid.uuid4().hex}"
    _make_analysis(
        aid, owner_username="test-analyst", domain="bad.example.com"
    )
    ioc_index.index_analysis(aid, owner=alice)

    # A substring of the domain must not match.
    page = ioc_index.find_observations("domain", "bad", owner=alice)
    assert page["total"] == 0
    # A different domain must not match.
    page = ioc_index.find_observations("domain", "evil.example.com", owner=alice)
    assert page["total"] == 0
    # Wrong type for the same value must not match.
    page = ioc_index.find_observations("ipv4", "bad.example.com", owner=alice)
    assert page["total"] == 0


def test_ownership_scoped_pivot() -> None:
    analyst = _principal("test-analyst")
    bob_id = _user_id("test-admin")
    bob = Principal(user_id=bob_id, username="test-admin", role="admin")

    aid_alice = _make_analysis(
        f"ow-a-{uuid.uuid4().hex}", owner_username="test-analyst", domain="owned.example.com"
    )
    aid_bob = _make_analysis(
        f"ow-b-{uuid.uuid4().hex}", owner_username="test-admin", domain="owned.example.com"
    )
    ioc_index.index_analysis(aid_alice, owner=analyst)
    ioc_index.index_analysis(aid_bob, owner=bob)

    # The analyst sees only their own analysis for the shared domain.
    page = ioc_index.find_observations("domain", "owned.example.com", owner=analyst)
    assert page["total"] == 1
    assert page["observations"][0]["analysis_id"] == aid_alice

    # An admin sees both.
    page_bob = ioc_index.find_observations(
        "domain", "owned.example.com", owner=bob, include_all=True
    )
    assert page_bob["total"] == 2


def test_index_invisible_analysis_returns_zero() -> None:
    analyst = _principal("test-analyst")
    aid = _make_analysis(f"inv-{uuid.uuid4().hex}", owner_username="test-admin")
    # Analyst cannot see an admin-owned analysis.
    assert ioc_index.index_analysis(aid, owner=analyst) == 0
