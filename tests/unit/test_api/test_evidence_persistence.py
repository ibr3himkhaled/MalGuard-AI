"""Durable Security Intelligence evidence persistence.

The in-memory overlay is a best-effort cache for the *whole* observability
payload; it was never the storage for evidence. These tests pin the properties
that make the database the durable source instead:

* a stored result reads back through a fresh process with the same
  ``analysis_evidence["security_intelligence"]`` shape;
* the evidence survives eviction past the overlay's 256-entry bound;
* retrieval is bounded, paginated, and scoped to the analysis owner;
* a projection failure is reported, never silently traded for a clean-looking
  result, and never rolls back the detection itself.

They deliberately do not import the Security Intelligence package: the store
contract is a dictionary, and these tests hold it to that contract.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from malguard.api import analysis_store as analysis_store_module
from malguard.api.analysis_store import (
    MAX_EVIDENCE_PAGE,
    AnalysisStore,
    analysis_store,
)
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


def _evidence(analysis_id: str, index: int) -> dict:
    return {
        "evidence_id": f"ev_{index:04d}",
        "analysis_id": analysis_id,
        "case_id": None,
        "file_sha256": "a" * 64,
        "engine": "yara" if index % 2 else "ioc_extractor",
        "engine_version": None,
        "component": "yara_scanner" if index % 2 else "ioc_extractor",
        "finding_type": "yara_match" if index % 2 else "ioc_extracted",
        "indicator_type": "domain" if index % 2 else None,
        "indicator_value": f"host{index}.invalid" if index % 2 else None,
        "description": f"finding {index}",
        "severity": "medium",
        "confidence": "strong_static",
        "confidence_basis": "YARA rule match on file bytes",
        "source": "yara_engine" if index % 2 else "ioc_extractor",
        "source_reference": "rule:MALGUARD_TEST",
        "source_timestamp": None,
        "observed_at": "2026-11-27T00:00:00+00:00",
        "file_offset": index,
        "file_region": None,
        "matched_rule": "MALGUARD_TEST",
        "matched_rule_version": "1",
        "feature_name": None,
        "feature_value": None,
        "model_version": None,
        "schema_id": None,
        "external_reference": None,
        "attck_technique_id": None,
        "limitations": [],
        "raw_evidence_reference": "yara:MALGUARD_TEST",
        "related_evidence_ids": [f"ev_{index - 1:04d}"] if index else [],
        "tags": ["yara"],
    }


def _si_payload(analysis_id: str, count: int = 2) -> dict:
    evidence = [_evidence(analysis_id, i) for i in range(count)]
    return {
        "analysis_id": analysis_id,
        "file_sha256": "a" * 64,
        "file_type": "pe",
        "engine_verdicts": {
            "yara": {
                "engine": "yara",
                "status": "completed_with_findings",
                "evidence_count": count,
                "error": None,
                "runtime_ms": 1.0,
            }
        },
        "evidence": {
            "analysis_id": analysis_id,
            "file_sha256": "a" * 64,
            "case_id": None,
            "evidence_count": count,
            "evidence": evidence,
        },
        "extended_risk": {"level": "medium", "score": 42.0},
        "model_explanation": None,
        "security_explanation": None,
        "attack_dataset_version": "test",
        "attack_dataset_digest": "b" * 64,
        "attack_mappings": [{"technique_id": "T1059", "technique_name": "Command"}],
        "attack_navigator_layer": {"versions": {}},
        "runtime_ms": 1.0,
        "limitations": [],
    }


def _save(analysis_id: str, si: dict | None, owner_username: str | None = None) -> str:
    sha = _sha()
    analysis_store.create(
        analysis_id,
        file_name="sample.exe",
        file_type="pe",
        sha256=sha,
        file_size=128,
        owner_username=owner_username,
    )
    result = _completed(sha)
    result.analysis_evidence = {"security_intelligence": si} if si is not None else None
    analysis_store.save(analysis_id, result)
    return analysis_id


def test_security_intelligence_round_trips_from_the_database(monkeypatch) -> None:
    analysis_id = f"si-{uuid.uuid4().hex}"
    payload = _si_payload(analysis_id)
    _save(analysis_id, payload)

    # What a restarted process sees: no overlay, a new store object.
    monkeypatch.setattr(analysis_store_module, "_overlay_load", lambda _analysis_id: {})
    restored = AnalysisStore().get(analysis_id)

    assert restored is not None
    assert restored.analysis_evidence is not None
    assert restored.analysis_evidence["security_intelligence"] == payload
    assert restored.verdict == "inconclusive", "core detection is unchanged"


def test_evidence_outlives_the_overlay_bound(monkeypatch) -> None:
    analysis_id = f"si-{uuid.uuid4().hex}"
    _save(analysis_id, _si_payload(analysis_id))

    filler = _completed(_sha())
    filler.analysis_evidence = {"security_intelligence": _si_payload("filler")}
    for index in range(analysis_store_module.MAX_OVERLAY_RESULTS + 1):
        analysis_store_module._overlay_store(f"overlay-filler-{index}", filler)

    assert analysis_store_module._overlay_load(analysis_id) == {}
    restored = AnalysisStore().get(analysis_id)

    assert restored is not None
    assert restored.analysis_evidence is not None
    stored = restored.analysis_evidence["security_intelligence"]
    assert stored["evidence"]["evidence_count"] == 2
    assert stored["evidence"]["evidence"][1]["evidence_id"] == "ev_0001"


def test_evidence_retrieval_is_paginated_and_bounded() -> None:
    analysis_id = f"si-{uuid.uuid4().hex}"
    _save(analysis_id, _si_payload(analysis_id, count=30))

    page = analysis_store.list_evidence(analysis_id, limit=10, offset=10)

    assert page is not None
    assert page["total"] == 30
    assert page["offset"] == 10
    assert page["limit"] == 10
    assert page["has_more"] is True
    assert [item["evidence_id"] for item in page["items"]] == [
        f"ev_{index:04d}" for index in range(10, 20)
    ]

    clamped = analysis_store.list_evidence(analysis_id, limit=10_000)
    assert clamped is not None
    assert clamped["limit"] == MAX_EVIDENCE_PAGE
    assert len(clamped["items"]) == 30
    assert clamped["has_more"] is False


def test_evidence_retrieval_is_owner_scoped() -> None:
    analysis_id = f"si-{uuid.uuid4().hex}"
    owner = f"owner-{uuid.uuid4().hex[:12]}"
    _save(analysis_id, _si_payload(analysis_id), owner_username=owner)
    owner_id = analysis_store.owner_identity_of(analysis_id)

    assert owner_id is not None
    assert analysis_store.list_evidence(analysis_id, owner_user_id=owner_id) is not None
    assert analysis_store.list_evidence(analysis_id, owner_user_id="somebody-else") is None
    assert (
        analysis_store.list_evidence(
            analysis_id, owner_user_id="somebody-else", include_all=True
        )
        is not None
    )


def test_projection_failure_is_explicit_and_keeps_the_detection(monkeypatch) -> None:
    analysis_id = f"si-{uuid.uuid4().hex}"
    payload = _si_payload(analysis_id)

    def _fail(_self, _db, _row, _si) -> None:
        raise RuntimeError("projection unavailable")

    monkeypatch.setattr(AnalysisStore, "_write_security_intelligence", _fail)
    _save(analysis_id, payload)

    monkeypatch.setattr(analysis_store_module, "_overlay_load", lambda _analysis_id: {})
    restored = analysis_store.get(analysis_id)

    assert restored is not None
    assert restored.status == AnalysisStatus.COMPLETED.value
    assert restored.analysis_evidence is not None
    stored = restored.analysis_evidence["security_intelligence"]
    assert stored["persistence_error"] == "evidence projection could not be persisted"
    # The exact result is still recoverable; only the queryable projection failed.
    assert stored["evidence"]["evidence_count"] == 2
    assert analysis_store.count() == 1


def test_duplicate_projection_rows_degrade_to_an_explicit_error(monkeypatch) -> None:
    analysis_id = f"si-{uuid.uuid4().hex}"
    payload = _si_payload(analysis_id, count=2)
    payload["evidence"]["evidence"][1]["evidence_id"] = payload["evidence"]["evidence"][0][
        "evidence_id"
    ]
    _save(analysis_id, payload)

    monkeypatch.setattr(analysis_store_module, "_overlay_load", lambda _analysis_id: {})
    restored = analysis_store.get(analysis_id)

    assert restored is not None
    assert restored.status == AnalysisStatus.COMPLETED.value
    assert restored.analysis_evidence is not None
    stored = restored.analysis_evidence["security_intelligence"]
    assert stored["persistence_error"] == "evidence projection could not be persisted"
    # The payload keeps both observations; only the queryable copy was rejected.
    assert len(stored["evidence"]["evidence"]) == 2
    page = analysis_store.list_evidence(analysis_id)
    assert page is not None
    assert page["total"] == 0
    assert page["persistence_error"] == "evidence projection could not be persisted"


def test_optional_engine_unavailable_is_a_limitation_not_a_failed_analysis(
    monkeypatch,
) -> None:
    analysis_id = f"si-{uuid.uuid4().hex}"
    payload = _si_payload(analysis_id, count=0)
    payload["engine_verdicts"]["yara"].update(
        {"status": "unavailable", "error": "engine not installed", "evidence_count": 0}
    )
    payload["limitations"] = ["yara: engine not installed"]
    _save(analysis_id, payload)

    monkeypatch.setattr(analysis_store_module, "_overlay_load", lambda _analysis_id: {})
    restored = analysis_store.get(analysis_id)

    assert restored is not None
    assert restored.status == AnalysisStatus.COMPLETED.value
    assert restored.analysis_evidence is not None
    stored = restored.analysis_evidence["security_intelligence"]
    assert stored["limitations"] == ["yara: engine not installed"]
    assert stored["evidence"]["evidence_count"] == 0

    page = analysis_store.list_evidence(analysis_id)
    assert page is not None
    assert page["total"] == 0
    assert page["items"] == []
    assert "persistence_error" not in page


def test_analysis_without_security_intelligence_still_persists(monkeypatch) -> None:
    analysis_id = f"si-{uuid.uuid4().hex}"
    _save(analysis_id, None)

    monkeypatch.setattr(analysis_store_module, "_overlay_load", lambda _analysis_id: {})
    restored = analysis_store.get(analysis_id)

    assert restored is not None
    assert restored.status == AnalysisStatus.COMPLETED.value
    assert restored.analysis_evidence is None


def test_stored_shape_keeps_correlation_links_and_existing_keys(monkeypatch) -> None:
    analysis_id = f"si-{uuid.uuid4().hex}"
    payload = _si_payload(analysis_id)
    _save(analysis_id, payload)

    monkeypatch.setattr(analysis_store_module, "_overlay_load", lambda _analysis_id: {})
    restored = analysis_store.get(analysis_id)
    assert restored is not None and restored.analysis_evidence is not None
    stored = restored.analysis_evidence["security_intelligence"]

    assert set(payload) <= set(stored)
    assert set(stored) - set(payload) <= {"persistence_error"}
    assert stored["evidence"]["analysis_id"] == analysis_id
    assert stored["evidence"]["evidence"][0]["related_evidence_ids"] == []
    assert stored["evidence"]["evidence"][1]["related_evidence_ids"] == ["ev_0000"]
    assert stored["attack_mappings"][0]["technique_id"] == "T1059"
