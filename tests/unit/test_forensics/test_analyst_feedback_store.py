"""Focused tests for analyst feedback store.

Covers: feedback creation/retrieval, ownership-scoped reads, duplicate
prevention, audit trail, update/delete, and feedback listing with filters.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, RiskResult
from malguard.db.models.analyst_feedback import AnalystFeedback
from malguard.db.session import session_scope
from malguard.forensics.analyst_feedback import analyst_feedback_store
from malguard.security.access_control import Principal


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


def _make_analysis(analysis_id: str | None = None, owner_username: str = "analyst") -> str:
    analysis_id = analysis_id or f"an-{uuid.uuid4().hex}"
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
    analysis_store.save(analysis_id, result)
    return analysis_id


def _principal(username: str, role: str = "analyst") -> Principal:
    from malguard.security.user_store import user_store

    record = user_store.get_by_username(username)
    user_id = str(record["id"]) if record else str(uuid.uuid4())
    return Principal(user_id=user_id, username=username, role=role)


def test_create_feedback_snapshots_context():
    analysis_id = _make_analysis()
    feedback = analyst_feedback_store.create_feedback(
        analysis_id=analysis_id,
        analyst=_principal("alice"),
        system_verdict="malicious",
        system_risk_level="high",
        system_risk_score=85.0,
        system_is_scored=True,
        ml_prediction=1,
        ml_confidence=0.92,
        model_name="xgboost",
        model_version="1.2.0",
        model_route=None,
        file_type="pe",
        assessment="false_positive",
        category="false_positive",
        reason="Legitimate signed installer",
        tags=["signed", "installer"],
        reviewer_confidence="high",
    )
    assert feedback.id is not None
    assert feedback.analysis_id == analysis_id
    assert feedback.assessment == "false_positive"
    assert feedback.system_verdict == "malicious"
    assert feedback.ml_prediction == 1
    assert feedback.model_name == "xgboost"


def test_create_feedback_duplicate_prevented():
    analysis_id = _make_analysis()
    analyst = _principal("bob")
    analyst_feedback_store.create_feedback(
        analysis_id=analysis_id,
        analyst=analyst,
        system_verdict="benign",
        system_risk_level="low",
        system_risk_score=10.0,
        system_is_scored=True,
        ml_prediction=0,
        ml_confidence=0.95,
        model_name="rf",
        model_version="1.0.0",
        model_route=None,
        file_type="pdf",
        assessment="confirmed_correct",
        category="confirmed_correct",
        reason="Looks correct",
        tags=[],
    )
    # Duplicate submission for same (analysis, analyst) returns None.
    result = analyst_feedback_store.create_feedback(
        analysis_id=analysis_id,
        analyst=analyst,
        system_verdict="benign",
        system_risk_level="low",
        system_risk_score=10.0,
        system_is_scored=True,
        ml_prediction=0,
        ml_confidence=0.95,
        model_name="rf",
        model_version="1.0.0",
        model_route=None,
        file_type="pdf",
        assessment="false_positive",
        category="false_positive",
        reason="Changed mind",
        tags=[],
    )
    assert result is None


def test_get_feedback_for_analysis_ownership_scoped():
    analysis_id = _make_analysis()
    alice = _principal("alice")
    bob = _principal("bob")
    analyst_feedback_store.create_feedback(
        analysis_id=analysis_id,
        analyst=alice,
        system_verdict="malicious",
        system_risk_level="high",
        system_risk_score=90.0,
        system_is_scored=True,
        ml_prediction=1,
        ml_confidence=0.9,
        model_name="m1",
        model_version="1.0",
        model_route=None,
        file_type="pe",
        assessment="false_positive",
        category="false_positive",
        reason="FP",
        tags=[],
    )
    analyst_feedback_store.create_feedback(
        analysis_id=analysis_id,
        analyst=bob,
        system_verdict="malicious",
        system_risk_level="high",
        system_risk_score=90.0,
        system_is_scored=True,
        ml_prediction=1,
        ml_confidence=0.9,
        model_name="m1",
        model_version="1.0",
        model_route=None,
        file_type="pe",
        assessment="confirmed_correct",
        category="confirmed_correct",
        reason="Correct",
        tags=[],
    )

    alice_feedback = analyst_feedback_store.get_feedback_for_analysis(
        analysis_id, analyst=alice
    )
    assert len(alice_feedback) == 1
    assert alice_feedback[0].assessment == "false_positive"

    bob_feedback = analyst_feedback_store.get_feedback_for_analysis(
        analysis_id, analyst=bob
    )
    assert len(bob_feedback) == 1
    assert bob_feedback[0].assessment == "confirmed_correct"


def test_get_feedback_unknown_id_returns_none():
    assert analyst_feedback_store.get_feedback(str(uuid.uuid4())) is None


def test_update_feedback():
    analysis_id = _make_analysis()
    analyst = _principal("alice")
    feedback = analyst_feedback_store.create_feedback(
        analysis_id=analysis_id,
        analyst=analyst,
        system_verdict="malicious",
        system_risk_level="high",
        system_risk_score=80.0,
        system_is_scored=True,
        ml_prediction=1,
        ml_confidence=0.85,
        model_name="m1",
        model_version="1.0",
        model_route=None,
        file_type="pe",
        assessment="false_positive",
        category="false_positive",
        reason="Original reason",
        tags=["tag1"],
    )
    updated = analyst_feedback_store.update_feedback(
        str(feedback.id),
        analyst=analyst,
        reason="Updated reason",
        tags=["tag1", "tag2"],
        assessment="confirmed_correct",
    )
    assert updated is not None
    assert updated.reason == "Updated reason"
    assert updated.tags == ["tag1", "tag2"]
    assert updated.assessment == "confirmed_correct"
    assert updated.category == "confirmed_correct"


def test_delete_feedback():
    analysis_id = _make_analysis()
    analyst = _principal("alice")
    feedback = analyst_feedback_store.create_feedback(
        analysis_id=analysis_id,
        analyst=analyst,
        system_verdict="benign",
        system_risk_level="low",
        system_risk_score=5.0,
        system_is_scored=True,
        ml_prediction=0,
        ml_confidence=0.99,
        model_name="m1",
        model_version="1.0",
        model_route=None,
        file_type="pdf",
        assessment="confirmed_correct",
        category="confirmed_correct",
        reason="Correct",
        tags=[],
    )
    assert analyst_feedback_store.delete_feedback(str(feedback.id), analyst=analyst) is True
    assert analyst_feedback_store.get_feedback(str(feedback.id), analyst=analyst) is None


def test_delete_feedback_unknown_id_returns_false():
    assert analyst_feedback_store.delete_feedback(str(uuid.uuid4())) is False


def test_get_audit_trail():
    analysis_id = _make_analysis()
    analyst = _principal("alice")
    feedback = analyst_feedback_store.create_feedback(
        analysis_id=analysis_id,
        analyst=analyst,
        system_verdict="malicious",
        system_risk_level="high",
        system_risk_score=70.0,
        system_is_scored=True,
        ml_prediction=1,
        ml_confidence=0.75,
        model_name="m1",
        model_version="1.0",
        model_route=None,
        file_type="pe",
        assessment="false_positive",
        category="false_positive",
        reason="Initial",
        tags=[],
    )
    audit = analyst_feedback_store.get_audit_trail(str(feedback.id), analyst=analyst)
    assert len(audit) == 1
    assert audit[0].action == "created"
    assert audit[0].actor == "alice"

    # Update creates another audit entry.
    analyst_feedback_store.update_feedback(
        str(feedback.id), analyst=analyst, reason="Updated"
    )
    audit = analyst_feedback_store.get_audit_trail(str(feedback.id), analyst=analyst)
    assert len(audit) == 2
    actions = {a.action for a in audit}
    assert actions == {"created", "updated"}
    assert any(a.action == "updated" for a in audit)
    assert any(a.action == "created" for a in audit)


def test_list_feedback_filtered():
    analysis_id1 = _make_analysis()
    analysis_id2 = _make_analysis()
    analyst = _principal("alice")
    analyst_feedback_store.create_feedback(
        analysis_id=analysis_id1,
        analyst=analyst,
        system_verdict="malicious",
        system_risk_level="high",
        system_risk_score=90.0,
        system_is_scored=True,
        ml_prediction=1,
        ml_confidence=0.9,
        model_name="xgb",
        model_version="1.0",
        model_route=None,
        file_type="pe",
        assessment="false_positive",
        category="false_positive",
        reason="FP",
        tags=[],
    )
    analyst_feedback_store.create_feedback(
        analysis_id=analysis_id2,
        analyst=analyst,
        system_verdict="benign",
        system_risk_level="low",
        system_risk_score=5.0,
        system_is_scored=True,
        ml_prediction=0,
        ml_confidence=0.95,
        model_name="xgb",
        model_version="1.0",
        model_route=None,
        file_type="pdf",
        assessment="confirmed_correct",
        category="confirmed_correct",
        reason="Correct",
        tags=[],
    )

    fp_feedback = analyst_feedback_store.list_feedback(
        analyst=analyst, assessment="false_positive"
    )
    assert len(fp_feedback) == 1
    assert fp_feedback[0].file_type == "pe"

    pdf_feedback = analyst_feedback_store.list_feedback(
        analyst=analyst, file_type="pdf"
    )
    assert len(pdf_feedback) == 1
    assert pdf_feedback[0].assessment == "confirmed_correct"
