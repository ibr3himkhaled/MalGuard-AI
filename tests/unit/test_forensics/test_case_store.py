"""Focused tests for the database-backed investigation case store.

Covers: case creation/retrieval, ownership and access control, linking and
unlinking analyses, notes, timeline events, and that linked analyses are never
deleted by case operations.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import select

from malguard.api.analysis_store import analysis_store
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, RiskResult
from malguard.db.models.case import InvestigationCase
from malguard.db.session import session_scope
from malguard.forensics.case_store import CASE_STATUSES, case_store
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


def _make_analysis(analysis_id: str, owner_username: str | None = None) -> str:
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


def test_case_statuses_are_constrained() -> None:
    assert CASE_STATUSES == ("open", "in_progress", "closed")


def test_case_create_and_retrieve() -> None:
    owner = _principal("test-analyst")
    case = case_store.create_case(
        title="Phishing campaign",
        description="Reviewing suspicious samples",
        status="open",
        owner=owner,
    )
    assert case.title == "Phishing campaign"
    assert case.status == "open"
    assert case.case_id
    assert case.created_at
    assert case.updated_at

    fetched = case_store.get_case(case.case_id, owner=owner)
    assert fetched is not None
    assert fetched.case_id == case.case_id
    assert fetched.title == "Phishing campaign"


def test_case_create_defaults_to_open() -> None:
    owner = _principal("test-analyst")
    case = case_store.create_case(title="Minimal", owner=owner)
    assert case.status == "open"


def test_case_update_title_description_status() -> None:
    owner = _principal("test-analyst")
    case = case_store.create_case(title="Before", owner=owner)
    updated = case_store.update_case(
        case.case_id,
        owner=owner,
        title="After",
        description="now described",
        status="in_progress",
    )
    assert updated is not None
    assert updated.title == "After"
    assert updated.description == "now described"
    assert updated.status == "in_progress"


def test_case_closed_at_set_on_close() -> None:
    owner = _principal("test-analyst")
    case = case_store.create_case(title="To close", owner=owner)
    case_store.update_case(case.case_id, owner=owner, status="closed")
    with session_scope() as db:
        row = (
            db.execute(
                select(InvestigationCase).where(
                    InvestigationCase.case_number == case.case_id
                )
            )
            .scalars()
            .first()
        )
        assert row.closed_at is not None
    # Reopening clears closed_at.
    case_store.update_case(case.case_id, owner=owner, status="open")
    with session_scope() as db:
        row = (
            db.execute(
                select(InvestigationCase).where(
                    InvestigationCase.case_number == case.case_id
                )
            )
            .scalars()
            .first()
        )
        assert row.closed_at is None


def test_case_ownership_cross_user_access_denied() -> None:
    owner = _principal("alice", "analyst")
    other = _principal("bob", "analyst")
    case = case_store.create_case(title="Alice's case", owner=owner)

    # Bob cannot see Alice's case.
    assert case_store.get_case(case.case_id, owner=other) is None
    assert case not in case_store.list_cases(owner=other)

    # Bob cannot update or link to Alice's case.
    assert case_store.update_case(case.case_id, owner=other, title="hijacked") is None
    assert case_store.link_analysis(case.case_id, "any-analysis", owner=other) is False
    assert case_store.delete_case(case.case_id, owner=other) is False

    # Alice still can.
    assert case_store.get_case(case.case_id, owner=owner) is not None


def test_admin_sees_all_cases() -> None:
    admin = _principal("admin", "admin")
    alice = _principal("alice", "analyst")
    case_store.create_case(title="Alice's", owner=alice)
    case_store.create_case(title="Bob's", owner=_principal("bob", "analyst"))

    all_cases = case_store.list_cases(owner=admin, include_all=True)
    titles = {c.title for c in all_cases}
    assert "Alice's" in titles
    assert "Bob's" in titles


def test_link_and_unlink_analysis_without_deleting_it() -> None:
    owner = _principal("test-analyst")
    case = case_store.create_case(title="case", owner=owner)
    analysis_id = _make_analysis(f"an-{uuid.uuid4().hex}", owner_username="test-analyst")

    assert case_store.link_analysis(case.case_id, analysis_id, owner=owner) is True
    fetched = case_store.get_case(case.case_id, owner=owner)
    assert analysis_id in fetched.related_analysis_ids

    # Duplicate link is a no-op success.
    assert case_store.link_analysis(case.case_id, analysis_id, owner=owner) is True

    # Unlinking removes the association but not the analysis.
    assert case_store.unlink_analysis(case.case_id, analysis_id, owner=owner) is True
    fetched = case_store.get_case(case.case_id, owner=owner)
    assert analysis_id not in fetched.related_analysis_ids

    # The analysis itself still exists.
    assert analysis_store.get(analysis_id) is not None


def test_linking_unknown_analysis_fails() -> None:
    owner = _principal("test-analyst")
    case = case_store.create_case(title="case", owner=owner)
    assert case_store.link_analysis(case.case_id, "does-not-exist", owner=owner) is False


def test_add_note() -> None:
    owner = _principal("test-analyst")
    case = case_store.create_case(title="case", owner=owner)
    note = case_store.add_note(case.case_id, "Look at the YARA hits", owner=owner)
    assert note is not None
    assert note.content == "Look at the YARA hits"
    assert note.created_by == "test-analyst"

    fetched = case_store.get_case(case.case_id, owner=owner)
    assert any("YARA hits" in n for n in fetched.analyst_notes)

    # Empty note is rejected.
    assert case_store.add_note(case.case_id, "   ", owner=owner) is None


def test_timeline_records_case_actions() -> None:
    owner = _principal("test-analyst")
    case = case_store.create_case(title="timeline", owner=owner)
    analysis_id = _make_analysis(f"tl-{uuid.uuid4().hex}", owner_username="test-analyst")
    case_store.link_analysis(case.case_id, analysis_id, owner=owner)
    case_store.add_note(case.case_id, "a note", owner=owner)
    case_store.update_case(case.case_id, owner=owner, status="in_progress")
    case_store.record_event(
        case.case_id,
        "evidence_exported",
        "Evidence package generated",
        owner=owner,
        reference_id="MalGuard_Case_Export.zip",
    )

    events = case_store.timeline(case.case_id, owner=owner)
    types = [e["event_type"] for e in events]
    assert "case_created" in types
    assert "analysis_linked" in types
    assert "analyst_note" in types
    assert "case_updated" in types
    assert "evidence_exported" in types
    # Chronological.
    ts = [e["timestamp"] for e in events]
    assert ts == sorted(ts)


def test_delete_case_removes_links_not_analyses() -> None:
    owner = _principal("test-analyst")
    case = case_store.create_case(title="del", owner=owner)
    analysis_id = _make_analysis(f"dv-{uuid.uuid4().hex}", owner_username="test-analyst")
    case_store.link_analysis(case.case_id, analysis_id, owner=owner)

    assert case_store.delete_case(case.case_id, owner=owner) is True
    assert case_store.get_case(case.case_id, owner=owner) is None
    # The analysis survives.
    assert analysis_store.get(analysis_id) is not None


def test_list_cases_bounded_and_paginated() -> None:
    owner = _principal("test-analyst")
    for i in range(5):
        case_store.create_case(title=f"case {i}", owner=owner)
    page = case_store.list_cases(owner=owner, limit=2, offset=0)
    assert len(page) == 2
    page2 = case_store.list_cases(owner=owner, limit=2, offset=2)
    assert len(page2) == 2


def test_invalid_status_rejected() -> None:
    owner = _principal("test-analyst")
    try:
        case_store.create_case(title="bad", status="archived", owner=owner)
    except ValueError:
        pass
    else:
        raise AssertionError("invalid status should be rejected")
