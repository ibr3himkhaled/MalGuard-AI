"""Behavioural coverage for the SQL-backed analysis store.

These tests were written against the JSON store M6 shipped and were rewritten in
M7 rather than deleted, because the *behaviour* they pin down is unchanged --
queued records must be retrievable, terminal states must be final, a completed
result must survive a restart. Only the mechanism moved, so only the mechanism
changed here.

Two things changed shape:

* The store is a process-wide singleton bound to whatever database the engine is
  pointed at, instead of an object owning a file. There is no
  ``AnalysisStore(persist_file=...)`` because there is no per-instance store any
  more; the per-test database in ``tests/conftest.py`` provides the isolation
  that a per-test file used to.
* The JSON-specific durability tests are gone and are replaced by their real
  equivalents: a transaction that fails leaves nothing behind (rather than "no
  ``.tmp`` file"), and a result written in one session is readable from a fresh
  one (rather than "re-parsing the file"). The JSON parsing behaviour itself is
  covered in ``tests/integration/test_m7_persistence.py``, which is where the
  legacy format now belongs.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from malguard.api.analysis_store import AnalysisStore, InvalidTransition
from malguard.common.constants import AnalysisStatus
from malguard.common.types import (
    AnalysisResult,
    RiskFinding,
    RiskResult,
    Severity,
)
from malguard.db.models import FileSample
from malguard.db.session import session_scope


@pytest.fixture
def store() -> AnalysisStore:
    from malguard.api.analysis_store import analysis_store

    return analysis_store


def make_completed(name: str = "sample.exe") -> AnalysisResult:
    return AnalysisResult(
        file_name=name,
        file_type="pe",
        sha256="a" * 64,
        file_size=128,
        is_malicious=False,
        ml_result=None,
        risk_result=RiskResult(score=0.0, level="inconclusive", breakdown=[]),
        explanation="",
        features={},
        started_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc),
        status=AnalysisStatus.COMPLETED.value,
    )


class TestQueuedStateIsRetrievable:
    """Regression coverage for GAP C4: the store used to hold None until save()."""

    def test_create_returns_queued_record(self, store: AnalysisStore) -> None:
        record = store.create(
            "id-1", file_name="a.exe", file_type="pe", sha256="f" * 64, file_size=10
        )
        assert record.status == AnalysisStatus.QUEUED.value
        assert record.completed_at is None

    def test_get_returns_pending_record(self, store: AnalysisStore) -> None:
        store.create("id-1", file_name="a.exe", file_type="pe", sha256="f" * 64, file_size=10)
        assert store.get("id-1") is not None
        assert store.get_status("id-1") == "queued"

    def test_get_unknown_id_returns_none(self, store: AnalysisStore) -> None:
        assert store.get("does-not-exist") is None
        assert store.get_status("does-not-exist") is None

    def test_in_flight_records_are_excluded_from_results(self, store: AnalysisStore) -> None:
        store.create("pending", file_name="p.exe", file_type="pe", sha256="1", file_size=1)
        store.create("done", file_name="d.exe", file_type="pe", sha256="2", file_size=2)
        store.save("done", make_completed())
        assert store.count() == 1
        assert store.pending_count() == 1
        assert [aid for aid, _ in store.list()] == ["done"]
        assert len(store.list_results()) == 1
        assert len(store.list_all()) == 2

    def test_saving_a_result_for_an_unknown_job_is_refused(self, store: AnalysisStore) -> None:
        """M7 made the store stricter than the JSON store on purpose.

        The JSON store would happily add a record for an id nothing had ever
        created. That is how an orphan result ends up in history with no upload
        behind it and no job that can explain it. Refusing loudly is the better
        failure, and the API always creates before saving, so nothing legitimate
        depends on the old behaviour.
        """
        with pytest.raises(KeyError, match="no such analysis"):
            store.save("never-created", make_completed())


class TestStatusTransitions:
    def test_queued_processing_completed_roundtrip(self, store: AnalysisStore) -> None:
        store.create("id-1", file_name="a.exe", file_type="pe", sha256="f" * 64, file_size=10)

        store.set_status("id-1", AnalysisStatus.PROCESSING.value)
        assert store.get_status("id-1") == "processing"

        store.save("id-1", make_completed())

        # Read back through a brand new session rather than a reloaded object:
        # M7's guarantee is that the data is committed, not that an in-process
        # cache happens to agree.
        with session_scope():
            assert store.get_status("id-1") == AnalysisStatus.COMPLETED.value
        assert store.get("id-1") is not None
        assert store.get("id-1").completed_at is not None

    def test_terminal_status_sets_completed_at(self, store: AnalysisStore) -> None:
        store.create("id-1")
        assert store.get("id-1").completed_at is None
        store.set_status("id-1", AnalysisStatus.FAILED.value)
        assert store.get("id-1").completed_at is not None
        assert store.get("id-1").status == AnalysisStatus.FAILED.value

    def test_unknown_status_is_rejected(self, store: AnalysisStore) -> None:
        store.create("id-1")
        with pytest.raises(ValueError, match="unknown analysis status"):
            store.set_status("id-1", "not-a-status")

    def test_a_terminal_state_cannot_be_reopened(self, store: AnalysisStore) -> None:
        """M7 lifecycle rule: terminal really means terminal.

        The JSON store had no such rule, because rewriting a field had no
        consistency requirements. A database does, and a job that silently went
        back to ``processing`` would be indistinguishable from one that was
        genuinely re-run.
        """
        store.create("id-1")
        store.set_status("id-1", AnalysisStatus.FAILED.value)
        with pytest.raises(InvalidTransition):
            store.set_status("id-1", AnalysisStatus.PROCESSING.value)
        assert store.get_status("id-1") == AnalysisStatus.FAILED.value


class TestDurability:
    def test_a_completed_result_survives_a_fresh_connection(self, store: AnalysisStore) -> None:
        """The real equivalent of M6's "re-parse the file" durability test.

        Disposes the engine so the next read has to open the database file from
        scratch, which is what a process restart does.
        """
        from malguard.db.session import dispose_database

        store.create("id-1", file_name="a.exe", file_type="pe", sha256="f" * 64, file_size=10)
        store.save("id-1", make_completed())

        dispose_database()

        reloaded = store.get("id-1")
        assert reloaded is not None
        assert reloaded.status == AnalysisStatus.COMPLETED.value
        assert reloaded.completed_at is not None

    def test_a_failed_write_leaves_nothing_behind(self, store: AnalysisStore) -> None:
        """M6 asserted "no ``.tmp`` file survives"; M7 asserts no partial row.

        A result carrying a risk score outside 0-100 is refused by the
        database, so the save raises part-way through -- after the analysis row
        and the detection row have already been written in that transaction. If
        the transaction were not atomic, the job would be left looking completed
        with no risk assessment at all, which is exactly the kind of record M6's
        honesty work was about eliminating.

        The score is used rather than an unknown risk *level* because the store
        deliberately normalises an unrecognised level to ``inconclusive`` rather
        than crashing; refusing to persist a nonsense score is the behaviour
        under test, and the database is what enforces it.
        """
        from sqlalchemy import func, select
        from sqlalchemy.exc import IntegrityError

        from malguard.db.models import DetectionResult, RiskAssessment

        store.create("id-1", file_name="a.exe", file_type="pe", sha256="f" * 64, file_size=10)
        store.set_status("id-1", AnalysisStatus.PROCESSING.value)

        bad = make_completed()
        bad.risk_result = RiskResult(score=500.0, level="high", breakdown=[])

        with pytest.raises(IntegrityError):
            store.save("id-1", bad)

        # Still processing, with no detection and no risk row: nothing from the
        # failed transaction survived.
        assert store.get_status("id-1") == AnalysisStatus.PROCESSING.value
        with session_scope() as db:
            assert db.execute(select(func.count()).select_from(DetectionResult)).scalar_one() == 0
            assert db.execute(select(func.count()).select_from(RiskAssessment)).scalar_one() == 0

    def test_ml_error_round_trips(self, store: AnalysisStore) -> None:
        record = make_completed()
        record.ml_error = "ModelNotFound: active_universal"
        store.create(
            "id-1",
            file_name=record.file_name,
            file_type="pe",
            sha256=record.sha256,
            file_size=record.file_size,
        )
        store.save("id-1", record)
        assert store.get("id-1").ml_error == "ModelNotFound: active_universal"

    def test_ml_inference_state_round_trips(self, store: AnalysisStore) -> None:
        """A refused script keeps its structured reason across a reload."""
        inference = {
            "inference_status": "unsupported_language",
            "detected_language": "batch",
            "language_eligible": False,
        }
        record = make_completed(name="system-optimization.bat")
        record.file_type = "script"
        record.ml_governance = {"inference": dict(inference)}
        store.create(
            "id-1",
            file_name=record.file_name,
            file_type="script",
            sha256=record.sha256,
            file_size=record.file_size,
        )
        store.save("id-1", record)

        reloaded = store.get("id-1")
        assert reloaded is not None
        assert reloaded.ml_governance == {"inference": inference}

    def test_a_refused_inference_keeps_the_static_risk_evidence(
        self, store: AnalysisStore
    ) -> None:
        """ML refusal deletes the detection row but must not touch the risk row.

        The two rows have deliberately different honesty rules: a withheld
        prediction leaves no ``detection_results`` row at all, while static
        indicators were *measured* and so ``risk_assessments`` must still hold
        the scored level, the score, and its findings -- with ``is_scored``
        true. If a refusal ever erased the risk side too, a script analyzer's
        dangerous-cmdlet evidence would vanish exactly when ML was declined,
        and an inconclusive verdict would read as "nothing was found".
        """
        from sqlalchemy import func, select

        from malguard.db.models import DetectionResult, RiskAssessment
        from malguard.db.models.risk_assessment import RiskFinding as RiskFindingRow

        finding = RiskFinding(
            "Dangerous cmdlet",
            6.5,
            "Invoke-Expression found in script body",
            Severity.HIGH,
            "behaviour",
        )
        refused = make_completed()
        refused.file_type = "script"
        refused.risk_result = RiskResult(
            score=6.5, level="high", breakdown=[finding]
        )
        refused.ml_error = "no compatible model for file type 'script'"

        store.create("id-1", file_name="run.ps1", file_type="script", sha256="f" * 64, file_size=10)
        store.set_status("id-1", AnalysisStatus.PROCESSING.value)
        stored = store.save("id-1", refused)

        assert stored.verdict == "inconclusive", "no prediction, no verdict state"
        assert stored.ml_result is None
        assert stored.is_scored is True, "static indicators were measured"

        with session_scope() as db:
            assert (
                db.execute(select(func.count()).select_from(DetectionResult)).scalar_one() == 0
            ), "a withheld inference leaves no detection row"
            risk = db.execute(select(RiskAssessment)).scalars().one()
            assert risk.scored is True
            assert risk.score == 6.5
            assert risk.level == "high"
            findings = db.execute(select(RiskFindingRow)).scalars().all()
            assert [f.factor_name for f in findings] == ["Dangerous cmdlet"]

    def test_a_re_analysis_replaces_findings_instead_of_accumulating(
        self, store: AnalysisStore
    ) -> None:
        """Re-running an analysis rewrites the breakdown; it must not append.

        ``_upsert_risk`` deletes every finding row for the analysis before
        re-inserting (``malguard/api/analysis_store.py``). If that delete were
        ever dropped, each re-analysis would duplicate its findings until
        ``uq_risk_findings_factor`` refused the second, or worse, keep pairs of
        stale and current rows readable by the report.
        """
        from sqlalchemy import func, select

        from malguard.db.models.risk_assessment import RiskFinding as RiskFindingRow

        store.create("id-1", file_name="b.ps1", file_type="script", sha256="f" * 64, file_size=10)
        store.set_status("id-1", AnalysisStatus.PROCESSING.value)

        first = make_completed()
        first.file_type = "script"
        first.risk_result = RiskResult(
            score=20.0,
            level="medium",
            breakdown=[
                RiskFinding(
                    "Invoke-Expression (IEX)", 20.0, "IEX call", Severity.CRITICAL, "behaviour"
                )
            ],
        )
        store.save("id-1", first)

        second = make_completed()
        second.file_type = "script"
        second.risk_result = RiskResult(
            score=3.0,
            level="low",
            breakdown=[
                RiskFinding(
                    "Dangerous Cmdlets", 3.0, "one dangerous cmdlet", Severity.MEDIUM, "behaviour"
                )
            ],
        )
        store.save("id-1", second)

        with session_scope() as db:
            rows = db.execute(select(RiskFindingRow)).scalars().all()
            assert [r.factor_name for r in rows] == ["Dangerous Cmdlets"], (
                "only the current breakdown survives a re-analysis"
            )
            assert (
                db.execute(select(func.count()).select_from(RiskFindingRow)).scalar_one() == 1
            )


class TestPerAnalysisFileName:
    """M7 fidelity fix: same bytes, different filenames.

    ``file_samples`` is one row per SHA-256, so two analyses of the same bytes
    share a sample row and therefore share its name. Without a per-analysis name
    the second upload would be displayed under the first upload's filename. The
    real history contains ten such records, so this is not hypothetical.
    """

    def test_each_analysis_keeps_the_name_it_was_given(self, store: AnalysisStore) -> None:
        shared = "9" * 64
        store.create("first", file_name="benign.ps1", file_type="pe", sha256=shared, file_size=24)
        store.save("first", make_completed("benign.ps1"))
        store.create("second", file_name="test.ps1", file_type="pe", sha256=shared, file_size=24)
        store.save("second", make_completed("test.ps1"))

        assert store.get("first").file_name == "benign.ps1"
        assert store.get("second").file_name == "test.ps1"

    def test_the_sample_row_is_still_shared(self, store: AnalysisStore) -> None:
        from sqlalchemy import func, select

        from malguard.db.models import FileSample

        shared = "8" * 64
        store.create("a", file_name="one.exe", file_type="pe", sha256=shared, file_size=1)
        store.create("b", file_name="two.exe", file_type="pe", sha256=shared, file_size=1)
        with session_scope() as db:
            assert db.execute(select(func.count()).select_from(FileSample)).scalar_one() == 1


class TestOwnership:
    def test_owner_is_recorded_from_the_authenticated_account(
        self, store: AnalysisStore, analyst_client
    ) -> None:
        store.create(
            "owned",
            file_name="a.exe",
            file_type="pe",
            sha256="7" * 64,
            file_size=1,
            owner_username="test-analyst",
        )
        assert store.owner_of("owned") == "test-analyst"

    def test_an_unowned_analysis_records_no_owner(self, store: AnalysisStore) -> None:
        store.create("anon", file_name="a.exe", file_type="pe", sha256="6" * 64, file_size=1)
        assert store.owner_of("anon") is None


class TestQuarantineFlag:
    """SEC-20: the flag is recorded only after a copy was actually retained."""

    @staticmethod
    def _quarantined(sha256: str) -> bool:
        with session_scope() as db:
            return db.execute(
                select(FileSample).where(FileSample.sha256 == sha256)
            ).scalars().one().quarantined

    def test_flaggable_on_save(self, store: AnalysisStore) -> None:
        sha = "q" * 64
        store.create("flagged", file_name="a.exe", file_type="pe", sha256=sha, file_size=1)
        store.save("flagged", make_completed(), quarantined=True)
        assert self._quarantined(sha) is True

    def test_false_by_default(self, store: AnalysisStore) -> None:
        sha = "r" * 64
        store.create("plain", file_name="a.exe", file_type="pe", sha256=sha, file_size=1)
        store.save("plain", make_completed())
        assert self._quarantined(sha) is False

    def test_a_later_analysis_does_not_clear_it(self, store: AnalysisStore) -> None:
        """The same bytes analysed again are still the bytes we retained."""
        sha = "s" * 64
        store.create("first", file_name="a.exe", file_type="pe", sha256=sha, file_size=1)
        store.save("first", make_completed(), quarantined=True)
        store.create("second", file_name="b.exe", file_type="pe", sha256=sha, file_size=1)
        store.save("second", make_completed())
        assert self._quarantined(sha) is True


def test_history_list_omits_the_large_observability_payload(store: AnalysisStore) -> None:
    """History rows are summaries; the detail read still carries the evidence.

    The payload is ~40 KB per analysis. A history page must not load one blob per
    row, but the row's own detail request must still return it.
    """
    store.create("history", file_name="a.exe", file_type="pe", sha256="h" * 64, file_size=1)
    result = make_completed()
    result.authenticode = {"signature_status": "valid", "signer_name": "Example"}
    result.analysis_evidence = {"evidence_version": "1", "analysis_id": "history"}
    store.save("history", result)

    detail = store.get("history")
    assert detail is not None
    assert detail.authenticode == {"signature_status": "valid", "signer_name": "Example"}
    assert detail.analysis_evidence == {"evidence_version": "1", "analysis_id": "history"}

    history = dict(store.list())["history"]
    assert history.authenticode is None
    assert history.analysis_evidence is None
