"""Server-side history pagination, filtering, search and ownership scoping.

M10 replaces the client-side ``filterTable()`` loop over every row with a
bounded, ownership-scoped database query. These tests pin the three properties
that make that safe to ship:

* **No row is ever lost or repeated across pages.** ``created_at`` is not a
  total order, so a test creates rows that deliberately share a timestamp and
  asserts the union of all pages is exactly the seeded set, with no duplicates.
* **Ownership is decided before counting.** A user's ``total`` must not reveal
  that another user has any analyses at all.
* **A missing score is never a zero.** The store round-trips ``scored``; the
  presentation tests in ``test_result_honesty.py`` pin that it survives to the
  template.
"""

from __future__ import annotations

import pytest

from malguard.api.analysis_store import AnalysisStore
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.history.query import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    HistoryQuery,
    InvalidHistoryQuery,
    build_query,
    coerce_page,
    coerce_page_size,
    escape_like,
)


@pytest.fixture
def store() -> AnalysisStore:
    from malguard.api.analysis_store import analysis_store

    return analysis_store


def _complete(
    store: AnalysisStore,
    analysis_id: str,
    *,
    file_name: str = "sample.exe",
    file_type: str = "pe",
    sha256: str = "a" * 64,
    owner_username: str | None = None,
    verdict: str = "benign",
    risk_score: float = 10.0,
) -> None:
    """Seed one finished analysis with an explicit verdict and score.

    The verdict is expressed by giving the analysis a real model prediction, not
    by writing the ``verdict`` column after the fact.

    It used to do the latter: ``is_malicious`` was set with ``ml_result=None``,
    and the column was then patched to whatever the test wanted. That produces
    rows whose stored verdict says ``malicious`` while the object they were built
    from reports ``inconclusive`` -- two derivations of the verdict rule
    disagreeing, which the suite was asserting as correct. The patch went when
    the store was fixed to derive the column from ``AnalysisResult.verdict``; a
    genuine prediction is what makes a row mean what it says.
    """
    store.create(
        analysis_id,
        file_name=file_name,
        file_type=file_type,
        sha256=sha256,
        file_size=32,
        owner_username=owner_username,
    )
    store.set_status(analysis_id, AnalysisStatus.PROCESSING.value)

    prediction: int | None = {"malicious": 1, "benign": 0}.get(verdict)
    started = store.get(analysis_id).started_at

    if verdict == "failed":
        store.fail(analysis_id, "fixture failure", started_at=started)
        return

    result = AnalysisResult(
        file_name=file_name,
        file_type=file_type,
        sha256=sha256,
        file_size=32,
        # No prediction means no verdict: None, not False. Rendering an unscored
        # analysis as benign is the honesty defect the four-state contract exists
        # to prevent.
        is_malicious=None if prediction is None else prediction == 1,
        ml_result=(
            None
            if prediction is None
            else MLResult(
                prediction=prediction,
                confidence=0.9,
                model_name="xgboost",
                model_version="1.0",
                feature_importance={"entropy": 1.0},
                feature_importance_kind="impurity",
                feature_schema_id="fv1",
                schema_id="fv1.0.0",
            )
        ),
        risk_result=RiskResult(
            score=risk_score,
            level="low",
            breakdown=[],
            score_basis="test fixture",
        ),
        explanation="seeded",
        features={},
        started_at=started,
        completed_at=started,
        status=AnalysisStatus.COMPLETED.value,
    )
    store.save(analysis_id, result)


class TestPageParameterBounds:
    def test_default_page_is_one(self) -> None:
        assert coerce_page(None) == 1

    def test_page_size_defaults_to_the_documented_default(self) -> None:
        assert coerce_page_size(None) == DEFAULT_PAGE_SIZE

    def test_page_size_is_clamped_not_rejected(self) -> None:
        """An optimistic client gets the biggest page we serve, not an error."""
        assert coerce_page_size(100000) == MAX_PAGE_SIZE

    @pytest.mark.parametrize("bad", ["0", "-1", "abc", "1.5", "1; DROP TABLE analyses"])
    def test_invalid_page_is_rejected(self, bad: str) -> None:
        with pytest.raises(InvalidHistoryQuery):
            coerce_page(bad)

    @pytest.mark.parametrize("bad", ["0", "-5", "ten"])
    def test_invalid_page_size_is_rejected(self, bad: str) -> None:
        with pytest.raises(InvalidHistoryQuery):
            coerce_page_size(bad)

    def test_absurd_page_is_rejected_before_it_becomes_an_offset(self) -> None:
        with pytest.raises(InvalidHistoryQuery):
            coerce_page("99999999")


class TestFilterValidation:
    @pytest.mark.parametrize("value", ["malicious", "benign", "inconclusive", "failed"])
    def test_known_verdicts_are_accepted(self, value: str) -> None:
        assert build_query(verdict=value).verdict == value

    def test_unknown_verdict_is_rejected_rather_than_ignored(self) -> None:
        """Silently dropping a bad filter would widen the result set."""
        with pytest.raises(InvalidHistoryQuery):
            build_query(verdict="definitely-malware")

    def test_unknown_file_type_is_rejected_when_the_build_knows_its_formats(self) -> None:
        with pytest.raises(InvalidHistoryQuery):
            build_query(file_type="definitely-not-a-format", known_file_types=frozenset({"pe", "apk"}))

    @pytest.mark.parametrize(
        "bad", ["2026-13-01", "28-09-2026", "yesterday", "2026-09-28T00:00:00Z"]
    )
    def test_malformed_date_is_rejected(self, bad: str) -> None:
        with pytest.raises(InvalidHistoryQuery):
            build_query(date_from=bad)

    def test_date_range_is_accepted(self) -> None:
        query = build_query(date_from="2026-01-01", date_to="2026-09-28")
        assert (query.date_from, query.date_to) == ("2026-01-01", "2026-09-28")

    def test_over_long_search_is_rejected(self) -> None:
        with pytest.raises(InvalidHistoryQuery):
            build_query(search="x" * 500)

    def test_search_wildcards_are_escaped_into_literals(self) -> None:
        """A search for ``100%`` is a literal search, not a match-all."""
        assert escape_like("100%") == "100\\%"
        assert escape_like("a_b") == "a\\_b"
        assert escape_like("back\\slash") == "back\\\\slash"


class TestDeterministicPagination:
    """A page boundary must be a fixed property of the data, not the clock."""

    def _seed_same_instant(self, store: AnalysisStore, count: int) -> list[str]:
        """Create ``count`` finished analyses with an identical ``created_at``.

        This is the real failure mode: a batch uploaded inside one clock tick
        produces rows that ``ORDER BY created_at`` alone cannot order, so
        ``LIMIT``/``OFFSET`` returns different rows depending on the query plan.
        """
        from sqlalchemy import update

        from malguard.db.models import Analysis
        from malguard.db.session import session_scope

        ids = [f"same-{i:03d}" for i in range(count)]
        for index, analysis_id in enumerate(ids):
            _complete(
                store,
                analysis_id,
                file_name=f"file{index:03d}.exe",
                sha256=f"{index:064x}",
            )
        with session_scope() as db:
            db.execute(
                update(Analysis)
                .where(Analysis.external_id.in_(ids))
                .values(created_at=__import__("datetime").datetime(2026, 9, 28, 12, 0, 0))
            )
        return ids

    def test_pages_partition_the_history_with_no_gaps_or_repeats(
        self, store: AnalysisStore
    ) -> None:
        seeded = set(self._seed_same_instant(store, 25))

        seen: list[str] = []
        for page in (1, 2, 3):
            result = store.history_page(HistoryQuery(page=page, page_size=10))
            seen.extend(aid for aid, _ in result.items)

        assert len(seen) == len(set(seen)), "a row appeared on two pages"
        assert set(seen) == seeded, "pages did not cover the whole history"
        assert len(seen) == 25

    def test_total_counts_every_matching_row_not_the_page(self, store: AnalysisStore) -> None:
        self._seed_same_instant(store, 12)
        result = store.history_page(HistoryQuery(page=1, page_size=5))
        assert len(result.items) == 5
        assert result.total == 12
        assert result.page_count == 3

    def test_walking_the_pager_visits_each_row_exactly_once(self, store: AnalysisStore) -> None:
        self._seed_same_instant(store, 7)
        page_size = 3
        visited: list[str] = []
        page = 1
        while True:
            result = store.history_page(HistoryQuery(page=page, page_size=page_size))
            visited.extend(aid for aid, _ in result.items)
            if not result.has_next:
                break
            page += 1
        assert len(visited) == len(set(visited))
        assert set(visited) == {f"same-{i:03d}" for i in range(7)}
        assert page == 3

    def test_page_past_the_end_is_empty_not_an_error(self, store: AnalysisStore) -> None:
        self._seed_same_instant(store, 3)
        result = store.history_page(HistoryQuery(page=99, page_size=10))
        assert result.items == []
        assert result.total == 3
        assert result.has_next is False
        assert result.has_previous is True

    def test_empty_history_reports_zero_and_still_has_a_page(self, store: AnalysisStore) -> None:
        result = store.history_page(HistoryQuery(page=1, page_size=10))
        assert result.items == []
        assert result.total == 0
        assert result.page_count == 1
        assert result.has_previous is False
        assert result.has_next is False
        assert result.first_item_number == 0

    def test_newest_first_by_default(self, store: AnalysisStore) -> None:
        self._seed_same_instant(store, 3)
        page = store.history_page(HistoryQuery(page=1, page_size=3))
        assert [aid for aid, _ in page.items] == ["same-002", "same-001", "same-000"]

    def test_the_tie_breaker_itself_is_deterministic(self, store: AnalysisStore) -> None:
        """Two identical queries over equal timestamps return the same order.

        This is the property the tie-breaker exists for. Without it, a repeated
        page-1 request can return a different row set and a user refreshing the
        page sees the history change under them.
        """
        self._seed_same_instant(store, 20)
        runs = [
            [aid for aid, _ in store.history_page(HistoryQuery(page=1, page_size=20)).items]
            for _ in range(3)
        ]
        assert runs[0] == runs[1] == runs[2]


class TestFiltering:
    def test_verdict_filter_narrows_results_and_the_count(self, store: AnalysisStore) -> None:
        _complete(store, "m1", file_name="bad.exe", verdict="malicious")
        _complete(store, "b1", file_name="ok.exe", verdict="benign")
        _complete(store, "m2", file_name="worse.exe", verdict="malicious")

        result = store.history_page(HistoryQuery(verdict="malicious", page_size=50))
        assert {aid for aid, _ in result.items} == {"m1", "m2"}
        assert result.total == 2

    def test_file_type_filter(self, store: AnalysisStore) -> None:
        _complete(store, "pe1", file_type="pe", file_name="a.exe")
        _complete(store, "apk1", file_type="apk", file_name="b.apk")

        result = store.history_page(HistoryQuery(file_type="apk", page_size=50))
        assert {aid for aid, _ in result.items} == {"apk1"}

    def test_search_matches_file_name_case_insensitively(self, store: AnalysisStore) -> None:
        _complete(store, "hit", file_name="Invoice.PDF")
        _complete(store, "miss", file_name="payload.exe")

        result = store.history_page(HistoryQuery(search="invoice", page_size=50))
        assert {aid for aid, _ in result.items} == {"hit"}

    def test_search_matches_a_sha_prefix(self, store: AnalysisStore) -> None:
        digest = "de" + "ad" * 31
        _complete(store, "hit", file_name="a.exe", sha256=digest)
        _complete(store, "miss", file_name="b.exe", sha256="00" * 32)

        result = store.history_page(HistoryQuery(search="dead", page_size=50))
        assert {aid for aid, _ in result.items} == {"hit"}

    def test_search_term_is_not_matched_against_the_upload_path(self, store: AnalysisStore) -> None:
        """A filesystem path must not be discoverable by typing part of it."""
        _complete(store, "one", file_name="a.exe")
        result = store.history_page(HistoryQuery(search="quarantine", page_size=50))
        assert result.items == []

    def test_wildcard_search_does_not_match_everything(self, store: AnalysisStore) -> None:
        """Without escaping, ``%`` would be a match-all and look like a filter."""
        _complete(store, "one", file_name="a.exe")
        _complete(store, "two", file_name="b.exe")
        result = store.history_page(HistoryQuery(search="%", page_size=50))
        assert result.items == []

    def test_in_flight_analyses_are_absent_from_history(self, store: AnalysisStore) -> None:
        _complete(store, "done", file_name="a.exe")
        store.create("running", file_name="b.exe", file_type="pe", sha256="1" * 64, file_size=1)
        result = store.history_page(HistoryQuery(page_size=50))
        assert {aid for aid, _ in result.items} == {"done"}

    def test_filters_compose(self, store: AnalysisStore) -> None:
        _complete(store, "a", file_name="report.pdf", file_type="pdf", verdict="malicious")
        _complete(store, "b", file_name="report.exe", file_type="pe", verdict="malicious")
        _complete(store, "c", file_name="report.pdf", file_type="pdf", verdict="benign")

        result = store.history_page(
            HistoryQuery(search="report", file_type="pdf", verdict="malicious", page_size=50)
        )
        assert {aid for aid, _ in result.items} == {"a"}

    def test_verdict_facet_counts_ignore_the_active_verdict_filter(
        self, store: AnalysisStore
    ) -> None:
        """The UI must be able to show the other verdicts' totals to switch to."""
        _complete(store, "m", file_name="a.exe", verdict="malicious")
        _complete(store, "b1", file_name="b.exe", verdict="benign")
        _complete(store, "b2", file_name="c.exe", verdict="benign")

        result = store.history_page(HistoryQuery(verdict="malicious", page_size=50))
        assert result.total == 1
        assert result.verdict_counts == {"malicious": 1, "benign": 2}

    def test_date_range_bounds_are_inclusive_of_the_final_day(self, store: AnalysisStore) -> None:
        from datetime import datetime

        from sqlalchemy import update

        from malguard.db.models import Analysis
        from malguard.db.session import session_scope

        _complete(store, "early", file_name="a.exe")
        _complete(store, "late", file_name="b.exe")
        with session_scope() as db:
            db.execute(
                update(Analysis)
                .where(Analysis.external_id == "early")
                .values(created_at=datetime(2026, 9, 27, 23, 59, 59))
            )
            db.execute(
                update(Analysis)
                .where(Analysis.external_id == "late")
                .values(created_at=datetime(2026, 9, 28, 0, 0, 1))
            )

        result = store.history_page(
            HistoryQuery(date_from="2026-09-28", date_to="2026-09-28", page_size=50)
        )
        assert {aid for aid, _ in result.items} == {"late"}


class TestOwnershipScoping:
    """Ownership is keyed on the M5 user id, resolved through ``users.external_id``.

    The seeding creates real M5 accounts, because the interesting failure mode
    here is an identifier mismatch: an analysis attributed to a username, a
    query scoped by a different id, and a listing that quietly returns nothing
    -- or, worse, everything.
    """

    def _user_id(self, username: str) -> str:
        from malguard.security.user_store import user_store

        record = user_store.get_by_username(username)
        if record is None:
            record = user_store.create(username, "pw-for-tests-only", "analyst")
        return str(record["id"])

    def test_a_user_sees_only_their_own_rows(self, store: AnalysisStore) -> None:
        alice = self._user_id("alice")
        _complete(store, "mine", file_name="a.exe", owner_username="alice")
        _complete(store, "theirs", file_name="b.exe", owner_username="bob")

        result = store.history_page(HistoryQuery(owner_user_id=alice, page_size=50))
        assert {aid for aid, _ in result.items} == {"mine"}

    def test_the_count_does_not_leak_another_users_rows(self, store: AnalysisStore) -> None:
        alice = self._user_id("alice")
        _complete(store, "mine", file_name="a.exe", owner_username="alice")
        _complete(store, "b1", file_name="b.exe", owner_username="bob")
        _complete(store, "b2", file_name="c.exe", owner_username="bob")

        result = store.history_page(HistoryQuery(owner_user_id=alice, page_size=50))
        assert result.total == 1
        assert sum(result.verdict_counts.values()) == 1

    def test_unowned_legacy_history_stays_visible(self, store: AnalysisStore) -> None:
        """Pre-ownership records are shared, not hidden from signed-in users."""
        alice = self._user_id("alice")
        _complete(store, "legacy", file_name="old.exe", owner_username=None)
        _complete(store, "mine", file_name="new.exe", owner_username="alice")

        result = store.history_page(HistoryQuery(owner_user_id=alice, page_size=50))
        assert {aid for aid, _ in result.items} == {"legacy", "mine"}

    def test_administrator_sees_every_users_history(self, store: AnalysisStore) -> None:
        _complete(store, "alice-1", file_name="a.exe", owner_username="alice")
        _complete(store, "bob-1", file_name="b.exe", owner_username="bob")

        result = store.history_page(
            HistoryQuery(owner_user_id=self._user_id("root"), include_all=True, page_size=50)
        )
        assert {aid for aid, _ in result.items} == {"alice-1", "bob-1"}

    def test_an_anonymous_reader_sees_only_shared_history(self, store: AnalysisStore) -> None:
        _complete(store, "legacy", file_name="old.exe", owner_username=None)
        _complete(store, "private", file_name="new.exe", owner_username="alice")

        result = store.history_page(HistoryQuery(page_size=50))
        assert {aid for aid, _ in result.items} == {"legacy"}

    def test_history_counts_use_the_same_scope(self, store: AnalysisStore) -> None:
        alice = self._user_id("alice")
        _complete(store, "m", file_name="a.exe", owner_username="alice", verdict="malicious")
        _complete(store, "b", file_name="b.exe", owner_username="bob", verdict="malicious")

        counts = store.history_counts(HistoryQuery(owner_user_id=alice))
        assert counts == {"malicious": 1}

    def test_the_owner_id_travels_for_authorization(self, store: AnalysisStore) -> None:
        """``owner_identity_of`` must return what ``Principal.user_id`` holds.

        If it returned the M7 surrogate key instead, every authorization
        comparison against it would differ and every record would read as
        shared.
        """
        alice = self._user_id("alice")
        _complete(store, "mine", file_name="a.exe", owner_username="alice")
        assert store.owner_identity_of("mine") == alice

    def test_an_unowned_analysis_reports_no_identity(self, store: AnalysisStore) -> None:
        _complete(store, "legacy", file_name="old.exe", owner_username=None)
        assert store.owner_identity_of("legacy") is None

    def test_visible_to_matches_the_history_predicate(self, store: AnalysisStore) -> None:
        """A detail page and its own history row must agree on visibility."""
        alice = self._user_id("alice")
        bob = self._user_id("bob")
        _complete(store, "alice-row", file_name="a.exe", owner_username="alice")
        _complete(store, "bob-row", file_name="b.exe", owner_username="bob")
        _complete(store, "shared", file_name="c.exe", owner_username=None)

        assert store.visible_to("alice-row", alice, include_all=False) is True
        assert store.visible_to("bob-row", alice, include_all=False) is False
        assert store.visible_to("shared", alice, include_all=False) is True
        assert store.visible_to("bob-row", bob, include_all=False) is True
        assert store.visible_to("bob-row", alice, include_all=True) is True
        assert store.visible_to("missing", alice, include_all=True) is False
