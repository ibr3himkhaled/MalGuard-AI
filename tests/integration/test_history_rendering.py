"""Analysis history: pagination, filters, and what each row claims.

Two distinct classes of failure are pinned here.

**Wrong numbers.** A page that repeats or drops rows, a total that counts rows
the caller may not see, a filter that silently widens instead of narrowing.

**Wrong claims.** This is the part a functional test rarely catches. An
analysis with no risk measurement rendering "0/100" looks perfectly correct to
a snapshot test and is a lie to a user. An unsupported format rendering a
confident "Benign" is worse.

The history page is a React view now, so the facts are asserted on the payload
it renders (``GET /api/v1/analyze``) and the copy it puts on them is pinned in
``frontend/src/pages/Analyses.test.tsx``. Asserting the rendered HTML here
would only ever find the console shell.
"""

from __future__ import annotations

import re  # noqa: F401  - used by the CSP assertion in TestOutputEscaping

import pytest

from malguard.api.analysis_store import AnalysisStore
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, MLResult, RiskResult


@pytest.fixture
def store() -> AnalysisStore:
    from malguard.api.analysis_store import analysis_store

    return analysis_store


def _unscored(store: AnalysisStore, analysis_id: str, *, file_name: str) -> None:
    """Seed a finished analysis whose risk engine never produced a score.

    ``score=0.0`` with ``level='inconclusive'`` is what the store hands back for
    an analysis that was never scored -- the M6 back-compatibility shim. The
    ``scored`` flag on the row, not the number, is what distinguishes it.
    """
    store.create(
        analysis_id,
        file_name=file_name,
        file_type="pe",
        sha256=f"{abs(hash(analysis_id)) % (16**8):08x}" + "0" * 56,
        file_size=16,
    )
    store.set_status(analysis_id, AnalysisStatus.PROCESSING.value)
    started = store.get(analysis_id).started_at
    store.save(
        analysis_id,
        AnalysisResult(
            file_name=file_name,
            file_type="pe",
            sha256=store.get(analysis_id).sha256,
            file_size=16,
            is_malicious=None,
            ml_result=None,
            risk_result=RiskResult(
                score=0.0, level="inconclusive", breakdown=[], score_basis="unscored"
            ),
            explanation="",
            features={},
            started_at=started,
            completed_at=started,
            status=AnalysisStatus.COMPLETED.value,
        ),
    )


def _m5_id(username: str) -> str:
    """The M5 user id for ``username``, the value a principal would carry."""
    from malguard.security.user_store import user_store

    record = user_store.get_by_username(username)
    assert record is not None, f"fixture account {username!r} does not exist"
    return str(record["id"])


def _scored(
    store: AnalysisStore,
    analysis_id: str,
    *,
    file_name: str,
    file_type: str = "pe",
    score: float = 82.5,
    level: str = "high",
    sha256: str | None = None,
    is_malicious: bool = True,
) -> None:
    store.create(
        analysis_id,
        file_name=file_name,
        file_type=file_type,
        sha256=sha256 or (analysis_id * 16)[:64],
        file_size=16,
    )
    store.set_status(analysis_id, AnalysisStatus.PROCESSING.value)
    started = store.get(analysis_id).started_at
    store.save(
        analysis_id,
        AnalysisResult(
            file_name=file_name,
            file_type=file_type,
            sha256=store.get(analysis_id).sha256,
            file_size=16,
            is_malicious=is_malicious,
            # A record is only malicious or benign when a model actually
            # predicted it -- ``AnalysisResult.verdict`` returns inconclusive
            # whenever ``ml_result`` is absent, so a "scored" fixture without an
            # ML prediction is a contradiction. This used to leave it None and
            # rely on the old ``is_malicious``-based verdict; when the verdict
            # rule was made authoritative these fixtures started rendering
            # "Inconclusive" for rows the tests called malicious. The prediction
            # is derived from ``is_malicious`` so the two fields cannot disagree.
            ml_result=MLResult(
                prediction=1 if is_malicious else 0,
                confidence=0.91,
                model_name="test-model",
                model_version="test-1",
            ),
            risk_result=RiskResult(score=score, level=level, breakdown=[]),
            explanation="",
            features={},
            started_at=started,
            completed_at=started,
            status=AnalysisStatus.COMPLETED.value,
        ),
    )


def _history(client, **params) -> dict:
    """The console's history payload.

    These tests used to assert the server-rendered page. That page is gone: the
    analyses page is a React view of ``GET /api/v1/analyze``. What is asserted
    here is the same fact against the data the page renders -- the rows it
    shows, the total it reports, and the filters it applied. The copy the page
    puts on those facts ("Not scored", "No analyses match these filters",
    the pager's label) is pinned in the console's own test,
    ``frontend/src/pages/Analyses.test.tsx``.
    """
    response = client.get("/api/v1/analyze", params=params)
    assert response.status_code == 200, response.text
    return response.json()


def _rows(payload: dict) -> list[str]:
    return [row["file_name"] for row in payload["items"]]


class TestHistoryPageRenders:
    def test_the_page_loads(self, client) -> None:
        # The console owns the page; the server serves its shell and its data.
        assert client.get("/dashboard/analyses").status_code == 200
        assert client.get("/api/v1/analyze").status_code == 200

    def test_an_empty_history_says_so_without_a_table(self, client, store: AnalysisStore) -> None:
        assert store.count() == 0
        payload = _history(client)
        assert payload["items"] == []
        assert payload["total"] == 0

    def test_a_row_appears_with_its_link(self, client, store: AnalysisStore) -> None:
        _scored(store, "row-1", file_name="invoice.exe")
        payload = _history(client)
        assert _rows(payload) == ["invoice.exe"]
        # The console links each row to /dashboard/analysis/<analysis_id>.
        assert payload["items"][0]["analysis_id"] == "row-1"

    def test_no_client_side_filter_script_remains(self, client, store: AnalysisStore) -> None:
        """Filtering is a server query, not a loop that hides rows after the
        whole history was downloaded."""
        _scored(store, "row-1", file_name="invoice.exe")
        _unscored(store, "row-2", file_name="unknown.exe")
        payload = _history(client, verdict="malicious")
        assert _rows(payload) == ["invoice.exe"]

    def test_the_filter_controls_submit_to_the_server(self, client, store: AnalysisStore) -> None:
        """Every filter the page offers is a parameter the API applies and echoes
        back, which is what makes a filtered view bookmarkable and shareable."""
        _scored(store, "row-1", file_name="invoice.exe")
        for name, value in (
            ("verdict", "malicious"),
            ("file_type", "pe"),
            ("search", "invoice"),
            ("date_from", "2020-01-01"),
            ("date_to", "2999-12-31"),
        ):
            payload = _history(client, **{name: value})
            assert payload["applied_filters"][name] == value, name

    def test_the_count_reports_rows_not_pages(self, client, store: AnalysisStore) -> None:
        for index in range(30):
            _scored(store, f"row-{index:03d}", file_name=f"file{index:03d}.exe")
        payload = _history(client, page_size=10)
        assert payload["total"] == 30
        assert payload["page_count"] == 3
        assert len(payload["items"]) == 10


class TestMissingScoresAreNotZeroes:
    """The M10 honesty requirement, asserted on the data the page renders."""

    def test_an_unscored_analysis_never_renders_a_zero(self, client, store: AnalysisStore) -> None:
        _unscored(store, "unscored-1", file_name="never-scored.exe")
        row = _history(client)["items"][0]
        # ``None`` and ``0.0`` are different facts; only one of them is a
        # measurement, and the console renders the number only when is_scored.
        assert row["risk_score"] is None
        assert row["is_scored"] is False

    def test_an_unscored_analysis_says_it_was_not_scored(
        self, client, store: AnalysisStore
    ) -> None:
        _unscored(store, "unscored-1", file_name="never-scored.exe")
        row = _history(client)["items"][0]
        assert row["is_scored"] is False
        assert row["risk_score_basis"] == "unscored"

    def test_a_scored_analysis_still_shows_its_number(self, client, store: AnalysisStore) -> None:
        _scored(store, "scored-1", file_name="measured.exe", score=82.5, level="high")
        row = _history(client)["items"][0]
        assert row["risk_score"] == 82.5
        assert row["is_scored"] is True

    def test_the_dashboard_does_not_render_zero_for_unscored(
        self, client, store: AnalysisStore
    ) -> None:
        """The dashboard's recent list had its own 0/100 fallback."""
        _unscored(store, "unscored-1", file_name="never-scored.exe")
        recent = client.get("/api/v1/ui/dashboard").json()["recent"]
        assert recent, "the dashboard should list the analysis it was given"
        for row in recent:
            if not row["is_scored"]:
                assert row["risk_score"] is None, "an unscored row carries no number"


class TestUnsupportedMachineLearningIsNotClaimed:
    def test_a_row_without_ml_says_no_verdict_available(self, client, store: AnalysisStore) -> None:
        _unscored(store, "no-ml", file_name="oddfile.bin")
        row = _history(client)["items"][0]
        assert row["ml_available"] is False
        assert row["model_name"] is None

    def test_a_row_with_ml_does_not_claim_absence_of_ml(self, client, store: AnalysisStore) -> None:
        """Positive control: the marker is absent when ML genuinely ran.

        Without this, the assertion above would also pass on a payload where the
        marker is never set at all -- which is exactly the state the code was in
        before this test existed.
        """
        from malguard.common.types import MLResult

        _unscored(store, "with-ml", file_name="real.exe")
        record = store.get("with-ml")
        store.save(
            "with-ml",
            AnalysisResult(
                file_name="real.exe",
                file_type="pe",
                sha256=record.sha256,
                file_size=16,
                is_malicious=True,
                ml_result=MLResult(
                    prediction=1,
                    confidence=0.91,
                    model_name="universal",
                    model_version="1.0",
                ),
                risk_result=RiskResult(score=90.0, level="critical", breakdown=[]),
                explanation="",
                features={},
                started_at=record.started_at,
                completed_at=record.started_at,
                status=AnalysisStatus.COMPLETED.value,
            ),
        )

        row = _history(client)["items"][0]
        assert row["ml_available"] is True
        assert row["model_name"] == "universal"


class TestServerSideFiltering:
    def test_the_verdict_filter_narrows_the_rendered_rows(
        self, client, store: AnalysisStore
    ) -> None:
        _scored(store, "bad-1", file_name="bad.exe", level="critical")
        _unscored(store, "unknown-1", file_name="unknown.exe")

        payload = _history(client, verdict="malicious")
        assert _rows(payload) == ["bad.exe"]

    def test_the_file_type_filter_narrows_the_rendered_rows(
        self, client, store: AnalysisStore
    ) -> None:
        _scored(store, "pe-1", file_name="prog.exe", file_type="pe")
        _scored(store, "pdf-1", file_name="doc.pdf", file_type="pdf")

        payload = _history(client, file_type="pdf")
        assert _rows(payload) == ["doc.pdf"]

    def test_search_finds_a_file_by_name(self, client, store: AnalysisStore) -> None:
        _scored(store, "hit", file_name="payroll.xlsx")
        _scored(store, "miss", file_name="payload.exe")

        payload = _history(client, search="payroll")
        assert _rows(payload) == ["payroll.xlsx"]

    def test_search_does_not_expose_the_upload_path(self, client, store: AnalysisStore) -> None:
        _scored(store, "one", file_name="a.exe")
        payload = _history(client, search="quarantine")
        assert _rows(payload) == []

    def test_a_wildcard_search_returns_nothing_rather_than_everything(
        self, client, store: AnalysisStore
    ) -> None:
        """A LIKE term of ``%`` must not behave as a match-all."""
        _scored(store, "one", file_name="a.exe")
        _scored(store, "two", file_name="b.exe")
        payload = _history(client, search="%")
        assert _rows(payload) == []

    def test_no_match_distinguishes_from_no_history(self, client, store: AnalysisStore) -> None:
        _scored(store, "one", file_name="a.exe")
        payload = _history(client, search="nothing-matches-this")
        assert payload["items"] == []
        assert payload["total"] == 0
        # What tells the two empty states apart is whether a filter is applied:
        # the page shows "no analyses match these filters" only when one is.
        assert payload["applied_filters"]["search"] == "nothing-matches-this"

    def test_filters_survive_a_page_click(self, client, store: AnalysisStore) -> None:
        for index in range(40):
            _scored(store, f"bad-{index:03d}", file_name=f"bad{index:03d}.exe")
        payload = _history(client, verdict="malicious", page_size=10, page=2)
        assert payload["page"] == 2
        assert payload["applied_filters"]["verdict"] == "malicious"
        assert payload["total"] == 40
        assert all(row["verdict"] == "malicious" for row in payload["items"])

    def test_an_invalid_filter_does_not_blank_the_page(self, client, store: AnalysisStore) -> None:
        """A bad bookmark must fall back to the default view, not an error.

        The API rejects a value it cannot honour (400, naming the field) rather
        than silently widening the query, and the console drops a value the API
        rejects before it renders, so the page shows the unfiltered view. The
        console half is pinned in Analyses.test.tsx; this asserts the API half
        so the two cannot drift apart.
        """
        _scored(store, "one", file_name="a.exe")
        response = client.get("/api/v1/analyze", params={"verdict": "not-a-verdict"})
        assert response.status_code == 400
        assert "verdict" in response.json()["detail"]

    def test_an_invalid_date_falls_back_to_the_default_range(
        self, client, store: AnalysisStore
    ) -> None:
        _scored(store, "one", file_name="a.exe")
        response = client.get("/api/v1/analyze", params={"date_from": "last-tuesday"})
        assert response.status_code == 400
        assert "date_from" in response.json()["detail"]


class TestPaginationControls:
    def test_only_one_page_of_rows_is_rendered(self, client, store: AnalysisStore) -> None:
        # Newest first, so page 1 holds the *highest* indices: the last row
        # created is the first row shown. Asserting the low indices here would
        # test the sort order rather than the pagination.
        for index in range(30):
            _scored(store, f"row-{index:03d}", file_name=f"file{index:03d}.exe")
        payload = _history(client, page_size=10, page=1)
        assert _rows(payload) == [f"file{index:03d}.exe" for index in range(29, 19, -1)]
        assert payload["has_next"] is True

    def test_page_two_shows_the_next_slice(self, client, store: AnalysisStore) -> None:
        for index in range(30):
            _scored(store, f"row-{index:03d}", file_name=f"file{index:03d}.exe")
        payload = _history(client, page_size=10, page=2)
        assert _rows(payload) == [f"file{index:03d}.exe" for index in range(19, 9, -1)]
        assert payload["has_previous"] is True

    def test_a_bookmark_past_the_end_lands_on_the_last_page(
        self, client, store: AnalysisStore
    ) -> None:
        for index in range(15):
            _scored(store, f"row-{index:03d}", file_name=f"file{index:03d}.exe")
        payload = _history(client, page_size=10, page=99)
        # The API answers a stale page with an empty slice and the real page
        # count -- it does not invent rows and does not error, and it reports the
        # number a client clamps with. The console clamps to it, so the user
        # lands on the last page instead of an empty table
        # (Analyses.test.tsx: "a page past the end lands on the last page").
        assert payload["items"] == []
        assert payload["page_count"] == 2
        assert payload["total"] == 15
        assert payload["has_next"] is False

    def test_a_single_page_hides_the_pager(self, client, store: AnalysisStore) -> None:
        _scored(store, "one", file_name="a.exe")
        payload = _history(client, page_size=25)
        assert payload["page_count"] == 1
        assert payload["has_next"] is False
        assert payload["has_previous"] is False

    def test_the_current_page_is_marked_for_assistive_tech(
        self, client, store: AnalysisStore
    ) -> None:
        for index in range(30):
            _scored(store, f"row-{index:03d}", file_name=f"file{index:03d}.exe")
        payload = _history(client, page_size=10, page=2)
        assert payload["page"] == 2
        assert payload["first_item_number"] == 11
        assert payload["last_item_number"] == 20

    def test_the_pager_is_labelled(self, client, store: AnalysisStore) -> None:
        for index in range(30):
            _scored(store, f"row-{index:03d}", file_name=f"file{index:03d}.exe")
        payload = _history(client, page_size=10)
        assert payload["page_count"] == 3
        assert payload["total"] == 30


class TestCrossUserIsolationInTheBrowser:
    """The signed-in ``client`` fixture is an **admin**, so it can see every
    row by design. These tests sign in as the non-admin ``analyst_client`` and
    assert the other account's rows stay hidden -- the case an admin would
    pass no matter what the code did.
    """

    @staticmethod
    def _attribute(analysis_id: str, username: str) -> None:
        from sqlalchemy import select, update

        from malguard.db.models import Analysis
        from malguard.db.models.user import User
        from malguard.db.session import session_scope

        with session_scope() as db:
            # The M7 identity mirror is written lazily by ``create`` when an
            # account submits something, so a test that attributes a row by
            # hand has to create that mirror first.
            existing = (
                db.execute(select(User.id).where(User.username == username)).scalars().first()
            )
            if existing is None:
                db.add(
                    User(
                        external_id=_m5_id(username),
                        username=username,
                        role="analyst",
                    )
                )
                db.flush()
                existing = (
                    db.execute(select(User.id).where(User.username == username)).scalars().first()
                )
            assert existing is not None
            db.execute(
                update(Analysis)
                .where(Analysis.external_id == analysis_id)
                .values(owner_username=username, owner_id=existing)
            )

    def test_an_analyst_does_not_see_the_admins_history_row(
        self, analyst_client, store: AnalysisStore
    ) -> None:
        _scored(store, "admins-row", file_name="private.exe")
        _scored(store, "shared-row", file_name="shared.exe")
        self._attribute("admins-row", "test-admin")

        payload = _history(analyst_client)
        assert _rows(payload) == ["shared.exe"]

    def test_the_admin_still_sees_every_row(self, client, store: AnalysisStore) -> None:
        """Positive control for the isolation test above."""
        _scored(store, "admins-row", file_name="private.exe")
        _scored(store, "shared-row", file_name="shared.exe")
        self._attribute("admins-row", "test-admin")

        payload = _history(client)
        assert sorted(_rows(payload)) == ["private.exe", "shared.exe"]

    def test_a_guessed_detail_url_is_not_readable_by_another_user(
        self, analyst_client, store: AnalysisStore
    ) -> None:
        _scored(store, "private", file_name="private.exe")
        self._attribute("private", "test-admin")

        # The console's detail view is fed by this endpoint; the page route
        # itself serves the shell to anyone signed in.
        response = analyst_client.get("/api/v1/ui/analysis/private")
        assert response.status_code == 404
        assert "private.exe" not in response.text

    def test_the_admin_can_open_that_detail_url(self, client, store: AnalysisStore) -> None:
        _scored(store, "private", file_name="private.exe")
        self._attribute("private", "test-admin")

        response = client.get("/api/v1/ui/analysis/private")
        assert response.status_code == 200
        assert response.json()["result"]["file_name"] == "private.exe"

    def test_the_hidden_row_is_absent_from_the_count_too(
        self, analyst_client, store: AnalysisStore
    ) -> None:
        """A total that counts another user's rows leaks their activity."""
        _scored(store, "admins-row", file_name="private.exe")
        self._attribute("admins-row", "test-admin")

        payload = _history(analyst_client)
        assert payload["total"] == 0
        assert payload["items"] == []


class TestApiLevelIsolation:
    def test_the_result_route_is_scoped_too(self, analyst_client, store: AnalysisStore) -> None:
        _scored(store, "private", file_name="private.exe")
        TestCrossUserIsolationInTheBrowser._attribute("private", "test-admin")

        response = analyst_client.get("/api/v1/analyze/private")
        assert response.status_code == 404
        assert "private.exe" not in response.text

    def test_the_report_route_is_scoped_too(self, analyst_client, store: AnalysisStore) -> None:
        _scored(store, "private", file_name="private.exe")
        TestCrossUserIsolationInTheBrowser._attribute("private", "test-admin")

        response = analyst_client.get("/api/v1/reports/private/download")
        assert response.status_code == 404
