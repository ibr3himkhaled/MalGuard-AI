"""``GET /api/v1/analyze`` -- the machine-readable history contract.

The dashboard renders the same rows, but it is forgiving: a bad parameter falls
back to a default so a stale bookmark still loads. An API client sending
``page=0`` has a bug, and quietly repairing it hides that bug, so this endpoint
answers 400 instead. These tests pin the difference, along with the two claims a
client cannot infer from the server-rendered page: that ``total`` is the count
across all pages rather than the length of this one, and that an unscored row
says so instead of reporting a score of zero.
"""

from __future__ import annotations

import pytest

from malguard.api.analysis_store import AnalysisStore
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.history.query import HistoryQuery

from .test_history_rendering import TestCrossUserIsolationInTheBrowser, _scored, _unscored

LISTING = "/api/v1/analyze"


@pytest.fixture
def store() -> AnalysisStore:
    from malguard.api.analysis_store import analysis_store

    return analysis_store


def _row_ids(payload: dict) -> list[str]:
    return [item["analysis_id"] for item in payload["items"]]


class TestTheListingIsAnApiSurface:
    def test_it_requires_a_session(self, anonymous_client) -> None:
        assert anonymous_client.get(LISTING).status_code == 401

    def test_it_is_reachable_alongside_the_detail_route(self, client, store: AnalysisStore) -> None:
        """A route mounted at a bare prefix is shadowed by a sibling wildcard.

        ``GET /api/v1/analyze?page=2`` and ``GET /api/v1/analyze/2`` differ only
        in whether the path has a second segment. If the wildcard is matched
        first the listing silently becomes the detail route, and a client gets a
        404 that looks like a missing analysis.
        """
        _scored(store, "a-row", file_name="a.exe")
        response = client.get(LISTING, params={"page": 1})
        assert response.status_code == 200
        assert "items" in response.json()

    def test_the_detail_route_still_serves_a_single_record(
        self, client, store: AnalysisStore
    ) -> None:
        _scored(store, "a-row", file_name="a.exe")
        assert client.get(f"{LISTING}/a-row").status_code == 200

    def test_the_policy_table_covers_it(self) -> None:
        """The endpoint is declared in the access-control policy.

        Unlisted paths are refused by the middleware, so an endpoint that
        escapes the policy table is one the security tests would have called
        covered while the request 404s in production.
        """
        from malguard.security.access_control import match_rule

        rule = match_rule("GET", LISTING)
        assert rule is not None
        assert rule.access == "authenticated"

    def test_the_route_inventory_can_see_it(self) -> None:
        """Regression: a prefix-mounted route was invisible to the inventory.

        The inventory skipped routes whose own path was the empty string, on
        the assumption that only ``Mount`` objects lacked one. So the endpoint
        above had no policy rule, and ``test_every_endpoint_is_covered`` still
        passed -- a green security suite over a route that the middleware
        refused. The inventory resolves an empty path to its include prefix now,
        and this test fails if that ever regresses.
        """
        from malguard.security.route_inventory import all_endpoints

        assert ("GET", LISTING) in set(all_endpoints())


class TestValidation:
    """A rejected parameter is a 400, not a silent correction."""

    @pytest.mark.parametrize(
        "params",
        [
            {"page": 0},
            {"page": -1},
            {"page": "not-a-number"},
            {"page_size": 0},
            {"page_size": "not-a-number"},
            {"verdict": "probably-bad"},
            {"file_type": "spreadsheet"},
            {"date_from": "2026-13-01"},
            {"date_from": "yesterday"},
        ],
    )
    def test_a_bad_parameter_is_a_400(self, client, params: dict) -> None:
        response = client.get(LISTING, params=params)
        assert response.status_code == 400, response.text

    def test_a_malformed_number_is_a_400_not_a_422(self, client) -> None:
        """Every rejected parameter is a 400, whatever its type.

        Annotating these as ``int`` in the signature would let FastAPI reject
        ``page=abc`` with a 422 before the handler ran, so a client would face
        two different status codes for one class of mistake.
        """
        assert client.get(LISTING, params={"page": "abc"}).status_code == 400
        assert client.get(LISTING, params={"page_size": "abc"}).status_code == 400

    def test_a_page_past_the_end_is_empty_rather_than_an_error(
        self, client, store: AnalysisStore
    ) -> None:
        _scored(store, "a-row", file_name="a.exe")
        payload = client.get(LISTING, params={"page": 99}).json()
        assert payload["items"] == []
        assert payload["has_next"] is False
        assert payload["first_item_number"] == 0
        # The total is still the true count, not the count of this empty page.
        assert payload["total"] == 1

    def test_the_applied_filters_are_echoed_back(self, client) -> None:
        """A client renders the echo rather than re-sending what it was sent."""
        payload = client.get(LISTING, params={"verdict": "malicious", "page_size": 10}).json()
        assert payload["applied_filters"]["verdict"] == "malicious"
        assert payload["applied_filters"]["page_size"] == "10"

    def test_page_size_is_capped_not_rejected(self, client) -> None:
        """A large page size is clamped; it is not a bug worth a 400."""
        payload = client.get(LISTING, params={"page_size": 100000}).json()
        assert payload["page_size"] <= 200


class TestThePageDescribesItself:
    def test_total_counts_every_page_not_this_one(self, client, store: AnalysisStore) -> None:
        for index in range(12):
            _scored(store, f"row-{index:03d}", file_name=f"file{index:03d}.exe")

        first = client.get(LISTING, params={"page": 1, "page_size": 5}).json()
        second = client.get(LISTING, params={"page": 2, "page_size": 5}).json()

        assert len(first["items"]) == 5
        assert len(second["items"]) == 5
        assert first["total"] == second["total"] == 12
        assert first["page_count"] == 3
        assert first["has_next"] is True and first["has_previous"] is False
        assert second["has_next"] is True and second["has_previous"] is True
        assert (first["first_item_number"], first["last_item_number"]) == (1, 5)
        assert (second["first_item_number"], second["last_item_number"]) == (6, 10)

    def test_pages_do_not_overlap_or_repeat(self, client, store: AnalysisStore) -> None:
        for index in range(12):
            _scored(store, f"row-{index:03d}", file_name=f"file{index:03d}.exe")

        pages = [
            _row_ids(client.get(LISTING, params={"page": n, "page_size": 5}).json())
            for n in (1, 2, 3)
        ]
        flattened = [row for page in pages for row in page]
        assert len(flattened) == len(set(flattened)) == 12

    def test_an_empty_history_is_an_empty_page_not_an_error(self, client) -> None:
        payload = client.get(LISTING).json()
        assert payload == {
            **payload,
            "items": [],
            "total": 0,
            "page": 1,
            "page_count": 1,
            "has_next": False,
            "has_previous": False,
            "first_item_number": 0,
            "last_item_number": 0,
        }

    def test_the_newest_row_comes_first(self, client, store: AnalysisStore) -> None:
        """Ordering is deterministic, so a client can page without duplicates."""
        for index in range(5):
            _scored(store, f"row-{index:03d}", file_name=f"file{index:03d}.exe")

        names = [item["file_name"] for item in client.get(LISTING).json()["items"]]
        assert names == sorted(names, reverse=True)

    def test_rows_carry_a_relative_detail_url(self, client, store: AnalysisStore) -> None:
        """SEC-16: a relative route, never a server-side filesystem path."""
        _scored(store, "a-row", file_name="a.exe")
        item = client.get(LISTING).json()["items"][0]
        assert item["detail_url"] == f"{LISTING}/a-row"
        assert "\\\\" not in item["detail_url"] and ":" not in item["detail_url"]


class TestFiltersNarrow:
    def test_by_verdict(self, client, store: AnalysisStore) -> None:
        _scored(store, "bad", file_name="bad.exe", is_malicious=True)
        _scored(store, "good", file_name="good.exe", is_malicious=False, score=10.0, level="low")

        payload = client.get(LISTING, params={"verdict": "malicious"}).json()
        assert _row_ids(payload) == ["bad"]
        # The facet tallies keep the other verdicts reachable in one request.
        assert payload["verdict_counts"] == {"malicious": 1, "benign": 1}

    def test_by_file_type(self, client, store: AnalysisStore) -> None:
        _scored(store, "exe", file_name="a.exe", file_type="pe")
        _scored(store, "pdf", file_name="b.pdf", file_type="pdf")

        payload = client.get(LISTING, params={"file_type": "pdf"}).json()
        assert _row_ids(payload) == ["pdf"]

    def test_by_search_over_the_file_name(self, client, store: AnalysisStore) -> None:
        _scored(store, "one", file_name="invoice-2026.exe")
        _scored(store, "two", file_name="setup.exe")

        payload = client.get(LISTING, params={"search": "invoice"}).json()
        assert _row_ids(payload) == ["one"]

    def test_a_search_with_no_match_is_empty_not_unfiltered(
        self, client, store: AnalysisStore
    ) -> None:
        """The failure mode a filter bug produces: a no-op filter.

        A search that matches nothing must return nothing. Treating it as
        "no filter" would show the user their whole history under a query that
        implies a subset.
        """
        _scored(store, "one", file_name="invoice.exe")
        payload = client.get(LISTING, params={"search": "nonexistent-token"}).json()
        assert payload["items"] == []
        assert payload["total"] == 0

    def test_a_wildcard_in_a_search_is_a_literal_not_a_match_all(
        self, client, store: AnalysisStore
    ) -> None:
        """LIKE metacharacters are escaped, so ``%`` finds nothing."""
        _scored(store, "one", file_name="invoice.exe")
        assert client.get(LISTING, params={"search": "%"}).json()["total"] == 0

    def test_by_date_range_is_inclusive_at_both_ends(self, client, store: AnalysisStore) -> None:
        _scored(store, "one", file_name="a.exe")
        started = store.get("one").started_at.date().isoformat()
        payload = client.get(LISTING, params={"date_from": started, "date_to": started}).json()
        assert _row_ids(payload) == ["one"]


class TestWhatARowClaims:
    """The honesty contract, in the field a client renders from."""

    def test_an_unscored_row_reports_no_score(self, client, store: AnalysisStore) -> None:
        """A score of 0.0 and a score of ``None`` are different facts.

        The engine's back-compatibility shim stores ``0.0`` for an analysis it
        never scored. A client that renders ``risk_score`` alone tells the user
        the file was measured and came back clean. ``is_scored`` is the
        discriminator, and this is the test that keeps the two from being
        conflated again.
        """
        _unscored(store, "unscored", file_name="unknown.bin")
        item = client.get(LISTING).json()["items"][0]
        assert item["risk_score"] is None
        assert item["is_scored"] is False
        assert item["risk_level"] == "inconclusive"

    def test_a_scored_row_reports_its_measurement(self, client, store: AnalysisStore) -> None:
        _scored(store, "scored", file_name="a.exe", score=82.5, level="high")
        item = client.get(LISTING).json()["items"][0]
        assert item["risk_score"] == 82.5
        assert item["is_scored"] is True
        assert item["risk_level"] == "high"

    def test_a_failed_row_is_not_a_low_score(self, client, store: AnalysisStore) -> None:
        store.create("failed-row", file_name="broken.exe", file_type="pe", sha256="a" * 64)
        store.set_status("failed-row", AnalysisStatus.PROCESSING.value)
        started = store.get("failed-row").started_at
        store.save(
            "failed-row",
            AnalysisResult(
                file_name="broken.exe",
                file_type="pe",
                sha256="a" * 64,
                file_size=16,
                is_malicious=None,
                ml_result=None,
                risk_result=RiskResult(score=0.0, level="inconclusive", breakdown=[]),
                explanation="",
                features={},
                started_at=started,
                status=AnalysisStatus.FAILED.value,
                error="engine crashed",
            ),
        )
        item = client.get(LISTING).json()["items"][0]
        assert item["is_scored"] is False
        assert item["risk_score"] is None
        assert item["status"] == "failed"
        assert item["error"] == "engine crashed"

    def test_a_row_without_an_ml_result_does_not_invent_a_model(
        self, client, store: AnalysisStore
    ) -> None:
        """No model ran, so there is no model to name.

        The engine's back-compatibility shim leaves ``ml_result`` empty for an
        unsupported format. Reporting a model name anyway would send a client
        looking for a verdict that was never produced.
        """
        # Built here rather than via ``_scored``: that helper now attaches the
        # ML prediction its name implies, and this state -- the risk engine ran
        # but no model did -- is exactly the one it must not paper over.
        store.create("no-ml", file_name="a.exe", file_type="pe", sha256="d" * 64)
        store.set_status("no-ml", AnalysisStatus.PROCESSING.value)
        started = store.get("no-ml").started_at
        store.save(
            "no-ml",
            AnalysisResult(
                file_name="a.exe",
                file_type="pe",
                sha256="d" * 64,
                file_size=16,
                is_malicious=None,
                ml_result=None,
                ml_error="No model supports file type 'pe'",
                risk_result=RiskResult(score=82.5, level="high", breakdown=[]),
                explanation="",
                features={},
                started_at=started,
                completed_at=started,
                status=AnalysisStatus.COMPLETED.value,
            ),
        )
        item = client.get(LISTING).json()["items"][0]
        assert item["ml_available"] is False
        assert item["model_name"] is None
        assert item["model_version"] is None

    def test_the_reason_ml_was_unavailable_is_kept(self, client, store: AnalysisStore) -> None:
        """An unsupported format and an inactive model are different events.

        ``ml_available`` alone cannot tell them apart, and neither can an
        absent error. The reason string recorded by the model layer is what
        lets the UI say which happened instead of shrugging, so it has to
        survive the round trip through storage.
        """
        store.create("declined", file_name="a.xyz", file_type="pe", sha256="c" * 64)
        store.set_status("declined", AnalysisStatus.PROCESSING.value)
        started = store.get("declined").started_at
        store.save(
            "declined",
            AnalysisResult(
                file_name="a.xyz",
                file_type="pe",
                sha256="c" * 64,
                file_size=16,
                is_malicious=None,
                ml_result=None,
                ml_error="No model supports file type 'xyz'",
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
        item = client.get(LISTING).json()["items"][0]
        assert item["ml_available"] is False
        assert item["ml_error"] == "No model supports file type 'xyz'"

    def test_a_row_with_an_ml_result_carries_its_provenance(
        self, client, store: AnalysisStore
    ) -> None:
        store.create("with-ml", file_name="a.exe", file_type="pe", sha256="b" * 64)
        store.set_status("with-ml", AnalysisStatus.PROCESSING.value)
        started = store.get("with-ml").started_at
        store.save(
            "with-ml",
            AnalysisResult(
                file_name="a.exe",
                file_type="pe",
                sha256="b" * 64,
                file_size=16,
                is_malicious=True,
                ml_result=MLResult(
                    prediction=1,
                    confidence=0.94,
                    model_name="xgboost",
                    model_version="1.0",
                ),
                risk_result=RiskResult(score=90.0, level="high", breakdown=[]),
                explanation="",
                features={},
                started_at=started,
                completed_at=started,
                status=AnalysisStatus.COMPLETED.value,
            ),
        )
        item = client.get(LISTING).json()["items"][0]
        assert item["ml_available"] is True
        assert item["model_name"] == "xgboost"
        assert item["model_version"] == "1.0"
        assert item["ml_error"] is None

    def test_a_row_is_a_summary_and_carries_no_heavy_payload(
        self, client, store: AnalysisStore
    ) -> None:
        """A page of twenty rows must not hydrate twenty explanations.

        The detail payload is still one request away on ``detail_url``; shipping
        it in the listing is what made the old page slow enough to need
        inventing pagination in the first place.
        """
        _scored(store, "a-row", file_name="a.exe")
        item = client.get(LISTING).json()["items"][0]
        for heavy in ("explanation", "features", "risk_breakdown", "findings"):
            assert heavy not in item


class TestTheApiIsScoped:
    """The listing is owner-scoped like every other read.

    The ``client`` fixture is an **admin**, so it would pass regardless of what
    the query did. The isolation assertions use ``analyst_client``.
    """

    def test_an_analyst_does_not_see_the_admins_row(
        self, analyst_client, store: AnalysisStore
    ) -> None:
        _scored(store, "admins-row", file_name="private.exe")
        _scored(store, "shared-row", file_name="shared.exe")
        TestCrossUserIsolationInTheBrowser._attribute("admins-row", "test-admin")

        names = [item["file_name"] for item in analyst_client.get(LISTING).json()["items"]]
        assert "shared.exe" in names
        assert "private.exe" not in names

    def test_a_hidden_row_is_absent_from_the_total_and_the_facets(
        self, analyst_client, store: AnalysisStore
    ) -> None:
        _scored(store, "admins-row", file_name="private.exe")
        _scored(store, "shared-row", file_name="shared.exe")
        TestCrossUserIsolationInTheBrowser._attribute("admins-row", "test-admin")

        payload = analyst_client.get(LISTING).json()
        assert payload["total"] == 1
        assert payload["verdict_counts"] == {"malicious": 1}

    def test_a_filter_cannot_be_used_to_probe_another_users_history(
        self, analyst_client, store: AnalysisStore
    ) -> None:
        """Filtering to the other user's exact file name yields nothing."""
        _scored(store, "admins-row", file_name="private.exe")
        TestCrossUserIsolationInTheBrowser._attribute("admins-row", "test-admin")

        payload = analyst_client.get(LISTING, params={"search": "private"}).json()
        assert payload == {**payload, "items": [], "total": 0}

    def test_the_admin_sees_every_row(self, client, store: AnalysisStore) -> None:
        """Positive control: the scoping above is not just an empty response."""
        _scored(store, "admins-row", file_name="private.exe")
        _scored(store, "shared-row", file_name="shared.exe")
        TestCrossUserIsolationInTheBrowser._attribute("admins-row", "test-admin")

        payload = client.get(LISTING).json()
        assert payload["total"] == 2

    def test_the_total_never_exceeds_what_the_caller_may_read(
        self, analyst_client, store: AnalysisStore
    ) -> None:
        """A total that counts another user's rows leaks their activity."""
        for index in range(3):
            _scored(store, f"admins-row-{index}", file_name=f"private{index}.exe")
            TestCrossUserIsolationInTheBrowser._attribute(f"admins-row-{index}", "test-admin")

        assert analyst_client.get(LISTING).json()["total"] == 0
        assert client_total() == 3


def test_history_rows_carry_separated_core_and_optional_status(client, store: AnalysisStore) -> None:
    """History listings carry the compact core/optional labels without loading
    the full observability blob; optional unavailability never changes core."""
    analysis_id = "history-core-optional"
    store.create(
        analysis_id,
        file_name="crop.exe",
        file_type="pe",
        sha256="c" * 64,
        file_size=16,
    )
    store.set_status(analysis_id, AnalysisStatus.PROCESSING.value)
    started = store.get(analysis_id).started_at
    store.save(
        analysis_id,
        AnalysisResult(
            file_name="crop.exe",
            file_type="pe",
            sha256="c" * 64,
            file_size=16,
            is_malicious=None,
            ml_result=None,
            risk_result=RiskResult(score=0.0, level="low", breakdown=[]),
            explanation="",
            features={},
            started_at=started,
            completed_at=started,
            status=AnalysisStatus.COMPLETED.value,
            structural_validation={"status": "validated", "complete": True},
            extraction_provenance={"status": "complete"},
            analysis_evidence={
                "security_intelligence": {
                    "extended_risk": {
                        "coverage": {
                            "core_analysis": {
                                "status": "complete",
                                "complete": True,
                                "label": "Analysis Complete",
                            },
                            "optional_enrichment": {
                                "status": "unavailable",
                                "complete": False,
                                "label": "Optional Enrichment Unavailable",
                            },
                        }
                    }
                },
                "large_blob": "must-not-be-loaded-into-history-row",
            },
        ),
    )
    item = client.get(LISTING).json()["items"][0]
    assert item["analysis_complete"] is True
    assert item["core_analysis_status"] == "complete"
    assert item["core_analysis_label"] == "Analysis Complete"
    assert item["optional_enrichment_status"] == "unavailable"
    assert item["optional_enrichment_label"] == "Optional Enrichment Unavailable"
    listed = dict(store.list())[analysis_id]
    assert listed.core_analysis_summary is None
    page = store.history_page(HistoryQuery(include_all=True))
    row = next(result for aid, result in page.items if aid == analysis_id)
    assert row.core_analysis_summary is not None
    assert row.core_analysis_summary["core_analysis_label"] == "Analysis Complete"


def client_total() -> int:
    from malguard.api.analysis_store import analysis_store
    from malguard.history.query import HistoryQuery
    from malguard.security.authorization import is_admin
    from malguard.security.user_store import user_store

    admin = user_store.get_by_username("test-admin")
    principal = type(
        "P",
        (),
        {"user_id": str(admin["id"]), "username": "test-admin", "role": "admin"},
    )()
    assert is_admin(principal)
    return analysis_store.history_page(HistoryQuery(include_all=True)).total
