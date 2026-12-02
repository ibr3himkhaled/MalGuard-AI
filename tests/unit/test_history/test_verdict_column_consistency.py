"""The stored verdict column and the rendered verdict must be the same fact.

Found at 10,000 rows by ``scripts/benchmark_history.py``, whose correctness pass
asks a stronger question than its timings do: *do the rows a filter returns
actually satisfy that filter?* It did not.

``AnalysisResult.verdict`` derives the verdict from ``ml_result``: a record is
malicious or benign only when a compatible model produced a prediction.
``analysis_store._verdict_for`` derived the **column** from ``is_malicious``
alone. So a completed analysis whose static engine said "malicious" but whose
inference was withheld was written to the column as ``malicious`` while the
object it was written from reported ``inconclusive``.

The user-visible consequence: the history filter ran against the column and the
badge was rendered from the property, so filtering by ``verdict=malicious``
returned rows that displayed **Inconclusive**.

These tests pin the single remaining derivation. The rule belongs to
``AnalysisResult.verdict``; the store delegates to it, and nothing else may
re-derive it.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from malguard.api.analysis_store import AnalysisStore
from malguard.common.constants import AnalysisStatus
from malguard.common.types import AnalysisResult, MLResult, RiskResult
from malguard.db.models import Analysis
from malguard.db.session import session_scope

PREDICTION_ML = {
    "prediction": 1,
    "confidence": 0.9,
    "model_name": "xgboost",
    "model_version": "1.0",
    "feature_importance": {"entropy": 1.0},
    "feature_importance_kind": "impurity",
    "feature_schema_id": "fv1",
    "schema_id": "fv1.0.0",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _result(
    *,
    is_malicious: bool | None,
    with_prediction: bool,
    status: str = AnalysisStatus.COMPLETED.value,
) -> AnalysisResult:
    now = _now()
    return AnalysisResult(
        file_name="sample.exe",
        file_type="pe",
        sha256="b" * 64,
        file_size=64,
        is_malicious=is_malicious,
        ml_result=(
            MLResult(**{**PREDICTION_ML, "prediction": int(is_malicious or 0)})
            if with_prediction
            else None
        ),
        risk_result=RiskResult(
            score=(
                0.0
                if is_malicious is None
                else (70.0 if is_malicious else 10.0)
            ),
            level=(
                "inconclusive"
                if is_malicious is None
                else ("high" if is_malicious else "low")
            ),
            breakdown=[],
            score_basis="no score was produced" if is_malicious is None else "static",
        ),
        explanation="fixture",
        features={},
        started_at=now,
        completed_at=now,
        status=status,
    )


@pytest.fixture()
def store() -> AnalysisStore:
    from malguard.api.analysis_store import analysis_store

    return analysis_store


def _seed(store: AnalysisStore, aid: str, result: AnalysisResult) -> None:
    store.create(
        aid,
        file_name="sample.exe",
        file_type="pe",
        sha256="b" * 64,
        file_size=64,
        owner_username=None,
    )
    store.save(aid, result)


class TestColumnMatchesTheRenderedVerdict:
    """The defect itself: two derivations of one fact that disagreed."""

    def test_static_malicious_without_a_prediction_is_inconclusive(self, store) -> None:
        """The exact shape that was mis-stored as ``malicious``.

        ``is_malicious`` is True because the static engine concluded the file was
        bad, but ``ml_result`` is None because inference was withheld. There is
        no model verdict, so under the four-state contract this is
        ``inconclusive`` -- never ``malicious``, and never ``benign``.
        """
        _seed(store, "static-mal", _result(is_malicious=True, with_prediction=False))

        got = store.get("static-mal")
        assert got.verdict == "inconclusive", "the rendered verdict is authoritative"

        with session_scope() as db:
            column = db.execute(
                select(Analysis.verdict).where(Analysis.external_id == "static-mal")
            ).scalar_one()
        assert column == "inconclusive", (
            f"the stored column says {column!r} while the object it came from says "
            "'inconclusive'; a verdict filter would return this row under a label "
            "the UI contradicts"
        )

    def test_static_benign_without_a_prediction_is_inconclusive(self, store) -> None:
        _seed(store, "static-benign", _result(is_malicious=False, with_prediction=False))

        got = store.get("static-benign")
        with session_scope() as db:
            column = db.execute(
                select(Analysis.verdict).where(Analysis.external_id == "static-benign")
            ).scalar_one()
        assert column == got.verdict == "inconclusive"

    def test_a_real_prediction_still_round_trips(self, store) -> None:
        """The fix must not break the ordinary cases."""
        _seed(store, "real-mal", _result(is_malicious=True, with_prediction=True))
        _seed(store, "real-benign", _result(is_malicious=False, with_prediction=True))

        for aid, expected in (("real-mal", "malicious"), ("real-benign", "benign")):
            got = store.get(aid)
            with session_scope() as db:
                column = db.execute(
                    select(Analysis.verdict).where(Analysis.external_id == aid)
                ).scalar_one()
            assert got.verdict == expected
            assert column == expected, f"{aid}: column {column!r} != {expected!r}"

    def test_failed_is_failed_in_both(self, store) -> None:
        _seed(
            store,
            "boom",
            _result(
                is_malicious=None,
                with_prediction=False,
                status=AnalysisStatus.FAILED.value,
            ),
        )
        got = store.get("boom")
        with session_scope() as db:
            column = db.execute(
                select(Analysis.verdict).where(Analysis.external_id == "boom")
            ).scalar_one()
        assert got.verdict == "failed"
        assert column == "failed"


class TestFilterAgreesWithTheBadge:
    """What the user sees: a filtered list must be labelled with the filter."""

    def test_filtered_rows_render_the_verdict_they_were_filtered_by(self, store) -> None:
        from malguard.history.query import HistoryQuery

        _seed(store, "f-mal", _result(is_malicious=True, with_prediction=True))
        _seed(store, "f-benign", _result(is_malicious=False, with_prediction=True))
        # The row that used to be wrongly labelled: column said malicious,
        # badge said inconclusive.
        _seed(store, "f-static", _result(is_malicious=True, with_prediction=False))

        for verdict in ("malicious", "benign", "inconclusive"):
            page = store.history_page(HistoryQuery(include_all=True, verdict=verdict))
            for _, result in page.items:
                assert result.verdict == verdict, (
                    f"filter verdict={verdict} returned {result.file_name!r} which "
                    f"renders as {result.verdict!r}"
                )

    def test_the_static_row_is_not_reachable_by_the_malicious_filter(self, store) -> None:
        from malguard.history.query import HistoryQuery

        _seed(store, "s-only", _result(is_malicious=True, with_prediction=False))
        page = store.history_page(HistoryQuery(include_all=True, verdict="malicious"))
        assert page.total == 0
        assert page.verdict_counts.get("inconclusive") == 1


class TestNoSecondDerivation:
    """Guard against the rule being re-implemented somewhere else."""

    def test_the_store_delegates_to_the_type(self) -> None:
        """``_verdict_for`` must not re-derive the rule from persisted fields."""
        from malguard.api import analysis_store as mod

        assert mod._verdict_for is not None
        probe = _result(is_malicious=True, with_prediction=False)
        # A delegated implementation returns the property, whatever the fields say.
        assert mod._verdict_for(probe) == probe.verdict == "inconclusive"
        # A re-derivation from is_malicious would return 'malicious'.
        assert mod._verdict_for(probe) != "malicious", (
            "the store has re-derived the verdict from is_malicious; the rule "
            "belongs to AnalysisResult.verdict"
        )

    def test_legacy_migration_agrees_with_the_type(self) -> None:
        """The importer has its own copy; it must not disagree.

        It already required a prediction, so it is correct -- but it is a second
        copy, and this pins the two against each other.
        """
        from malguard.db.legacy_migration import _verdict_for as legacy_verdict

        for status, is_malicious, has_ml in (
            (AnalysisStatus.COMPLETED.value, True, True),
            (AnalysisStatus.COMPLETED.value, False, True),
            (AnalysisStatus.COMPLETED.value, True, False),
            (AnalysisStatus.COMPLETED.value, None, False),
            (AnalysisStatus.FAILED.value, None, False),
            (AnalysisStatus.QUEUED.value, None, False),
        ):
            result = _result(
                is_malicious=is_malicious,
                with_prediction=has_ml and is_malicious is not None,
                status=status,
            )
            if not has_ml and is_malicious is not None:
                # The importer reads is_malicious and has_ml separately; the type
                # reads them off one object. Build the equivalent explicitly.
                from malguard.common.types import Verdict

                expected = (
                    Verdict.FAILED.value
                    if status == AnalysisStatus.FAILED.value
                    else Verdict.INCONCLUSIVE.value
                )
            else:
                expected = result.verdict
            assert legacy_verdict(status, is_malicious, has_ml) == expected, (
                f"importer and type disagree for status={status!r}, "
                f"is_malicious={is_malicious!r}, has_ml={has_ml!r}"
            )


class TestARegressionTestMustNotAssertTheBug:
    """The old fixture patched the column; this is why the bug survived.

    A test that writes a verdict straight to the database cannot see that the
    application would render the row differently. The new fixture expresses the
    verdict as a real prediction instead.
    """

    def test_the_helper_does_not_patch_the_column(self) -> None:
        import inspect

        from tests.unit.test_history import test_history_pagination as mod

        source = inspect.getsource(mod._complete)
        assert "update(Analysis)" not in source, (
            "_complete writes the verdict column directly, which can only assert "
            "the filter works; it cannot assert the row means what it says"
        )
        assert "MLResult" in source or "ml_result=" in source, (
            "_complete must express a malicious/benign verdict as a real model "
            "prediction rather than as a column value"
        )
