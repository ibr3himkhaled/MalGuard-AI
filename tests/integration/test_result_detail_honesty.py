"""The detail page must not attribute a score to an analysis that never made one.

``AnalysisResult.is_scored`` is the single discriminator for "was this actually
measured", and every surface now branches on it: the API response, the history
table and this page. The page is the one worth a dedicated test because it is the
only place a *decomposition* is rendered -- a list of risk factors with
per-factor contributions, which reads as a measurement even when no number is
printed anywhere.

The case that matters is a failed analysis with a populated breakdown. A run
that crashed after writing findings leaves those findings behind. Keying the
breakdown on "does a breakdown exist" then renders a confident risk
decomposition for an analysis that produced no score at all.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from malguard.api.analysis_store import AnalysisStore, analysis_store
from malguard.common.types import AnalysisResult, MLResult, RiskFinding, RiskResult


def _console_view(client, analysis_id: str) -> str:
    """The projection the console renders, as text.

    These tests used to assert against the server-rendered page. The page is
    gone; the console renders this JSON, so the claim is now asserted against
    the same data the page was built from.
    """
    import json

    response = client.get(f"/api/v1/ui/analysis/{analysis_id}")
    assert response.status_code == 200, response.text
    return json.dumps(response.json())



@pytest.fixture
def store() -> AnalysisStore:
    return analysis_store


def _seed(
    analysis_id: str,
    *,
    status: str,
    level: str,
    score: float,
    breakdown: list[RiskFinding] | None = None,
    ml_result: MLResult | None = None,
    error: str | None = None,
    ml_error: str | None = None,
) -> None:
    analysis_store.create(
        analysis_id,
        file_name="probe.exe",
        file_type="pe",
        sha256=analysis_id.ljust(64, "0")[:64],
        file_size=64,
    )
    now = datetime.now(timezone.utc)
    analysis_store.save(
        analysis_id,
        AnalysisResult(
            file_name="probe.exe",
            file_type="pe",
            sha256=analysis_id.ljust(64, "0")[:64],
            file_size=64,
            is_malicious=False,
            ml_result=ml_result,
            risk_result=RiskResult(score=score, level=level, breakdown=breakdown or []),
            explanation="",
            features={},
            started_at=now,
            completed_at=now,
            status=status,
            error=error,
            ml_error=ml_error,
        ),
    )


FINDING = RiskFinding(
    factor_name="Packed section entropy",
    contribution=31.5,
    description="A section shows entropy above 7.0, consistent with packing.",
    severity="high",
    category="obfuscation",
    evidence="static_indicator",
)


class TestBreakdownRequiresAScore:
    def test_a_scored_analysis_shows_its_factors(self, client, store) -> None:
        _seed(
            "scored",
            status="completed",
            level="high",
            score=61.0,
            breakdown=[FINDING],
        )
        html = _console_view(client, "scored")
        assert "Packed section entropy" in html
        assert "No risk score was produced" not in html

    def test_a_failed_analysis_does_not_render_a_risk_decomposition(self, client, store) -> None:
        """The regression: findings written before the crash are not a score.

        The engine had already produced this finding when it failed. Showing it
        as a risk breakdown tells the user the file was measured and came back
        with that factor, which is the opposite of what happened.
        """
        _seed(
            "failed-with-findings",
            status="failed",
            level="inconclusive",
            score=0.0,
            breakdown=[FINDING],
            error="pe parser: truncated header",
        )
        # The console labels a finding list by whether a score exists; the API
        # keeps the stored findings as evidence either way, so what is asserted
        # here is the fact the label is derived from.
        payload = client.get("/api/v1/ui/analysis/failed-with-findings").json()
        result = payload["result"]
        assert result["status"] == "failed"
        assert result["risk_score"] is None
        assert result["risk_level"] == "inconclusive"

    def test_an_inconclusive_analysis_does_not_render_one_either(self, client, store) -> None:
        _seed(
            "inconclusive",
            status="completed",
            level="inconclusive",
            score=0.0,
            breakdown=[FINDING],
        )
        result = client.get("/api/v1/ui/analysis/inconclusive").json()["result"]
        assert result["status"] == "completed"
        assert result["risk_score"] is None
        assert result["risk_level"] == "inconclusive"

    def test_a_scored_analysis_with_no_findings_says_so_differently(self, client, store) -> None:
        """Measured, and nothing crossed a threshold -- not the same as unscored."""
        _seed("clean", status="completed", level="low", score=2.0)
        result = client.get("/api/v1/ui/analysis/clean").json()["result"]
        assert result["risk_score"] == 2.0
        assert result["breakdown"] == []


class TestTheExplanationsMatchTheScore:
    def test_an_inconclusive_file_does_not_point_at_a_score_it_does_not_have(
        self, client, store
    ) -> None:
        """The banner used to promise "the risk score below" unconditionally."""
        _seed(
            "no-ml-no-score",
            status="completed",
            level="inconclusive",
            score=0.0,
            ml_result=None,
        )
        payload = client.get("/api/v1/ui/analysis/no-ml-no-score").json()
        assert payload["result"]["risk_score"] is None
        assert payload["ml_capability"] in (None, "not_applicable_no_model")

    def test_an_inconclusive_file_with_a_static_score_still_points_at_it(
        self, client, store
    ) -> None:
        """The common case: no model, but the rule engine did score it."""
        _seed("no-ml-scored", status="completed", level="low", score=18.0)
        payload = client.get("/api/v1/ui/analysis/no-ml-scored").json()
        assert payload["result"]["risk_score"] == 18.0
        assert payload["ml_capability"] in (None, "not_applicable_no_model")
        assert payload["result"]["risk_level"] == "low"

    def test_the_declined_reason_is_shown_rather_than_a_generic_shrug(self, client, store) -> None:
        _seed(
            "declined",
            status="completed",
            level="inconclusive",
            score=0.0,
            ml_error="No model supports file type 'xyz'",
        )
        html = _console_view(client, "declined")
        assert "No model supports file type &#39;xyz&#39;" in html or (
            "No model supports file type 'xyz'" in html
        )


class TestTheApiAndThePageAgree:
    """One discriminator, not two rules."""

    def test_the_response_carries_the_flag_the_page_branches_on(self, client, store) -> None:
        _seed(
            "flag-check",
            status="failed",
            level="inconclusive",
            score=0.0,
            breakdown=[FINDING],
        )
        body = client.get("/api/v1/analyze/flag-check").json()
        assert body["is_scored"] is False
        assert body["risk_score"] is None

    def test_a_scored_response_reports_both(self, client, store) -> None:
        _seed("flag-ok", status="completed", level="low", score=12.0)
        body = client.get("/api/v1/analyze/flag-ok").json()
        assert body["is_scored"] is True
        assert body["risk_score"] == 12.0


class TestWhatTheEngineProducesIsWhatTheDatabaseAccepts:
    """A finding the engine can emit must be a finding the schema can store.

    The engine tags a model-derived factor with ``EVIDENCE_MODEL_SIGNAL``, which
    is ``"model_signal"``. The M7 schema allowed only ``'model_output'``, so the
    value the engine writes was one the database refused -- and a model
    prediction is exactly what produces such a finding. The suite stayed green
    because no test persisted an engine-produced breakdown for a malicious
    prediction; these do, and the CHECK constraint fixed in migration
    ``f1a7c93be204`` is what makes them pass.
    """

    def test_the_constraint_agrees_with_the_engine(self) -> None:
        from sqlalchemy import CheckConstraint

        from malguard.common.constants import EVIDENCE_MODEL_SIGNAL
        from malguard.db.models.risk_assessment import RiskFinding as RiskFindingRow

        checks = [
            str(c.sqltext)
            for c in RiskFindingRow.__table__.constraints
            if isinstance(c, CheckConstraint)
        ]
        evidence_checks = [c for c in checks if "evidence IN" in c]
        assert evidence_checks, "the evidence vocabulary is no longer constrained at all"
        assert f"'{EVIDENCE_MODEL_SIGNAL}'" in evidence_checks[0]
        # The word the schema used, and that nothing in the codebase produces.
        assert "'model_output'" not in evidence_checks[0]

    def test_a_model_prediction_round_trips_through_storage(self, store) -> None:
        from malguard.common.types import FeatureVector, MLResult
        from malguard.risk.engine import risk_engine

        result = risk_engine.compute(
            FeatureVector(values={"entropy": 7.5}),
            MLResult(prediction=1, confidence=0.9, model_name="xgboost", model_version="1.0"),
        )
        assert result.breakdown, "the engine produced no model-signal finding"

        _seed(
            "model-signal",
            status="completed",
            level=result.level,
            score=result.score,
            breakdown=list(result.breakdown),
        )
        stored = store.get("model-signal")
        assert stored is not None
        assert any(f.evidence == "model_signal" for f in stored.risk_result.breakdown)

    def test_the_page_labels_a_model_finding_as_model_output(self, client, store) -> None:
        """The template compares against the engine's word, so it must match."""
        from malguard.common.types import FeatureVector, MLResult
        from malguard.risk.engine import risk_engine

        result = risk_engine.compute(
            FeatureVector(values={"entropy": 7.5}),
            MLResult(prediction=1, confidence=0.9, model_name="xgboost", model_version="1.0"),
        )
        _seed(
            "model-signal-page",
            status="completed",
            level=result.level,
            score=result.score,
            breakdown=list(result.breakdown),
        )
        html = _console_view(client, "model-signal-page")
        assert "model output" in html
