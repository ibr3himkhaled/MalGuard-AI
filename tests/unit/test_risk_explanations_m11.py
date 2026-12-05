"""M11 WS-F: risk explanation without policy changes.

Pinned behaviour:

* the risk engine's arithmetic, bands and verdict inputs are untouched —
  the golden scores below were captured from the unchanged engine and must
  stay byte-exact;
* ``explain_struct`` only restates what ``RiskResult`` already contains;
  it performs no arithmetic and invents no factor;
* the derived warnings distinguish nothing-scored / no-model-signal /
  bounded-model-signal states;
* the prose ``explain()`` output is unchanged for representative inputs.

These are software-contract regressions. They do not measure detection
effectiveness: no real files, no labelled data, no accuracy claim.
"""

from __future__ import annotations

from malguard.common.types import MLResult, RiskFinding, RiskResult, Severity
from malguard.risk.engine import risk_engine
from malguard.risk.explainer import risk_explainer


def _ml(prediction: int, confidence: float) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=confidence,
        model_name="universal_rf",
        model_version="1",
        feature_importance={},
        feature_importance_kind="none",
        feature_importance_scope="global",
        feature_schema_id="test",
        schema_id="test",
    )


class TestGoldenEquivalence:
    """Exact scores captured from the untouched engine (M11 baseline)."""

    def test_empty_features_is_inconclusive_baseline(self) -> None:
        result = risk_engine.compute({}, None)
        assert result.score == 0.0
        assert result.level == "inconclusive"
        assert result.breakdown == []

    def test_high_entropy_adds_fifteen_points(self) -> None:
        result = risk_engine.compute({"entropy": 7.5}, None)
        assert result.score == 15.0

    def test_entropy_finding_names_the_section_measurement(self) -> None:
        result = risk_engine.compute(
            {"entropy": 7.5, "section_max_entropy": 7.9}, None
        )
        finding = next(
            f for f in result.breakdown if f.factor_name == "High Entropy"
        )
        assert "7.50" in finding.description
        assert "highest section entropy is 7.90" in finding.description

    def test_suspicious_api_count_adds_twentyfive_points(self) -> None:
        result = risk_engine.compute({"suspicious_api_count": 10}, None)
        assert result.score == 25.0

    def test_iex_flag_adds_twenty_points(self) -> None:
        result = risk_engine.compute({"has_iex": True}, None)
        assert result.score == 20.0

    def test_model_signal_is_bounded_and_scaled_by_confidence(self) -> None:
        result = risk_engine.compute({"entropy": 7.5}, _ml(1, 0.9))
        # 15.0 static + 0.9 * 0.3 * 100 = 27.0 model signal -> 42.0.
        assert result.score == 42.0

    def test_score_is_capped_at_one_hundred(self) -> None:
        features = {
            "entropy": 8.0,
            "suspicious_api_count": 50,
            "has_iex": True,
            "has_encoded_payload": True,
        }
        result = risk_engine.compute(features, _ml(1, 1.0))
        assert result.score == 100.0
        assert result.level == "critical"

    def test_benign_prediction_never_lowers_the_static_score(self) -> None:
        static = risk_engine.compute({"entropy": 7.5}, None)
        with_model = risk_engine.compute({"entropy": 7.5}, _ml(0, 0.99))
        assert with_model.score == static.score


class TestExplainStruct:
    def test_struct_restates_engine_output_without_arithmetic(self) -> None:
        result = risk_engine.compute({"entropy": 7.5}, _ml(1, 0.9))
        explanation = risk_explainer.explain_struct(result)
        assert explanation["score"] == result.score
        assert explanation["level"] == result.level
        assert explanation["factor_count"] == len(result.breakdown)
        model_factors = [
            f for f in explanation["factors"] if f["evidence"] == "model_signal"
        ]
        assert set(model_factors[0]) >= {
            "factor_name",
            "contribution",
            "severity",
            "category",
            "evidence",
            "description",
        }
        assert "bounded_model_signal_included" in explanation["warnings"]
        assert explanation["model_name"] == "universal_rf"

    def test_no_model_prediction_warning(self) -> None:
        result = risk_engine.compute({"entropy": 7.5}, None)
        explanation = risk_explainer.explain_struct(result)
        assert "model_prediction_absent" in explanation["warnings"]
        assert "bounded_model_signal_included" not in explanation["warnings"]

    def test_nothing_scored_warning_for_the_empty_baseline(self) -> None:
        result = risk_engine.compute({}, None)
        explanation = risk_explainer.explain_struct(result)
        assert explanation["score"] == 0.0
        assert "empty_breakdown" in explanation["warnings"]
        assert "nothing_scored" in explanation["warnings"]
        assert explanation["factors"] == []

    def test_factor_listing_is_bounded(self) -> None:
        findings = tuple(
            RiskFinding(
                factor_name=f"f{i}",
                contribution=float(i),
                description="synthetic",
                severity=Severity.LOW,
                category="synthetic",
            )
            for i in range(25)
        )
        synthetic = RiskResult(
            score=25.0, level="low", breakdown=findings,
            score_basis="static indicators surveyed: synthetic test",
        )
        explanation = risk_explainer.explain_struct(synthetic)
        assert explanation["factor_count"] == 25
        assert len(explanation["factors"]) <= 20
        assert explanation["factors_truncated"] is True


class TestProseUnchanged:
    def test_prose_headers_are_stable(self) -> None:
        result = risk_engine.compute({"entropy": 7.5}, None)
        text = risk_explainer.explain(result)
        assert text.startswith("Risk Score: 15.0/100 — LOW")

    def test_prose_covers_each_factor(self) -> None:
        result = risk_engine.compute({"entropy": 7.5}, _ml(1, 0.9))
        text = risk_explainer.explain(result)
        for factor in result.breakdown:
            assert factor.factor_name in text
            assert factor.description in text
