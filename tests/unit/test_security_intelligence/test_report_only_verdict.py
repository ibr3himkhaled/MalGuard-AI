"""Report-only ML predictions must not drive the SI risk assessment.

The extended assessment is advisory: it carries severity, confidence and
coverage, never a competing system verdict. ``enforcement_state`` says what
happened to the model (enforced / advisory / not invoked / unavailable /
withheld) instead of inferring enforcement from a missing result.
"""

from __future__ import annotations

import unittest

from malguard.common.types import MLResult
from malguard.security_intelligence.models import EngineResult, EngineStatus
from malguard.security_intelligence.risk_engine import ExtendedRiskEngine

# One suspicious API contributes exactly 2.5 static points in RiskEngine.
FEATURES = {"suspicious_api_count": 1}
STATIC_ONLY_SCORE = 2.5
STATIC_ONLY_COMBINED = 1.5  # 2.5 * BASELINE_WEIGHT (0.60)


def _ml_result(
    prediction: int,
    *,
    report_only: bool = False,
    shadow_prediction: int | None = None,
) -> MLResult:
    return MLResult(
        prediction=prediction,
        confidence=0.9,
        model_name="candidate_model",
        model_version="v0.1.0",
        report_only=report_only,
        shadow_prediction=shadow_prediction,
    )


class ReportOnlyVerdictTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = ExtendedRiskEngine()

    def test_assessment_has_no_verdict_field(self) -> None:
        assessment = self.engine.assess(FEATURES, None)

        self.assertFalse(hasattr(assessment, "verdict"))
        self.assertNotIn("verdict", self.engine.to_dict(assessment))

    def test_report_only_positive_prediction_is_advisory(self) -> None:
        assessment = self.engine.assess(
            FEATURES,
            _ml_result(1, report_only=True, shadow_prediction=1),
        )

        self.assertEqual(assessment.enforcement_state, "advisory")
        self.assertEqual(assessment.baseline_score, STATIC_ONLY_SCORE)
        self.assertEqual(assessment.combined_score, STATIC_ONLY_COMBINED)
        self.assertFalse(
            any(
                factor.get("evidence") == "model_signal"
                for factor in assessment.baseline_breakdown
            )
        )
        self.assertTrue(assessment.model_advisory)
        self.assertEqual(assessment.model_confidence, 0.9)
        self.assertEqual(assessment.model_name, "candidate_model")
        self.assertTrue(any("report-only" in lim for lim in assessment.limitations))

    def test_report_only_negative_prediction_does_not_fabricate_risk(self) -> None:
        assessment = self.engine.assess(
            FEATURES,
            _ml_result(0, report_only=True, shadow_prediction=1),
        )

        self.assertEqual(assessment.enforcement_state, "advisory")
        self.assertEqual(assessment.baseline_score, STATIC_ONLY_SCORE)
        self.assertEqual(assessment.combined_score, STATIC_ONLY_COMBINED)
        self.assertTrue(assessment.model_advisory)
        self.assertTrue(any("report-only" in lim for lim in assessment.limitations))

    def test_enforcing_positive_prediction_is_reported_as_enforced(self) -> None:
        assessment = self.engine.assess(
            FEATURES,
            _ml_result(1),
        )

        # 2.5 static + 0.9 * 30 model allowance = 29.5; combined = 17.7.
        self.assertEqual(assessment.baseline_score, 29.5)
        self.assertEqual(assessment.combined_score, 17.7)
        self.assertEqual(assessment.enforcement_state, "enforced")
        self.assertFalse(assessment.model_advisory)
        self.assertFalse(any("report-only" in lim for lim in assessment.limitations))
        model_factors = [
            factor
            for factor in assessment.baseline_breakdown
            if factor.get("evidence") == "model_signal"
        ]
        self.assertEqual(len(model_factors), 1)
        self.assertEqual(model_factors[0]["contribution"], 27.0)
        self.assertEqual(model_factors[0]["category"], "machine_learning")

    def test_non_report_only_advisory_prediction_is_not_promoted(self) -> None:
        """The reference analysis: prediction 1, not enforcement-eligible.

        Effective mode is ``report_only`` even though the serving flag was not
        set. That is an advisory prediction, so the assessment must disclose it
        as advisory and must not add a model signal to the static score.
        """
        ml = MLResult(
            prediction=1,
            confidence=0.9788087010383606,
            model_name="win32_candidate",
            model_version="0.3.0",
            enforcement_eligible=False,
            configured_enforcement_mode="full_enforcement",
            effective_enforcement_mode="report_only",
            experimental=True,
        )
        assessment = self.engine.assess(
            {"entropy": 8.0, "suspicious_api_count": 4}, ml
        )

        self.assertEqual(assessment.baseline_score, 30.0)
        self.assertEqual(assessment.enforcement_state, "advisory")
        self.assertTrue(assessment.model_advisory)
        self.assertTrue(any("advisory" in lim for lim in assessment.limitations))
        self.assertIn("/40", assessment.score_basis)

    def test_missing_prediction_is_not_invoked(self) -> None:
        assessment = self.engine.assess(FEATURES, None)

        self.assertEqual(assessment.enforcement_state, "not_invoked")
        self.assertEqual(assessment.baseline_score, STATIC_ONLY_SCORE)
        self.assertEqual(assessment.combined_score, STATIC_ONLY_COMBINED)
        self.assertIsNone(assessment.model_confidence)
        self.assertFalse(assessment.model_advisory)
        self.assertFalse(
            any(
                factor.get("evidence") == "model_signal"
                for factor in assessment.baseline_breakdown
            )
        )

    def test_unsupported_model_route_is_not_invoked(self) -> None:
        assessment = self.engine.assess(
            FEATURES,
            None,
            engine_results={
                "ml_engine": EngineResult(
                    engine="ml_engine",
                    component="inference",
                    status=EngineStatus.UNSUPPORTED_INPUT,
                )
            },
        )

        self.assertEqual(assessment.enforcement_state, "not_invoked")
        self.assertEqual(assessment.baseline_score, STATIC_ONLY_SCORE)
        self.assertEqual(
            assessment.engine_results["ml_engine"]["status"], "unsupported_input"
        )
        self.assertIn(
            "ml_engine: unsupported for this file type", assessment.limitations
        )
        self.assertFalse(
            any(
                factor.get("evidence") == "model_signal"
                for factor in assessment.baseline_breakdown
            )
        )

    def test_withheld_model_is_not_reported_as_enforcement(self) -> None:
        assessment = self.engine.assess(FEATURES, None, model_state="withheld")

        self.assertEqual(assessment.enforcement_state, "withheld")
        self.assertFalse(assessment.model_advisory)

    def test_unavailable_model_is_not_reported_as_enforcement(self) -> None:
        assessment = self.engine.assess(FEATURES, None, model_state="unavailable")

        self.assertEqual(assessment.enforcement_state, "unavailable")
        self.assertFalse(assessment.model_advisory)


if __name__ == "__main__":
    unittest.main()
