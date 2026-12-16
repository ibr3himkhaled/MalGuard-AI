from __future__ import annotations

from malguard.common.constants import EVIDENCE_MODEL_SIGNAL
from malguard.common.types import MLResult
from malguard.risk.engine import RiskEngine


class TestRiskEngine:
    def setup_method(self) -> None:
        self.engine = RiskEngine()

    def test_low_risk_no_factors(self) -> None:
        result = self.engine.compute(
            {"file_size": 1000},
            None,
        )
        assert result.score <= 25
        assert result.level == "low"

    def test_high_entropy_increases_risk(self) -> None:
        result = self.engine.compute(
            {"file_size": 1000, "entropy": 7.5},
            None,
        )
        assert result.score > 0
        assert any(f.factor_name == "High Entropy" for f in result.breakdown)

    def test_compressed_pdf_entropy_is_context_not_packing(self) -> None:
        result = self.engine.compute(
            {
                "entropy": 7.9,
                "pdf_standard_filter_count": 19,
                "has_javascript": False,
                "has_launch_action": False,
                "has_open_action": False,
                "has_embedded_files": False,
            },
            None,
        )
        assert not any(f.factor_name == "High Entropy" for f in result.breakdown)
        context = [
            f for f in result.breakdown if f.factor_name == "Compressed PDF Content"
        ]
        assert context
        assert context[0].contribution == 0.0
        assert result.score == 0.0

    def test_pdf_with_active_content_keeps_the_entropy_signal(self) -> None:
        result = self.engine.compute(
            {
                "entropy": 7.9,
                "pdf_standard_filter_count": 19,
                "has_javascript": True,
            },
            None,
        )
        assert any(f.factor_name == "High Entropy" for f in result.breakdown)

    def test_suspicious_apis_increase_risk(self) -> None:
        result = self.engine.compute(
            {"suspicious_api_count": 10},
            None,
        )
        assert result.score > 0
        assert any(f.factor_name == "Suspicious API Imports" for f in result.breakdown)

    def test_ml_malware_increases_risk(self) -> None:
        ml = MLResult(
            prediction=1,
            confidence=0.95,
            model_name="xgboost",
            model_version="1.0",
        )
        result = self.engine.compute({"file_size": 1000}, ml)
        assert result.score > 20
        signal = [f for f in result.breakdown if f.evidence == EVIDENCE_MODEL_SIGNAL]
        assert len(signal) == 1
        assert signal[0].factor_name == "Model prediction (malicious)"

    def test_report_only_ml_malware_does_not_add_a_signal(self) -> None:
        ml = MLResult(
            prediction=1,
            confidence=0.99,
            model_name="xgboost",
            model_version="1.0",
            report_only=True,
            shadow_prediction=1,
        )
        result = self.engine.compute({"file_size": 1000}, ml)
        assert result.score == 0.0
        assert all(f.evidence != EVIDENCE_MODEL_SIGNAL for f in result.breakdown)
        assert "report-only" in result.score_basis

    def test_encoded_payload(self) -> None:
        result = self.engine.compute(
            {"has_encoded_payload": True},
            None,
        )
        assert any(f.factor_name == "Encoded Payload" for f in result.breakdown)
        assert result.score >= 15

    def test_critical_risk_level(self) -> None:
        ml = MLResult(prediction=1, confidence=0.99, model_name="rf", model_version="1")
        result = self.engine.compute(
            {
                "entropy": 7.9,
                "suspicious_api_count": 15,
                "has_encoded_payload": True,
                "network_indicators": 8,
                "obfuscation_score": 0.9,
            },
            ml,
        )
        assert result.level in ("high", "critical")
        assert result.score >= 50

    def test_no_breakdown_for_empty_features(self) -> None:
        result = self.engine.compute({}, None)
        assert result.score == 0
        assert result.level == "inconclusive"
        assert len(result.breakdown) == 0

    def test_dangerous_permissions_does_not_raise(self) -> None:
        result = self.engine.compute({"dangerous_permissions": 3}, None)
        assert result.level != "inconclusive"
        assert result.score > 0
        finding = next(
            f for f in result.breakdown if f.factor_name == "Dangerous Runtime Permissions"
        )
        assert "3 dangerous runtime permission(s)" in finding.description
        assert "not evidence" in finding.description
