from __future__ import annotations

from typing import Any

from malguard.common.constants import EVIDENCE_MODEL_SIGNAL
from malguard.common.types import RiskResult

#: Version of the *structured explanation* contract. The arithmetic it
#: describes lives in :class:`malguard.risk.engine.RiskEngine` and is
#: unchanged by this module's existence.
RISK_EXPLANATION_VERSION = "1"

#: Bound on factors listed in the structured explanation.
MAX_EXPLANATION_FACTORS = 20


class RiskExplainer:
    def explain(self, risk_result: RiskResult) -> str:
        lines: list[str] = []
        lines.append(f"Risk Score: {risk_result.score}/100 — {risk_result.level.upper()}")
        lines.append("")

        if not risk_result.breakdown:
            lines.append("No specific risk factors identified.")
            return "\n".join(lines)

        lines.append("Risk Breakdown:")
        for finding in risk_result.breakdown:
            sign = "+" if finding.contribution > 0 else ""
            lines.append(
                f"  {finding.factor_name}: {sign}{finding.contribution:.1f} pts"
                f"  [{finding.severity.upper()}]"
            )
            lines.append(f"    {finding.description}")

        lines.append("")
        top_factors = sorted(
            risk_result.breakdown, key=lambda x: x.contribution, reverse=True
        )[:3]
        lines.append(f"Top contributors: {', '.join(f.factor_name for f in top_factors)}")
        return "\n".join(lines)

    # ------------------------------------------------------------ structured

    def explain_struct(self, risk_result: RiskResult) -> dict[str, Any]:
        """A versioned, serializable explanation of what the engine produced.

        Everything here is *derived from the RiskResult the engine already
        returned*: the same factors, contributions, severities and evidence
        labels, in a stable shape. No arithmetic is re-performed, no factor is
        invented, and the distinction the repository has always drawn holds:

        * ``evidence="static_indicator"`` factors are observed properties of
          the file;
        * ``evidence="model_signal"`` is one bounded probabilistic opinion,
          never observed behaviour;
        * contributions are engine arithmetic scaled by fixed weights, not
          causal attributions and not feature importance;
        * a factor explains the score; it is not proof of malware.
        """
        factors = sorted(
            risk_result.breakdown, key=lambda f: f.contribution, reverse=True
        )
        listed = [
            {
                "factor_name": f.factor_name,
                "contribution": f.contribution,
                "severity": (
                    f.severity.value if hasattr(f.severity, "value") else str(f.severity)
                ),
                "category": f.category,
                "evidence": f.evidence,
                "description": f.description,
            }
            for f in factors[:MAX_EXPLANATION_FACTORS]
        ]

        warnings: list[str] = []
        if not risk_result.breakdown:
            warnings.append("empty_breakdown")
        if risk_result.score_basis.startswith("no file properties"):
            warnings.append("nothing_scored")
        if risk_result.model_name is None:
            warnings.append("model_prediction_absent")
        model_signal = any(
            f.evidence == EVIDENCE_MODEL_SIGNAL for f in risk_result.breakdown
        )
        if model_signal:
            warnings.append("bounded_model_signal_included")

        return {
            "risk_explanation_version": RISK_EXPLANATION_VERSION,
            "score": risk_result.score,
            "level": risk_result.level,
            "score_basis": risk_result.score_basis,
            "factor_count": len(risk_result.breakdown),
            # Deliberately NOT `factor_count` if more than the listing bound:
            # the count is the engine's, the listing is bounded.
            "factors_listed": len(listed),
            "factors_truncated": len(risk_result.breakdown) > len(listed),
            "factors": listed,
            "warnings": sorted(set(warnings)),
            # Presentational honesty markers, derived only:
            # "model_confidence" is a probability of the model's opinion, not
            # a severity; see the engine's documented scoring contract.
            "model_confidence": risk_result.model_confidence,
            "model_name": risk_result.model_name,
            "model_version": risk_result.model_version,
        }


risk_explainer = RiskExplainer()
