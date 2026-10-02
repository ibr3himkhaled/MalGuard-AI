from __future__ import annotations

from malguard.common.types import RiskResult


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


risk_explainer = RiskExplainer()
