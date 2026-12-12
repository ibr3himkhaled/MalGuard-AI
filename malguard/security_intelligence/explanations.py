"""Explainable security intelligence explanations.

Two complementary explanation layers:

* **Layer A — Model explainability:** why a specific ML model produced its
  prediction (feature attributions, contributions, direction).
* **Layer B — Security evidence explainability:** how all security engines
  and external intelligence contributed to the final risk assessment.

Both views are generated from the same evidence records.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from malguard.security_intelligence.models import Evidence


#: Display labels for the engine inventory. Keys are the inventory slugs.
_ENGINE_LABELS = {
    "attck": "ATT&CK",
    "capa": "CAPA",
    "misp": "MISP",
    "ioc": "IOC",
    "yara": "YARA",
    "deobfuscator": "Deobfuscation",
}


def _engine_label(name: str) -> str:
    return _ENGINE_LABELS.get(str(name).strip().lower(), str(name))


def _engine_labels(names) -> str:
    return ", ".join(_engine_label(name) for name in sorted(names))


@dataclass
class FeatureAttribution:
    """One feature's contribution to a model prediction."""

    feature_name: str
    feature_value: Any
    contribution: float  # signed: positive increases malware score, negative decreases
    direction: str  # "positive" / "negative" / "neutral"
    rank: int
    explanation: str | None = None  # human-readable, never fabricated


@dataclass
class ModelExplanation:
    """Layer A: why the ML model made its prediction."""

    model_name: str
    model_version: str
    schema_id: str | None = None
    prediction: int | None = None
    raw_score: float | None = None
    threshold: float | None = None
    baseline_prediction: float | None = None
    method: str | None = None  # "shap_tree", "linear_coefficient", "permutation", "unavailable"
    available: bool = False
    reason: str | None = None  # why unavailable, if applicable
    top_positive: list[FeatureAttribution] = field(default_factory=list)
    top_negative: list[FeatureAttribution] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_name": self.model_name,
            "model_version": self.model_version,
            "schema_id": self.schema_id,
            "prediction": self.prediction,
            "raw_score": self.raw_score,
            "threshold": self.threshold,
            "baseline_prediction": self.baseline_prediction,
            "method": self.method,
            "available": self.available,
            "reason": self.reason,
            "top_positive": [fa.__dict__ for fa in self.top_positive],
            "top_negative": [fa.__dict__ for fa in self.top_negative],
            "limitations": self.limitations,
        }


@dataclass
class SecurityFindingExplanation:
    """Layer B: one security finding explained for an analyst."""

    evidence_id: str
    engine: str
    component: str
    finding_type: str
    description: str
    severity: str
    confidence: str
    confidence_basis: str | None = None
    what_observed: str | None = None
    where_observed: str | None = None  # file offset, region, etc.
    what_it_indicates: str | None = None
    why_it_matters: str | None = None
    confidence_interpretation: str | None = None
    external_support: str | None = None  # MISP, ATT&CK, etc.
    unknowns: list[str] = field(default_factory=list)
    related_evidence_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "engine": self.engine,
            "component": self.component,
            "finding_type": self.finding_type,
            "description": self.description,
            "severity": self.severity,
            "confidence": self.confidence,
            "confidence_basis": self.confidence_basis,
            "what_observed": self.what_observed,
            "where_observed": self.where_observed,
            "what_it_indicates": self.what_it_indicates,
            "why_it_matters": self.why_it_matters,
            "confidence_interpretation": self.confidence_interpretation,
            "external_support": self.external_support,
            "unknowns": self.unknowns,
            "related_evidence_ids": self.related_evidence_ids,
        }


@dataclass
class SecurityExplanation:
    """Layer B: full security evidence explanation for one analysis."""

    analysis_id: str
    file_sha256: str | None = None
    findings: list[SecurityFindingExplanation] = field(default_factory=list)
    summary: str | None = None  # analyst-friendly summary, never fabricated
    technical_summary: str | None = None
    engine_statuses: dict[str, str] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)  # what could not be determined

    def to_dict(self) -> dict[str, Any]:
        return {
            "analysis_id": self.analysis_id,
            "file_sha256": self.file_sha256,
            "findings": [f.to_dict() for f in self.findings],
            "summary": self.summary,
            "technical_summary": self.technical_summary,
            "engine_statuses": self.engine_statuses,
            "limitations": self.limitations,
            "missing_evidence": self.missing_evidence,
        }


class ModelExplainer:
    """Produces Layer A model explanations from MLResult and local_explanation.

    Wraps the existing SHAP/local_explanation infrastructure without modifying
    it. Each explanation is model-specific: a tree model gets SHAP TreeExplainer
    attributions, a linear model gets coefficients, and an unavailable model
    returns an explicit refusal.
    """

    def explain_ml_result(
        self,
        ml_result,
        model=None,
        X=None,
        feature_names: list[str] | None = None,
    ) -> ModelExplanation:
        """Build a :class:`ModelExplanation` from an :class:`MLResult`.

        If ``ml_result.local_explanation`` is available, its contributions are
        used. Otherwise the explanation is marked unavailable with a reason.
        """
        limitations: list[str] = []

        if ml_result is None:
            return ModelExplanation(
                model_name="none",
                model_version="none",
                available=False,
                reason="no ML result available",
                limitations=["no model was invoked for this file"],
            )

        model_name = ml_result.model_name or "unknown"
        model_version = ml_result.model_version or "unknown"

        if ml_result.local_explanation is not None and ml_result.local_explanation.available:
            le = ml_result.local_explanation
            attributions = []
            # LocalExplanation stores signed (feature_name, contribution) pairs
            # in contribution order, with the matching input values beside them
            # when the explanation retained them (older records do not).
            input_values = dict(getattr(le, "feature_values", ()) or ())
            all_contribs = []
            for name, contrib in le.contributions:
                all_contribs.append(
                    (
                        name,
                        input_values.get(name),
                        contrib,
                        "positive"
                        if contrib > 0
                        else "negative"
                        if contrib < 0
                        else "neutral",
                    )
                )
            all_contribs.sort(key=lambda x: abs(x[2]), reverse=True)

            for rank, (name, value, contrib, direction) in enumerate(all_contribs[:10], start=1):
                attributions.append(
                    FeatureAttribution(
                        feature_name=name,
                        feature_value=value,
                        contribution=round(contrib, 4),
                        direction=direction,
                        rank=rank,
                        explanation=(
                            f"{direction} contribution to the {model_name} prediction"
                        ),
                    )
                )

            pos = [a for a in attributions if a.direction == "positive"]
            neg = [a for a in attributions if a.direction == "negative"]

            return ModelExplanation(
                model_name=model_name,
                model_version=model_version,
                schema_id=ml_result.schema_id or None,
                prediction=ml_result.prediction,
                raw_score=ml_result.confidence,
                threshold=ml_result.threshold,
                baseline_prediction=le.base_value,
                method=le.method or "shap",
                available=True,
                top_positive=pos,
                top_negative=neg,
                limitations=[
                    "feature attribution is not proof of causation",
                    "contributions are model-specific and schema-dependent",
                ],
            )

        # Explanation unavailable.
        reason = (
            ml_result.local_explanation.reason
            if ml_result.local_explanation and ml_result.local_explanation.reason
            else "no per-prediction explanation available for this model"
        )
        limitations.append("attribution is not proof of causation")
        limitations.append("contributions are model-specific and schema-dependent")

        return ModelExplanation(
            model_name=model_name,
            model_version=model_version,
            schema_id=ml_result.schema_id or None,
            prediction=ml_result.prediction,
            raw_score=ml_result.confidence,
            threshold=ml_result.threshold,
            available=False,
            reason=reason,
            method="unavailable",
            limitations=limitations,
        )


class SecurityExplainer:
    """Produces Layer B security evidence explanations from an EvidenceStore."""

    def explain_findings(
        self,
        analysis_id: str,
        file_sha256: str | None,
        evidence_list,
        engine_statuses: dict[str, str] | None = None,
    ) -> SecurityExplanation:
        """Build analyst-friendly explanations for each evidence item."""

        findings: list[SecurityFindingExplanation] = []

        for ev in evidence_list:
            finding = self._explain_one(ev)
            findings.append(finding)

        # Build analyst summary (never fabricated).
        summary_parts = []
        high_severity = [f for f in findings if f.severity in ("critical", "high")]
        if high_severity:
            summary_parts.append(
                f"{len(high_severity)} high-severity findings require analyst review."
            )
        med_severity = [f for f in findings if f.severity == "medium"]
        if med_severity:
            summary_parts.append(
                f"{len(med_severity)} medium-severity findings observed."
            )
        if not findings:
            summary_parts.append(
                "No security findings were produced by any engine; "
                "absence of a finding is not proof of safety."
            )
        summary = " ".join(summary_parts)

        # Technical summary counts engines that actually applied to this input
        # and were configured. Unsupported, not-applicable, unconfigured and
        # disabled engines were never candidates to complete, so they are named
        # separately instead of inflating the denominator.
        completed_statuses = {
            "completed_with_findings",
            "completed_no_findings",
        }
        excluded_statuses = {
            "unsupported_input",
            "not_applicable",
            "not_configured",
            "disabled",
        }
        statuses = dict(engine_statuses or {})
        completed = sorted(
            engine for engine, status in statuses.items()
            if status in completed_statuses
        )
        configured = sorted(
            engine for engine, status in statuses.items()
            if status not in excluded_statuses
        )
        unsupported = sorted(
            engine for engine, status in statuses.items()
            if status == "unsupported_input"
        )
        not_applicable = sorted(
            engine for engine, status in statuses.items()
            if status == "not_applicable"
        )
        not_configured = sorted(
            engine for engine, status in statuses.items()
            if status == "not_configured"
        )
        disabled = sorted(
            engine for engine, status in statuses.items()
            if status == "disabled"
        )
        incomplete = {
            engine: status
            for engine, status in statuses.items()
            if status not in completed_statuses
            and status not in excluded_statuses
        }
        if statuses:
            technical_summary = (
                f"{len(evidence_list)} evidence item(s); applicable and "
                f"configured engines completed: {len(completed)} of "
                f"{len(configured)}"
            )
        else:
            technical_summary = (
                f"{len(evidence_list)} evidence item(s); no engine statuses "
                "were recorded"
            )
        if completed:
            technical_summary += f" ({_engine_labels(completed)})"
        if unsupported:
            technical_summary += (
                f"; unsupported for this input: {_engine_labels(unsupported)}"
            )
        if not_applicable:
            technical_summary += (
                f"; not applicable: {_engine_labels(not_applicable)}"
            )
        if not_configured:
            technical_summary += (
                f"; not configured: {_engine_labels(not_configured)}"
            )
        if disabled:
            technical_summary += f"; disabled: {_engine_labels(disabled)}"
        if incomplete:
            rendered = ", ".join(
                f"{_engine_label(engine)}={status}"
                for engine, status in sorted(incomplete.items())
            )
            technical_summary += f"; did not complete: {rendered}"

        missing = [
            f"{_engine_label(eng)}: {status}"
            for eng, status in sorted(incomplete.items())
        ]

        return SecurityExplanation(
            analysis_id=analysis_id,
            file_sha256=file_sha256,
            findings=findings,
            summary=summary,
            technical_summary=technical_summary,
            engine_statuses=engine_statuses or {},
            limitations=[
                "an attribution is not proof of causation",
                "absence of an engine finding does not prove safety",
                "static analysis cannot observe runtime behavior",
            ],
            missing_evidence=missing,
        )

    def _explain_one(self, ev: Evidence) -> SecurityFindingExplanation:
        # Build plain-language fields from evidence attributes, never fabricating.
        what_observed = ev.description or f"{ev.finding_type} observed by {ev.engine}"
        where_observed = None
        if ev.file_offset is not None:
            where_observed = f"file offset {ev.file_offset}"
        elif ev.file_region:
            where_observed = ev.file_region

        what_it_indicates = self._what_it_indicates(ev)
        why_it_matters = self._why_it_matters(ev)
        confidence_interpretation = self._confidence_interpretation(ev)
        external_support = ev.external_reference or None

        return SecurityFindingExplanation(
            evidence_id=ev.evidence_id,
            engine=ev.engine,
            component=ev.component,
            finding_type=ev.finding_type,
            description=ev.description,
            severity=ev.severity,
            confidence=ev.confidence.value if hasattr(ev.confidence, "value") else str(ev.confidence),
            confidence_basis=ev.confidence_basis,
            what_observed=what_observed,
            where_observed=where_observed,
            what_it_indicates=what_it_indicates,
            why_it_matters=why_it_matters,
            confidence_interpretation=confidence_interpretation,
            external_support=external_support,
            unknowns=ev.limitations,
            related_evidence_ids=ev.related_evidence_ids,
        )

    @staticmethod
    def _what_it_indicates(ev: Evidence) -> str | None:
        ft = ev.finding_type
        if "yara" in ft:
            return "A YARA signature matched file content; this indicates the file shares characteristics with known malware families."
        if "ioc" in ft:
            return "An indicator of compromise was extracted; this is an observable artifact, not proof of maliciousness."
        if ft.startswith("ti_") or "threat" in ft:
            return "External threat intelligence references this indicator; this requires analyst interpretation."
        if "capa" in ft:
            return "A capa capability rule matched; this indicates a software capability, which may be legitimate or malicious."
        if "attck" in ft:
            return "The evidence maps to a MITRE ATT&CK technique; this describes a potential adversary behavior."
        if "model" in ft or ft.startswith("ml_"):
            return "The ML model contributed to the prediction; this is an opinion, not confirmed behavior."
        if "static" in ft:
            return "A static analyzer observed a file property; this is a measured observation."
        return None

    @staticmethod
    def _why_it_matters(ev: Evidence) -> str | None:
        if ev.severity in ("critical", "high"):
            return "High-severity finding: potential malware behavior or confirmed threat intelligence match."
        if ev.severity == "medium":
            return "Medium-severity finding: suspicious but requires additional context."
        if ev.severity == "low":
            return "Low-severity finding: minor anomaly, likely benign but worth noting."
        return "Informational finding: observed property with no direct threat implication."

    @staticmethod
    def _confidence_interpretation(ev: Evidence) -> str | None:
        conf = ev.confidence.value if hasattr(ev.confidence, "value") else str(ev.confidence)
        if conf == "confirmed":
            return "Confirmed by observed evidence; high reliability."
        if conf == "strong_static":
            return "Strong static evidence; reliable but not execution-confirmed."
        if conf == "moderate_static":
            return "Moderate static evidence; reasonable but not definitive."
        if conf == "weak_contextual":
            return "Weak contextual evidence; treat as a hint, not a conclusion."
        return "Confidence could not be assessed; do not act on this finding alone."


__all__ = [
    "FeatureAttribution",
    "ModelExplanation",
    "SecurityFindingExplanation",
    "SecurityExplanation",
    "ModelExplainer",
    "SecurityExplainer",
]
