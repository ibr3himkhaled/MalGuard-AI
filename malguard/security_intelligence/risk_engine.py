"""Extended risk assessment for the Security Intelligence Layer.

The :class:`ExtendedRiskEngine` wraps the existing
:class:`malguard.risk.engine.RiskEngine` and adds correlation of independent
evidence (YARA, IOC, threat intelligence, capa, ATT&CK) without modifying the
original scoring contract.

Key rules:

* The existing ``RiskEngine`` scoring (static indicators + one bounded model
  signal) is preserved exactly. Its score is the baseline.
* Independent evidence from YARA, TI, capa, and ATT&CK is scored separately
  and combined with the baseline using documented weights.
* Double-counting is prevented: correlated evidence groups contribute only
  once (the scoring representative).
* An unavailable engine never counts as a negative finding.
* The final verdict separates severity (how dangerous) from confidence
  (how strong the evidence is) and evidence coverage (how much was analyzed).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from malguard.common.analysis_state import (
    ANALYSIS_COMPLETE_MEANING,
    COMPLETED_ENGINE_STATUSES,
    derive_core_analysis,
    derive_optional_enrichment,
    ml_coverage_state,
)
from malguard.common.types import MLResult, RiskResult
from malguard.risk.engine import RiskEngine as BaseRiskEngine
from malguard.security_intelligence.confidence import ConfidenceAssessor
from malguard.security_intelligence.correlation import (
    DoubleCountingGuard,
    EvidenceCorrelator,
)
from malguard.security_intelligence.models import (
    CORE_ENGINE_INVENTORY,
    OPTIONAL_ENGINE_INVENTORY,
    ConfidenceLevel,
    EngineResult,
    EngineStatus,
    Evidence,
    applicable_engines,
    canonical_engine_name,
)

#: Weight of the baseline (existing RiskEngine) score in the final combined
#: score. The baseline may or may not include an enforced model signal; this
#: label deliberately does not claim one was present.
BASELINE_WEIGHT = 0.60

#: Weight of independent evidence (YARA, TI, capa, ATT&CK) in the final score.
EVIDENCE_WEIGHT = 0.40

#: Per-evidence severity points (capped).
SEVERITY_POINTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "informational": 1,
}

#: Confidence multiplier for evidence scoring.
CONFIDENCE_MULTIPLIER = {
    ConfidenceLevel.CONFIRMED: 1.0,
    ConfidenceLevel.STRONG_STATIC: 0.8,
    ConfidenceLevel.MODERATE_STATIC: 0.6,
    ConfidenceLevel.WEAK_CONTEXTUAL: 0.3,
    ConfidenceLevel.UNVERIFIED: 0.1,
}

#: Maximum contribution from independent evidence (capped at 40 points).
EVIDENCE_MAX_POINTS = 40.0


@dataclass
class ExtendedRiskAssessment:
    """The full risk assessment with all dimensions separated.

    This object describes risk, not the system's detection outcome. It has no
    ``verdict`` field: :attr:`severity` and :attr:`combined_score` are the
    advisory dimensions, and ``AnalysisResult.verdict`` (decided by
    ``malguard.risk.outcome``) is the only authoritative outcome.
    """

    severity: str = "informational"  # critical / high / medium / low / informational
    confidence: str = "unverified"  # confirmed / strong_static / moderate_static / weak_contextual / unverified
    #: Engine-execution coverage (kept for existing consumers). The per-dimension
    #: states are in :attr:`coverage`.
    evidence_coverage: str = "partial"  # full / partial / minimal / none
    #: Independent coverage dimensions. A completed engine run is not proof
    #: that extraction measured every field or that the model accepted them.
    coverage: dict = field(default_factory=dict)

    baseline_score: float = 0.0  # existing RiskEngine score (0-100)
    evidence_score: float = 0.0  # independent evidence score (0-40)
    combined_score: float = 0.0  # final combined score (0-100)

    # Breakdowns.
    baseline_breakdown: list = field(default_factory=list)
    evidence_breakdown: list = field(default_factory=list)
    engine_results: dict = field(default_factory=dict)

    # Explanations.
    score_basis: str = ""
    limitations: list[str] = field(default_factory=list)
    engine_limitations: list[str] = field(default_factory=list)

    # Model context.
    model_confidence: float | None = None
    model_name: str | None = None
    model_version: str | None = None
    #: True when the model result was advisory (not enforced). Distinct from
    #: ``MLResult.report_only``, which is the narrow shadow-serving flag.
    model_advisory: bool = False
    #: ``enforced`` / ``advisory`` / ``not_invoked`` / ``unavailable`` /
    #: ``withheld``. A missing model result is never reported as enforcement.
    enforcement_state: str = "not_invoked"
    #: True only when engine execution, static extraction and structural
    #: validation are all complete. Kept separate from ``evidence_coverage``,
    #: which is only the configured-engine execution dimension.
    analysis_complete: bool = False

    # Evidence IDs for traceability.
    scoring_evidence_ids: list[str] = field(default_factory=list)
    corroboration_ids: list[str] = field(default_factory=list)


class ExtendedRiskEngine:
    """Extended risk engine that correlates independent evidence sources."""

    def __init__(self) -> None:
        self._base = BaseRiskEngine()
        self._correlator = EvidenceCorrelator()
        self._confidence_assessor = ConfidenceAssessor()

    def assess(
        self,
        features: dict,
        ml_result: MLResult | None,
        engine_results: dict[str, EngineResult] | None = None,
        evidence: list[Evidence] | None = None,
        baseline_risk_result: RiskResult | None = None,
        engine_statuses: dict[str, str] | None = None,
        extraction: dict | None = None,
        model_input_extraction: dict | None = None,
        file_type: str | None = None,
        structural: dict | None = None,
        model_state: str | None = None,
        ml_inference_status: str | None = None,
        ml_inference_reason: str | None = None,
    ) -> ExtendedRiskAssessment:
        """Produce a full extended risk assessment.

        ``engine_results`` maps engine name to its :class:`EngineResult`.
        ``engine_statuses`` carries the status of every engine that ran, even
        one that produced no evidence; coverage must count those too.
        ``extraction`` is the serialized extraction envelope, used only to
        report how complete the model input was.
        ``evidence`` is an optional list of :class:`Evidence` objects collected
        from the engines (overrides evidence gathered from ``engine_results``).
        The baseline risk result (from the existing ``RiskEngine``) is optional;
        if not provided it is computed from ``features`` and ``ml_result``.
        """
        # 1. Compute baseline (existing engine) score.
        engine_results = engine_results or {}
        if baseline_risk_result is None:
            baseline_risk_result = self._base.compute(features, ml_result)
        baseline_score = baseline_risk_result.score

        # 2. Collect all evidence from all engines.
        all_evidence: list[Evidence] = list(evidence or [])
        # Canonicalise before counting: evidence producers such as
        # ``ioc_extractor`` are the same engine as the ``ioc`` slot, and
        # counting both inflated the denominator and the completed count.
        statuses: dict[str, str] = {}
        for name, status in (engine_statuses or {}).items():
            statuses.setdefault(canonical_engine_name(name), status)
        engine_limitations: list[str] = []
        if engine_results:
            for engine_name, er in engine_results.items():
                statuses.setdefault(
                    canonical_engine_name(engine_name),
                    er.status.value
                    if hasattr(er.status, "value")
                    else str(er.status),
                )
                engine_limitations.extend(er.limitations)
                all_evidence.extend(er.evidence)

        # 3. Correlate evidence (group related observations).
        correlation_result = self._correlator.correlate_by_indicator(
            type("Store", (), {
                "all": lambda self: all_evidence,
                "count": lambda self: len(all_evidence),
                "get": lambda self, eid: next((e for e in all_evidence if e.evidence_id == eid), None),
            })()
        )
        # Also correlate by rule (YARA/capa).
        rule_correlation = self._correlator.correlate_by_rule(
            type("Store", (), {
                "all": lambda self: all_evidence,
                "count": lambda self: len(all_evidence),
                "get": lambda self, eid: next((e for e in all_evidence if e.evidence_id == eid), None),
            })()
        )

        # Merge corroboration-only IDs from both correlations.
        corroboration_ids = set()
        corroboration_ids.update(correlation_result.corroboration_only_ids)
        corroboration_ids.update(rule_correlation.corroboration_only_ids)

        guard = DoubleCountingGuard(corroboration_only_ids=corroboration_ids)

        # 4. Score independent evidence (only scoring representatives).
        scoring_evidence = guard.filter_for_scoring(all_evidence)
        evidence_points = 0.0
        evidence_breakdown: list = []
        scoring_ids: list[str] = []

        for ev in scoring_evidence:
            assessment = self._confidence_assessor.assess(ev)
            # Informational observations are recorded at zero risk. They are
            # context (an extracted string, a deobfuscation status), not
            # evidence that raises the threat score.
            if ev.severity == "informational":
                points = 0.0
            else:
                points = SEVERITY_POINTS.get(ev.severity, 1) * CONFIDENCE_MULTIPLIER.get(
                    assessment.confidence, 0.1
                )
                # Cap per-evidence contribution.
                points = min(points, 10.0)
            evidence_points += points
            if points > 0:
                scoring_ids.append(ev.evidence_id)
            evidence_breakdown.append(
                {
                    "evidence_id": ev.evidence_id,
                    "engine": ev.engine,
                    "component": ev.component,
                    "finding_type": ev.finding_type,
                    "severity": ev.severity,
                    "confidence": assessment.confidence.value,
                    "confidence_basis": assessment.basis,
                    "points": round(points, 2),
                    "description": ev.description,
                    "attck_technique_id": ev.attck_technique_id,
                    "related_count": len(ev.related_evidence_ids),
                }
            )

        evidence_score = min(evidence_points, EVIDENCE_MAX_POINTS)

        # 5. Combine baseline + evidence.
        combined_score = min(
            baseline_score * BASELINE_WEIGHT + evidence_score * (EVIDENCE_WEIGHT / EVIDENCE_MAX_POINTS) * 100,
            100.0,
        )

        # 6. Determine severity, confidence, coverage.
        severity = self._determine_severity(combined_score)
        confidence = self._determine_overall_confidence(
            scoring_evidence, baseline_risk_result, ml_result
        )
        coverage_states = self._determine_coverage(
            statuses,
            extraction=extraction,
            model_input_extraction=model_input_extraction,
            has_evidence=bool(all_evidence),
            has_baseline_factors=bool(baseline_risk_result.breakdown),
            evidence_score=evidence_score,
            file_type=file_type,
            structural=structural,
            model_state=model_state,
            ml_inference_status=ml_inference_status,
            ml_inference_reason=ml_inference_reason,
        )
        coverage = coverage_states["engine_execution"]

        # 7. Collect limitations.
        limitations = []
        for engine_name, er in engine_results.items():
            if er.status == EngineStatus.UNSUPPORTED_INPUT:
                limitations.append(f"{engine_name}: unsupported for this file type")
            elif er.status == EngineStatus.TIMEOUT:
                limitations.append(f"{engine_name}: analysis timed out")
            elif er.status == EngineStatus.ERROR:
                limitations.append(f"{engine_name}: analysis error: {er.error}")
            elif er.status == EngineStatus.EXTERNAL_SERVICE_UNAVAILABLE:
                limitations.append(f"{engine_name}: external service unavailable")
            elif er.status == EngineStatus.DISABLED:
                limitations.append(f"{engine_name}: disabled")
            elif er.status == EngineStatus.NOT_CONFIGURED:
                limitations.append(f"{engine_name}: not configured")
            elif er.status == EngineStatus.NOT_APPLICABLE:
                limitations.append(f"{engine_name}: not applicable to this input")
            elif er.status == EngineStatus.NOT_RUN:
                limitations.append(f"{engine_name}: not run for this input path")
            elif er.status == EngineStatus.SKIPPED_DEPENDENCY_FAILED:
                limitations.append(
                    f"{engine_name}: skipped because a dependency did not complete"
                )
            elif er.status == EngineStatus.SKIPPED_SIZE_LIMIT:
                limitations.append(
                    f"{engine_name}: skipped by size/resource limit"
                    + (f": {er.error}" if er.error else "")
                )
        # ``assess`` is also called directly with only status maps (tests,
        # diagnostics). A size-limit skip must still be named even when no
        # EngineResult object was supplied for it.
        covered_engines = {canonical_engine_name(name) for name in engine_results}
        for engine_name, status in statuses.items():
            if (
                status == EngineStatus.SKIPPED_SIZE_LIMIT.value
                and engine_name not in covered_engines
            ):
                limitations.append(f"{engine_name}: skipped by size/resource limit")
        if ml_result and (ml_result.report_only or not ml_result.enforcement_eligible):
            limitations.append(
                "ML model is advisory (report-only): its prediction was recorded "
                "but not enforced"
            )
        if coverage != "full":
            if coverage_states.get("core_analysis", {}).get("complete"):
                optional_coverage = coverage_states.get("optional_enrichment", {})
                limitations.append(
                    "optional enrichment coverage is "
                    f"{optional_coverage.get('status', 'unknown')}: "
                    f"{optional_coverage.get('engines_completed', 'unknown')} of "
                    f"{optional_coverage.get('engines_configured_total', 'unknown')} "
                    "applicable and configured optional engines completed"
                )
            else:
                limitations.append(
                    f"engine coverage is {coverage}: "
                    f"{coverage_states['engines_completed']} of "
                    f"{coverage_states['engines_configured_total']} applicable and "
                    "configured engines completed"
                )

        model_advisory = bool(
            ml_result is not None
            and (
                ml_result.report_only
                or not ml_result.enforcement_eligible
                or str(ml_result.effective_enforcement_mode) == "report_only"
            )
        )
        # No model result means no enforcement fact at all -- not "enforced".
        # The executor distinguishes why no result exists; without that signal
        # the honest default is "not_invoked".
        if model_state is None:
            if ml_result is None:
                model_state = "not_invoked"
            else:
                model_state = "advisory" if model_advisory else "enforced"
        enforcement_state = model_state

        return ExtendedRiskAssessment(
            severity=severity,
            confidence=confidence,
            evidence_coverage=coverage,
            coverage=coverage_states,
            baseline_score=baseline_score,
            evidence_score=round(evidence_score, 2),
            combined_score=round(combined_score, 2),
            baseline_breakdown=[b.__dict__ if hasattr(b, "__dict__") else b for b in baseline_risk_result.breakdown],
            evidence_breakdown=evidence_breakdown,
            engine_results={
                canonical_engine_name(name): er.to_dict()
                for name, er in engine_results.items()
            },
            score_basis=(
                f"baseline risk score {baseline_score:.1f} x {BASELINE_WEIGHT:.2f} "
                f"+ independent evidence {evidence_score:.1f}/{EVIDENCE_MAX_POINTS:.0f} "
                f"x {EVIDENCE_WEIGHT:.2f} x 100 = combined {combined_score:.1f}"
            ),
            limitations=limitations,
            engine_limitations=engine_limitations,
            model_confidence=ml_result.confidence if ml_result else None,
            model_name=ml_result.model_name if ml_result else None,
            model_version=ml_result.model_version if ml_result else None,
            model_advisory=model_advisory,
            enforcement_state=enforcement_state,
            analysis_complete=bool(coverage_states.get("analysis_complete")),
            scoring_evidence_ids=scoring_ids,
            corroboration_ids=sorted(corroboration_ids),
        )

    def _determine_severity(self, combined_score: float) -> str:
        if combined_score >= 75:
            return "critical"
        if combined_score >= 50:
            return "high"
        if combined_score >= 25:
            return "medium"
        if combined_score > 0:
            return "low"
        return "informational"

    def _determine_overall_confidence(
        self,
        scoring_evidence: list[Evidence],
        baseline_risk_result: RiskResult,
        ml_result: MLResult | None,
    ) -> str:
        if not scoring_evidence and not baseline_risk_result.breakdown:
            return ConfidenceLevel.UNVERIFIED.value
        # Best confidence among scoring evidence.
        best = ConfidenceLevel.UNVERIFIED
        for ev in scoring_evidence:
            from malguard.security_intelligence.models import ConfidenceLevel as CL
            level = CL(ev.confidence) if isinstance(ev.confidence, str) else ev.confidence
            order = {
                CL.CONFIRMED: 5,
                CL.STRONG_STATIC: 4,
                CL.MODERATE_STATIC: 3,
                CL.WEAK_CONTEXTUAL: 2,
                CL.UNVERIFIED: 1,
            }
            if order.get(level, 1) > order.get(best, 1):
                best = level
        return best.value

    def _determine_coverage(
        self,
        engine_statuses: dict[str, str],
        *,
        extraction: dict | None,
        model_input_extraction: dict | None = None,
        has_evidence: bool,
        has_baseline_factors: bool,
        evidence_score: float,
        file_type: str | None = None,
        structural: dict | None = None,
        model_state: str | None = None,
        ml_inference_status: str | None = None,
        ml_inference_reason: str | None = None,
    ) -> dict:
        """Report each coverage dimension separately and honestly.

        The legacy mixed engine-execution fields remain for compatibility.
        Authoritative completeness is split between ``core_analysis`` (required
        built-in work) and ``optional_enrichment`` (YARA, CAPA, MISP and the
        dependent ATT&CK mapping), each with its own denominator.
        """
        completed_statuses = COMPLETED_ENGINE_STATUSES
        excluded_statuses = {
            EngineStatus.UNSUPPORTED_INPUT.value,
            EngineStatus.NOT_APPLICABLE.value,
            EngineStatus.NOT_CONFIGURED.value,
            EngineStatus.DISABLED.value,
        }
        if file_type is not None:
            inventory = applicable_engines(file_type)
            engine_states = {
                name: engine_statuses.get(name, EngineStatus.NOT_RUN.value)
                for name in inventory
            }
            for name, status in engine_statuses.items():
                engine_states.setdefault(name, status)
        else:
            engine_states = dict(engine_statuses)
        applicable_configured = {
            name: status
            for name, status in engine_states.items()
            if status not in excluded_statuses
        }
        excluded_states = {
            name: status
            for name, status in engine_states.items()
            if status in excluded_statuses
        }
        excluded_counts: dict[str, int] = {}
        for status in excluded_states.values():
            excluded_counts[status] = excluded_counts.get(status, 0) + 1
        total = len(engine_states)
        configured_total = len(applicable_configured)
        completed = sum(
            1
            for status in applicable_configured.values()
            if status in completed_statuses
        )
        if configured_total == 0:
            engine_state = "none"
            ratio = 0.0
        else:
            ratio = completed / configured_total
            if ratio == 1.0:
                engine_state = "full"
            elif ratio >= 0.5:
                engine_state = "partial"
            elif ratio > 0:
                engine_state = "minimal"
            else:
                engine_state = "none"

        if not has_evidence:
            evidence_state = "none" if completed == 0 else "empty"
        else:
            evidence_state = "collected"

        extraction_status = "unknown"
        if isinstance(extraction, dict):
            extraction_status = str(extraction.get("status") or "unknown")
        # The vector a routed model actually scored can be a second,
        # format-specific extraction (archive format candidates). Its
        # completeness is reported separately from the generic analyzer's
        # static extraction rather than copied from the wrong envelope.
        model_input_source = (
            model_input_extraction
            if isinstance(model_input_extraction, dict)
            else extraction
        )
        model_input_status = "unknown"
        if isinstance(model_input_source, dict):
            model_input_status = str(model_input_source.get("status") or "unknown")
        model_input_state = (
            model_input_status
            if model_input_status in {"complete", "partial", "failed"}
            else "unknown"
        )

        if evidence_score > 0:
            scoring_state = "baseline+evidence"
        elif has_baseline_factors:
            scoring_state = "baseline_only"
        else:
            scoring_state = "none"

        structural_status = "not_checked"
        if isinstance(structural, dict):
            structural_status = str(structural.get("status") or "not_checked")

        # ML eligibility/compatibility is its own dimension. When the caller
        # could not name the structured status, the enforcement state is the
        # only recorded fact and is mapped to the same vocabulary.
        ml_coverage = ml_coverage_state(ml_inference_status)
        if ml_coverage == "unknown" and model_state in {"advisory", "enforced"}:
            ml_coverage = "executed"
        elif ml_coverage == "unknown" and model_state == "withheld":
            ml_coverage = "withheld"

        # Core and optional engines are partitioned using the format inventory,
        # never a mixed denominator.
        if file_type is not None:
            inventory = applicable_engines(file_type)
            core_states = {
                name: engine_states.get(name, EngineStatus.NOT_RUN.value)
                for name in inventory
                if name in CORE_ENGINE_INVENTORY
            }
            optional_states = {
                name: engine_states.get(name, EngineStatus.NOT_RUN.value)
                for name in inventory
                if name in OPTIONAL_ENGINE_INVENTORY
            }
        else:
            core_states = {
                name: status
                for name, status in engine_states.items()
                if name in CORE_ENGINE_INVENTORY
            }
            optional_states = {
                name: status
                for name, status in engine_states.items()
                if name in OPTIONAL_ENGINE_INVENTORY
            }
        member_inspection = (
            extraction.get("member_inspection") if isinstance(extraction, dict) else None
        )
        archive_members_complete = (
            bool(member_inspection.get("complete"))
            if isinstance(member_inspection, dict)
            else None
        )
        # An archive's vector is not a model contract (_CONTRACT_TYPES excludes
        # it), so the contract-default accounting that makes its extraction
        # "partial" is not a coverage failure: for an archive the extraction is
        # the member walk, and the walk's own record says whether it covered the
        # members. Every other format keeps the extraction status it recorded.
        is_archive = str(file_type or "").strip().lower() == "archive"
        extraction_status_for_coverage = (
            "complete"
            if (is_archive and archive_members_complete is True)
            else extraction_status
        )
        core_analysis = derive_core_analysis(
            archive_member_inspection_complete=archive_members_complete,
            extraction_status=extraction_status_for_coverage,
            model_input_status=model_input_state,
            structural_status=structural_status,
            ml_coverage=ml_coverage,
            ml_status=ml_inference_status,
            ml_reason=ml_inference_reason,
            core_engine_states=core_states,
            file_type=file_type,
        )
        optional_enrichment = derive_optional_enrichment(optional_states)

        # A language this build has no model for is not a coverage failure: the
        # static evidence is the whole evidence set that exists for it. That is
        # the only case in which a withheld model still counts as complete, and
        # the basis says so in words. An engine error, a failed extraction or an
        # invalid structure still reads partial, and a model withheld for any
        # other reason (inactive candidate, missing artifact) still reads partial.
        model_not_applicable = ml_coverage == "not_applicable_no_model"
        if (
            engine_state == "full"
            and extraction_status_for_coverage == "complete"
            and structural_status == "validated"
            and (ml_coverage == "executed" or model_not_applicable)
        ):
            overall = "complete"
        elif (
            configured_total == 0
            and extraction_status == "unknown"
            and structural_status == "not_checked"
        ):
            overall = "unknown"
        else:
            overall = "partial"
        extraction_basis = extraction_status_for_coverage
        if extraction_status_for_coverage != extraction_status:
            extraction_basis += (
                f" (recorded {extraction_status}; an archive's feature vector is "
                "not a model contract, so contract-default accounting does not "
                "apply to it)"
            )
        basis = (
            f"engine execution {engine_state} ({completed}/{configured_total} "
            f"applicable and configured); static extraction {extraction_basis}; "
            f"structural validation {structural_status}; ML {ml_coverage}; "
            f"core analysis {core_analysis['status']}; optional enrichment "
            f"{optional_enrichment['status']}"
        )
        if model_not_applicable:
            basis += (
                "; model not applicable: this build has no model for the "
                "detected language, so the static evidence (findings, strings, "
                "entropy and the structural checks) is the complete evidence "
                "set for it and the verdict is marked static-only"
            )
        if is_archive:
            # ``archive_members_complete`` is only True when the walk recorded a
            # dict, so this is the same object; binding it here is what lets the
            # reader below index it without a second isinstance.
            members = member_inspection if isinstance(member_inspection, dict) else {}
            if archive_members_complete is True:
                inspected = members.get("members_inspected")
                listed = members.get("members_listed")
                basis += (
                    f"; archive members inspected within budget "
                    f"({inspected} of {listed} listed, head reads only, "
                    "member payloads not recursively unpacked)"
                )
            else:
                # Member contents were not inspected (or the walk ran out of
                # budget). That scope cannot be promoted to complete coverage.
                basis += "; archive member contents not inspected (metadata-only walk)"
                if overall == "complete":
                    overall = "partial"
        analysis_complete = bool(core_analysis["complete"])

        return {
            "engine_execution": engine_state,
            "engine_execution_ratio": ratio,
            "engines_completed": completed,
            "engines_total": total,
            "engines_configured_total": configured_total,
            "engines_excluded": excluded_states,
            "engines_excluded_counts": excluded_counts,
            "engine_states": engine_states,
            "engine_execution_meaning": (
                f"{completed} of {configured_total} applicable and configured "
                "security engines completed; unsupported, not-applicable, "
                "not-configured and disabled engines are excluded from the "
                "denominator and reported separately; size/resource-limit "
                "skips remain in the denominator and are not counted as completed"
            ),
            "core_analysis": core_analysis,
            "archive_member_inspection": (
                member_inspection if is_archive and isinstance(member_inspection, dict) else None
            ),
            "optional_enrichment": optional_enrichment,
            "evidence_collection": evidence_state,
            "static_extraction": extraction_status,
            "structural_validation": structural_status,
            "model_input": model_input_state,
            "risk_scoring": scoring_state,
            "ml_coverage": ml_coverage,
            "model_not_applicable": model_not_applicable,
            "overall_evidence_completeness": overall,
            "overall_evidence_completeness_basis": basis,
            "analysis_complete": analysis_complete,
            "analysis_complete_meaning": ANALYSIS_COMPLETE_MEANING,
        }

    def to_dict(self, assessment: ExtendedRiskAssessment) -> dict:
        return {
            "severity": assessment.severity,
            "confidence": assessment.confidence,
            "evidence_coverage": assessment.evidence_coverage,
            "coverage": assessment.coverage,
            "baseline_score": assessment.baseline_score,
            "evidence_score": assessment.evidence_score,
            "combined_score": assessment.combined_score,
            # One documented authoritative value: the static baseline score
            # the verdict and every user-facing surface use. The combined
            # score is an evidence-weighted diagnostic and must never be
            # presented as the same field.
            "authoritative_score": assessment.baseline_score,
            "authoritative_score_name": "baseline_static_score",
            "combined_score_role": "diagnostic",
            "score_basis": assessment.score_basis,
            "limitations": assessment.limitations,
            "engine_limitations": assessment.engine_limitations,
            "model_confidence": assessment.model_confidence,
            "model_name": assessment.model_name,
            "model_version": assessment.model_version,
            "model_advisory": assessment.model_advisory,
            "enforcement_state": assessment.enforcement_state,
            "analysis_complete": assessment.analysis_complete,
            "scoring_evidence_ids": assessment.scoring_evidence_ids,
            "corroboration_ids": assessment.corroboration_ids,
            "baseline_breakdown": assessment.baseline_breakdown,
            "evidence_breakdown": assessment.evidence_breakdown,
            "engine_results": assessment.engine_results,
        }


__all__ = [
    "ExtendedRiskEngine",
    "ExtendedRiskAssessment",
    "BASELINE_WEIGHT",
    "EVIDENCE_WEIGHT",
    "SEVERITY_POINTS",
    "CONFIDENCE_MULTIPLIER",
    "EVIDENCE_MAX_POINTS",
]
